@testable import Citadel
import NIO
import NIOSSH
import Testing

@Suite("Managed SSH shell server", .timeLimit(.minutes(1)))
struct ManagedShellServerTests {
    private static let terminal = SSHChannelRequestEvent.PseudoTerminalRequest(
        wantReply: true, term: "xterm-256color", terminalCharacterWidth: 95, terminalRowHeight: 28,
        terminalPixelWidth: 640, terminalPixelHeight: 480, terminalModes: .init([.ECHO: 0, .VINTR: 3])
    )

    @Test("A shell receives the requested terminal, initial size, later resizes and input")
    func interactive() async throws {
        struct Echo: ShellDelegate {
            func startShell(inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter,
                            context: SSHShellContext) async throws {
                #expect(context.session.username == "test")
                #expect(context.terminal == ManagedShellServerTests.terminal)
                var sizes = context.windowSize.makeAsyncIterator()
                #expect(await sizes.next() == .init(columns: 95, rows: 28, pixelWidth: 640, pixelHeight: 480))
                outbound.write("ready")
                #expect(await sizes.next() == .init(columns: 120, rows: 48, pixelWidth: 1024, pixelHeight: 768))
                for await case .stdin(let data) in inbound {
                    try await outbound.writeAndFlush(data)
                    outbound.write("!")
                    return
                }
            }
        }
        try await withManagedServer(shell: Echo()) { client in
            try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, stdin in
                var output = stream.makeAsyncIterator()
                guard case .stdout(let ready) = try await output.next() else {
                    Issue.record("Shell was not started")
                    return
                }
                #expect(String(buffer: ready) == "ready")
                try await stdin.changeSize(cols: 120, rows: 48, pixelWidth: 1024, pixelHeight: 768)
                try await stdin.write(ByteBuffer(string: "hello"))
                var received = ByteBuffer()
                while let data = try await output.next() {
                    if case .stdout(let bytes) = data { received.writeImmutableBuffer(bytes) }
                }
                #expect(String(buffer: received) == "hello!")
            }
        }
    }

    @Test("PTY requests honor policy, wantReply and the one-terminal-per-session rule", arguments: [true, false])
    func negotiation(wantReply: Bool) throws {
        let replies = Replies()
        let channel = EmbeddedChannel(handler: replies)
        defer { #expect(throws: Never.self) { _ = try channel.finish(acceptAlreadyClosed: true) } }
        let delegate = CitadelServerDelegate()
        delegate.shell = PolicyShell()
        try delegate.initializeSshChildChannel(channel, .session, username: "test").wait()
        try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 22)).wait()
        var request = Self.terminal
        request.wantReply = wantReply
        request.term = "denied"
        channel.pipeline.syncOperations.fireUserInboundEventTriggered(request)
        request.term = "allowed"
        channel.pipeline.syncOperations.fireUserInboundEventTriggered(request)
        channel.pipeline.syncOperations.fireUserInboundEventTriggered(request)
        #expect(replies.success == (wantReply ? [false, true, false] : []))
        #expect(channel.isActive)
    }

    @Test("A server without a shell rejects a managed terminal and keeps the SSH connection usable")
    func disabled() async throws {
        try await withManagedServer(sftp: ManagedTestFiles()) { client in
            await #expect(throws: CitadelError.channelFailure) {
                try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                    for try await _ in stream { Issue.record("Received output from a disabled shell") }
                }
            }
            let sftp = try await client.openSFTP()
            #expect(sftp.isActive)
            try await sftp.close()
        }
    }

    @Test("A stalled terminal applies SSH window pressure without blocking a sibling SFTP channel")
    func backpressure() async throws {
        let shell = Burst()
        try await withManagedServer(sftp: ManagedTestFiles(), shell: shell) { client in
            try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                try await shell.waitUntilBlocked()
                let sftp = try await client.openSFTP()
                #expect(try await sftp.getAttributes(at: "/old").size == 3)
                try await sftp.close()
                #expect(await shell.sent == Burst.window)
                var received = 0
                for try await output in stream {
                    guard case .stdout(let bytes) = output else {
                        Issue.record("Unexpected stderr")
                        return
                    }
                    try #require(bytes == ByteBuffer(repeating: UInt8(received), count: Burst.size))
                    received += 1
                }
                #expect(received == Burst.count)
                #expect(await shell.sent == Burst.count)
            }
        }
    }

    @Test("Disconnect wakes a writer suspended on the SSH window")
    func disconnect() async throws {
        let shell = Burst()
        try await withManagedServer(shell: shell) { client in
            try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { _, _ in
                try await shell.waitUntilBlocked()
            }
            let deadline = ContinuousClock.now + .seconds(3)
            while await !shell.finished && .now < deadline { try await Task.sleep(for: .milliseconds(2)) }
            #expect(await shell.finished)
            #expect(client.isConnected)
        }
    }

    @Test("Synchronous writers cannot grow an unbounded queue")
    func overflow() throws {
        let channel = EmbeddedChannel()
        defer { #expect(throws: Never.self) { _ = try channel.finish(acceptAlreadyClosed: true) } }
        try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 22)).wait()
        let output = ShellOutput(channel: channel, logger: .init(label: "test"))
        let writer = ShellOutboundWriter(output: output)
        writer.write(ByteBuffer(repeating: 1, count: ShellOutput.byteLimit))
        #expect(channel.isActive)
        writer.write([2])
        #expect(!channel.isActive)
    }

    @Test("A synchronous writer that exceeds its limit reports failure to the client")
    func overflowStatus() async throws {
        struct Overflow: ShellDelegate {
            func startShell(inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter,
                            context: SSHShellContext) async throws {
                outbound.write(ByteBuffer(repeating: 0, count: ShellOutput.byteLimit + 1))
            }
        }
        try await withManagedServer(shell: Overflow()) { client in
            await #expect {
                try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                    for try await _ in stream { Issue.record("Unexpected truncated output") }
                }
            } throws: { error in (error as? SSHClient.CommandFailed)?.exitCode == 255 }
            #expect(client.isConnected)
        }
    }

    @Test("A plain shell keeps its legacy writer and drains before returning")
    func plainShell() async throws {
        struct Plain: ShellDelegate {
            func startShell(inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter,
                            context: SSHShellContext) async throws {
                #expect(context.terminal == nil)
                for _ in 0..<1024 { outbound.write("message") }
                try await outbound.writeAndFlush([10])
                try await context.close()
            }
        }
        try await withManagedServer(shell: Plain()) { client in
            let (channel, stream) = try await client._executeCommandStream(mode: .tty(command: nil))
            defer { channel.close(promise: nil) }
            var bytes = ByteBuffer()
            for try await output in stream {
                if case .stdout(let block) = output { bytes.writeImmutableBuffer(block) }
            }
            #expect(String(buffer: bytes) == String(repeating: "message", count: 1024) + "\n")
        }
    }

    private struct PolicyShell: ShellDelegate {
        func acceptsPseudoTerminal(_ request: SSHChannelRequestEvent.PseudoTerminalRequest, context: SSHContext) -> Bool {
            request.term == "allowed"
        }
        func startShell(inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter,
                        context: SSHShellContext) async throws { Issue.record("PTY allocation must not start a shell") }
    }

    private final class Replies: ChannelOutboundHandler {
        typealias OutboundIn = SSHChannelData
        var success: [Bool] = []
        func triggerUserOutboundEvent(context: ChannelHandlerContext, event: Any, promise: EventLoopPromise<Void>?) {
            switch event {
            case is ChannelSuccessEvent: success.append(true)
            case is ChannelFailureEvent: success.append(false)
            default: return context.triggerUserOutboundEvent(event, promise: promise)
            }
            promise?.succeed(())
        }
    }

    private actor Burst: ShellDelegate {
        static let size = 32 * 1024
        static let window = 64
        static let count = 2 * window + 1
        var sent = 0
        var finished = false
        var channel: Channel?

        func startShell(inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter,
                        context: SSHShellContext) async throws {
            channel = context.channel
            defer { finished = true }
            for index in 0..<Self.count {
                try await outbound.writeAndFlush(ByteBuffer(repeating: UInt8(index), count: Self.size))
                sent += 1
            }
        }

        func waitUntilBlocked() async throws {
            let deadline = ContinuousClock.now + .seconds(5)
            while sent < Self.window && !finished && .now < deadline { try await Task.sleep(for: .milliseconds(2)) }
            try #require(sent == Self.window)
            #expect(channel?.isWritable == false)
        }
    }
}

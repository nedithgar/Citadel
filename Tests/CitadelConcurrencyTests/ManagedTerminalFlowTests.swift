import NIO
import NIOConcurrencyHelpers
import NIOSSH
import Testing
@testable import Citadel

@Suite("Managed PTY flow control", .timeLimit(.minutes(1)))
struct ManagedTerminalFlowTests {
    private static let terminal = SSHChannelRequestEvent.PseudoTerminalRequest(
        wantReply: true, term: "xterm", terminalCharacterWidth: 80, terminalRowHeight: 24,
        terminalPixelWidth: 0, terminalPixelHeight: 0, terminalModes: .init([:])
    )

    @Test("A stalled consumer stops the sender, then reads three SSH windows in order")
    func pauseAndResume() async throws {
        try await withPeer { client, peer in
            try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                let remote = try await peer.shell()
                let progress = NIOLockedValueBox(0)
                // 64 packets of 32 KiB per SSH receive window, sent in 4 KiB writes.
                let window = 512
                let count = 3 * window + 1
                let sender = Task {
                    for index in 0..<count {
                        try Task.checkCancellation()
                        let bytes = ByteBuffer(repeating: UInt8(truncatingIfNeeded: index), count: 4096)
                        let data = SSHChannelData(type: index.isMultiple(of: 2) ? .channel : .stdErr,
                                                  data: .byteBuffer(bytes))
                        try await remote.writeAndFlush(data)
                        progress.withLockedValue { $0 += 1 }
                    }
                    try await remote.close()
                }
                defer { sender.cancel() }
                try await waitFor { progress.withLockedValue { $0 >= window } || !remote.isActive }
                try await Task.sleep(for: .milliseconds(75))
                try #require(remote.isActive)
                #expect(!remote.isWritable)
                #expect(progress.withLockedValue { $0 } == window)

                // Another channel must still carry traffic on this connection.
                let sibling = try await client.runCommand("probe", maximumBytes: 64, beforeDispatch: {})
                #expect(sibling.stdout == ByteBuffer(string: "probe"))
                #expect(sibling.exitStatus == 0)
                #expect(progress.withLockedValue { $0 } == window)

                var received = 0
                for try await output in stream {
                    let data: ByteBuffer
                    let isStandard: Bool
                    switch output {
                    case .stdout(let bytes): (data, isStandard) = (bytes, true)
                    case .stderr(let bytes): (data, isStandard) = (bytes, false)
                    }
                    try #require(isStandard == received.isMultiple(of: 2))
                    let expected = ByteBuffer(repeating: UInt8(truncatingIfNeeded: received), count: 4096)
                    try #require(data == expected)
                    received += 1
                }
                try await sender.value
                #expect(received == count)
                #expect(client.isConnected)
            }
        }
    }

    @Test("Cancelling a suspended read releases only its child channel")
    func cancelWaitingRead() async throws {
        try await withPeer { client, peer in
            let waiting = NIOLockedValueBox(false)
            let reader = Task {
                try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                    waiting.withLockedValue { $0 = true }
                    for try await _ in stream { Issue.record("Unexpected output") }
                }
            }
            defer { reader.cancel() }
            let remote = try await peer.shell()
            try await waitFor { waiting.withLockedValue { $0 } }
            reader.cancel()
            await #expect(throws: CancellationError.self) { try await reader.value }
            try await waitFor { !remote.isActive }
            #expect(client.isConnected)
        }
    }

    @Test("Cancellation of a separate reader does not wait for the remote shell to exit")
    func cancelChildReader() async throws {
        try await withPeer { client, peer in
            try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                let remote = try await peer.shell()
                let started = NIOLockedValueBox(false)
                let reader = Task {
                    var iterator = stream.makeAsyncIterator()
                    started.withLockedValue { $0 = true }
                    _ = try await iterator.next()
                }
                try await waitFor { started.withLockedValue { $0 } }
                let timeout = remote.eventLoop.scheduleTask(in: .seconds(5)) { remote.close(promise: nil) }
                defer { timeout.cancel() }
                try await Task.sleep(for: .milliseconds(20))
                reader.cancel()
                await #expect(throws: CancellationError.self) { try await reader.value }
                #expect(remote.isActive)
            }
        }
    }

    @Test("A remote close drains unread bytes before reporting the exit status")
    func closeWhilePaused() async throws {
        try await withPeer { client, peer in
            try await client.withManagedTerminal(Self.terminal, beforeDispatch: {}) { stream, _ in
                let remote = try await peer.shell()
                let bytes = ByteBuffer(bytes: [0, 255, 10])
                try await remote.writeAndFlush(SSHChannelData(type: .stdErr, data: .byteBuffer(bytes)))
                try await remote.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: 9))
                try await remote.close()
                var iterator = stream.makeAsyncIterator()
                guard case .stderr(let output) = try await iterator.next() else {
                    Issue.record("Missing stderr before exit")
                    return
                }
                #expect(output == bytes)
                do {
                    _ = try await iterator.next()
                    Issue.record("Missing terminal exit status")
                } catch let error as SSHClient.CommandFailed {
                    #expect(error.exitCode == 9)
                }
            }
        }
    }

    private func withPeer(_ run: @escaping @Sendable (SSHClient, TerminalPeer) async throws -> Void) async throws {
        let peer = TerminalPeer()
        try await withClientTestServer(authenticates: true, onSession: { channel in
            channel.pipeline.addHandler(peer)
        }) { server in
            var settings = server.settings()
            settings.protocolOptions = [.maximumPacketSize(32 * 1024)]
            let client = try await SSHClient.connect(to: settings)
            do {
                try await run(client, peer)
                try await client.close()
            } catch {
                try? await client.close()
                throw error
            }
        }
    }
}

private final class TerminalPeer: ChannelInboundHandler, Sendable {
    typealias InboundIn = SSHChannelData
    private let channel = NIOLockedValueBox<Channel?>(nil)

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if let request = event as? SSHChannelRequestEvent.ExecRequest {
            let channel = context.channel
            channel.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
            let reply = SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(string: request.command)))
            channel.writeAndFlush(reply, promise: nil)
            channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: 0), promise: nil)
            channel.close(promise: nil)
            return
        } else if event is SSHChannelRequestEvent.ShellRequest {
            channel.withLockedValue { $0 = context.channel }
        } else if !(event is SSHChannelRequestEvent.PseudoTerminalRequest) {
            context.fireUserInboundEventTriggered(event)
            return
        }
        context.channel.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
    }

    func shell() async throws -> Channel {
        try await waitFor { self.channel.withLockedValue { $0 != nil } }
        return try #require(channel.withLockedValue { $0 })
    }
}

private func waitFor(_ condition: @Sendable () -> Bool) async throws {
    let end = ContinuousClock.now + .seconds(5)
    while !condition(), .now < end { try await Task.sleep(for: .milliseconds(2)) }
    try #require(condition())
}

import NIO
import NIOConcurrencyHelpers
import NIOSSH
import Testing
@testable import Citadel

@Suite("SFTP startup", .timeLimit(.minutes(1)))
struct SFTPStartupTests {
    @Test("Both SSH request types negotiate SFTP v3 despite stderr diagnostics", arguments: [
        (SSHClient.SFTPServer.subsystem("custom-sftp"), Event.subsystem("custom-sftp")),
        (.command("/usr/libexec/sftp-server -P posix-rename"), .command("/usr/libexec/sftp-server -P posix-rename")),
    ])
    fileprivate func accepted(server: SSHClient.SFTPServer, event: Event) async throws {
        try await withPeer(.acceptWithDiagnostics, expecting: [event, .initialize]) { client in
            let sftp = try await client.openSFTP(server: server)
            #expect(sftp.isActive)
            #expect(!sftp.supportsAtomicReplacement)
            try await sftp.close()
        }
    }

    @Test("Rejected SSH requests close without sending INIT", arguments: [
        (SSHClient.SFTPServer.subsystem("custom-sftp"), Event.subsystem("custom-sftp")),
        (.command("/usr/libexec/sftp-server"), .command("/usr/libexec/sftp-server")),
    ])
    fileprivate func rejected(server: SSHClient.SFTPServer, event: Event) async throws {
        try await withPeer(.reject, expecting: [event]) { client in
            await #expect(throws: CitadelError.channelFailure) {
                _ = try await client.openSFTP(server: server)
            }
        }
    }

    @Test("The startup deadline covers channel creation, SSH confirmation and SFTP VERSION", arguments: [
        (Reply.delayOpen, [Event]()),
        (.ignoreRequest, [.subsystem("sftp")]),
        (.ignoreInit, [.subsystem("sftp"), .initialize]),
    ])
    fileprivate func timedOut(reply: Reply, expected: [Event]) async throws {
        try await withPeer(reply, expecting: expected) { client in
            await #expect {
                _ = try await client.openSFTP(server: .subsystem("sftp"), timeout: .seconds(1))
            } throws: { error in
                guard case SFTPError.missingResponse = error else { return false }
                return true
            }
        }
    }

    @Test("Cancelling SFTP startup releases only its child, including a late channel open", arguments: [
        (Reply.delayOpen, [Event]()),
        (.ignoreRequest, [.subsystem("sftp")]),
        (.ignoreInit, [.subsystem("sftp"), .initialize]),
    ])
    fileprivate func cancelledStartup(reply: Reply, expected: [Event]) async throws {
        let (stalls, signal) = AsyncStream.makeStream(of: Channel.self)
        try await withPeer(reply, expecting: expected, onStall: { signal.yield($0) }) { client in
            let opening = Task {
                defer { signal.finish() }
                return try await client.openSFTP()
            }
            for await remote in stalls {
                opening.cancel()
                if reply == .ignoreInit {
                    // A late VERSION cannot turn a cancelled open into a live client.
                    StartupPeer.sendVersion(3, on: remote)
                }
                break
            }
            await #expect(throws: CancellationError.self) { _ = try await opening.value }
        }
    }

    @Test("A cancelled caller opens no channel and a fresh caller can use the same SSH connection")
    func alreadyCancelled() async throws {
        try await withPeer(.acceptWithDiagnostics, expecting: [.subsystem("sftp"), .initialize]) { client in
            let cancelled = Task {
                withUnsafeCurrentTask { $0?.cancel() }
                return try await client.openSFTP()
            }
            await #expect(throws: CancellationError.self) { _ = try await cancelled.value }
            let sftp = try await client.openSFTP()
            #expect(sftp.isActive)
            try await sftp.close()
        }
    }

    @Test("A premature SFTP VERSION cannot replace SSH confirmation")
    func prematureVersion() async throws {
        try await withPeer(.prematureVersion, expecting: [.subsystem("sftp")]) { client in
            await #expect {
                _ = try await client.openSFTP()
            } throws: { error in
                guard case SFTPError.invalidResponse = error else { return false }
                return true
            }
        }
    }

    @Test("Unsupported versions preserve the negotiation error")
    func unsupportedVersion() async throws {
        try await withPeer(.unsupportedVersion, expecting: [.subsystem("sftp"), .initialize]) { client in
            await #expect {
                _ = try await client.openSFTP()
            } throws: { error in
                guard case SFTPError.unsupportedVersion(.unsupported(4)) = error else { return false }
                return true
            }
        }
    }

    @Test("EOF during negotiation fails without waiting for the startup deadline")
    func earlyEOF() async throws {
        try await withPeer(.eof, expecting: [.subsystem("sftp"), .initialize]) { client in
            await #expect {
                _ = try await client.openSFTP()
            } throws: { error in
                guard case SFTPError.connectionClosed = error else { return false }
                return true
            }
        }
    }

    private func withPeer(
        _ reply: Reply, expecting expected: [Event], onStall: @escaping @Sendable (Channel) -> Void = { _ in },
        _ run: @escaping @Sendable (SSHClient) async throws -> Void
    ) async throws {
        let peer = StartupPeer(reply: reply, onStall: onStall)
        let remote = NIOLockedValueBox<Channel?>(nil)
        let activation = NIOLockedValueBox<EventLoopPromise<Void>?>(nil)
        try await withClientTestServer(authenticates: true, onSession: { channel in
            remote.withLockedValue {
                #expect($0 == nil)
                $0 = channel
            }
            let gate = channel.eventLoop.makePromise(of: Void.self)
            if reply == .delayOpen {
                activation.withLockedValue { $0 = gate }
                onStall(channel)
            } else {
                gate.succeed(())
            }
            // A regression must fail the test even if the client is stuck awaiting a NIO future.
            let watchdog = channel.eventLoop.scheduleTask(in: .seconds(5)) {
                Issue.record("SFTP child channel was not closed by the client")
                gate.succeed(())
                channel.close(promise: nil)
            }
            channel.closeFuture.whenComplete { _ in watchdog.cancel() }
            return channel.pipeline.addHandler(peer).flatMap { gate.futureResult }
        }) { server in
            let client = try await SSHClient.connect(to: server.settings())
            do {
                try await run(client)
                // Release a delayed open only after startup has returned to its caller.
                activation.withLockedValue { $0 }?.succeed(())
                let child = try #require(remote.withLockedValue { $0 })
                try await child.closeFuture.get()
                #expect(peer.events.withLockedValue { $0 } == expected)
                #expect(client.isConnected)
                try await client.close()
            } catch {
                activation.withLockedValue { $0 }?.succeed(())
                try? await client.close()
                throw error
            }
        }
    }
}

private enum Reply: Sendable {
    case acceptWithDiagnostics, reject, delayOpen, ignoreRequest, ignoreInit, prematureVersion, unsupportedVersion, eof
}

private enum Event: Equatable, Sendable {
    case subsystem(String), command(String), initialize
}

private final class StartupPeer: ChannelInboundHandler, Sendable {
    typealias InboundIn = SSHChannelData
    let reply: Reply
    let events = NIOLockedValueBox<[Event]>([])
    let onStall: @Sendable (Channel) -> Void

    init(reply: Reply, onStall: @escaping @Sendable (Channel) -> Void) {
        self.reply = reply
        self.onStall = onStall
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let request as SSHChannelRequestEvent.SubsystemRequest:
            #expect(request.wantReply)
            events.withLockedValue { $0.append(.subsystem(request.subsystem)) }
        case let request as SSHChannelRequestEvent.ExecRequest:
            #expect(request.wantReply)
            events.withLockedValue { $0.append(.command(request.command)) }
        default:
            return context.fireUserInboundEventTriggered(event)
        }

        switch reply {
        case .ignoreRequest: onStall(context.channel)
        case .delayOpen: break
        case .reject: context.channel.triggerUserOutboundEvent(ChannelFailureEvent(), promise: nil)
        case .prematureVersion: Self.sendVersion(3, on: context.channel)
        default: context.channel.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let packet = unwrapInboundIn(data)
        guard case .channel = packet.type, case .byteBuffer(let bytes) = packet.data else {
            Issue.record("Unexpected SSH data")
            return
        }
        #expect(bytes == ByteBuffer(bytes: [0, 0, 0, 5, 1, 0, 0, 0, 3]))
        events.withLockedValue { $0.append(.initialize) }
        switch reply {
        case .ignoreInit: onStall(context.channel)
        case .acceptWithDiagnostics:
            let diagnostic = SSHChannelData(type: .stdErr, data: .byteBuffer(ByteBuffer(string: "session opened\n")))
            context.channel.writeAndFlush(diagnostic, promise: nil)
            Self.sendVersion(3, on: context.channel)
        case .unsupportedVersion:
            Self.sendVersion(4, on: context.channel)
        case .eof:
            context.channel.close(mode: .output, promise: nil)
        default: break
        }
    }

    static func sendVersion(_ version: UInt8, on channel: Channel) {
        let packet = ByteBuffer(bytes: [0, 0, 0, 5, 2, 0, 0, 0, version])
        channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(packet)), promise: nil)
    }
}

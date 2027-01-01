@testable import Citadel
import NIO
import NIOSSH
import Testing

@Suite("SSH subsystem requests")
struct SubsystemRequestTests {
    private struct SFTP: SFTPDelegate {}

    @Test("The client receives SSH rejection and can open another session on the connection")
    func rejectionOverSSH() async throws {
        let key = NIOSSHPrivateKey(p521Key: .init())
        let server = try await SSHServer.host(
            host: "127.0.0.1", port: 0, hostKeys: [key],
            authenticationDelegate: AuthDelegate(supportedAuthenticationMethods: .password) { _, promise in
                promise.succeed(.success)
            },
            group: .singleton
        )
        defer { server.channel.close(promise: nil) }
        let client = try await SSHClient.connect(
            host: "127.0.0.1", port: try #require(server.channel.localAddress?.port),
            authenticationMethod: .passwordBased(username: "test", password: "test"),
            hostKeyValidator: .trustedKeys([key.publicKey]), reconnect: .never
        )
        defer { client.session.channel.close(promise: nil) }
        await #expect(throws: CitadelError.channelFailure) {
            _ = try await client.openSFTP(server: .subsystem("sftp"), timeout: .seconds(2))
        }
        server.enableSFTP(withDelegate: SFTP())
        await #expect(throws: CitadelError.channelFailure) {
            _ = try await client.openSFTP(server: .subsystem("unknown"), timeout: .seconds(2))
        }
        let sftp = try await client.openSFTP()
        #expect(sftp.isActive)
        try await sftp.close()
    }

    @Test("Disabled SFTP and unknown names leave the session available", arguments: [true, false])
    func unavailable(wantReply: Bool) throws {
        try withSession(sftp: nil) { channel, replies in
            request("sftp", wantReply: wantReply, on: channel)
            #expect(replies.events == (wantReply ? [.failure] : []))
            try #require(channel.isActive)

            request("unknown", wantReply: wantReply, on: channel)
            #expect(replies.events == (wantReply ? [.failure, .failure] : []))
            #expect(channel.isActive)
        }
    }

    @Test("A rejected request can be retried and successful SFTP starts exactly once", arguments: [true, false])
    func retry(wantReply: Bool) throws {
        try withSession(sftp: SFTP()) { channel, replies in
            request("unknown", wantReply: true, on: channel)
            #expect(replies.events == [.failure])
            try #require(channel.isActive)

            request("sftp", wantReply: wantReply, on: channel)
            let expected: [Reply] = wantReply ? [.failure, .success] : [.failure]
            #expect(replies.events == expected)
            try #require(channel.isActive)

            request("sftp", wantReply: true, on: channel)
            request("sftp", wantReply: false, on: channel)
            #expect(replies.events == expected + [.failure])

            // A duplicate must leave the original subsystem able to answer INIT.
            try sendPacket(type: .initialize, on: channel)
            let response = try #require(try channel.readOutbound(as: SSHChannelData.self))
            guard case .byteBuffer(let bytes) = response.data else {
                Issue.record("Expected SSH_FXP_VERSION")
                return
            }
            #expect(bytes == ByteBuffer(bytes: [0, 0, 0, 5, 2, 0, 0, 0, 3]))
            #expect(replies.events == expected + [.failure])
        }
    }

    @Test("An invalid client packet does not send another SSH reply", arguments: [true, false])
    func invalidPacket(wantReply: Bool) throws {
        try withSession(sftp: SFTP()) { channel, replies in
            request("sftp", wantReply: wantReply, on: channel)
            try #require(channel.isActive)
            // Only servers send SSH_FXP_VERSION.
            try sendPacket(type: .version, on: channel)
            #expect(replies.events == (wantReply ? [.success] : []))
            #expect(!channel.isActive)
        }
    }

    @Test("A failed reply write closes the child without a second reply", arguments: ["sftp", "unknown"])
    func failedReplyWrite(subsystem: String) throws {
        try withSession(sftp: SFTP()) { channel, replies in
            replies.failWrites = true
            request(subsystem, wantReply: true, on: channel)
            #expect(replies.events == (subsystem == "sftp" ? [.success] : [.failure]))
            #expect(!channel.isActive)
        }
    }

    @Test("Only the accepted subsystem receives data and EOF")
    func subsystemOwnsChannel() throws {
        try withSession(sftp: SFTP()) { channel, replies in
            request("unknown", wantReply: false, on: channel)
            try sendPacket(type: .initialize, on: channel)
            request("sftp", wantReply: true, on: channel)
            // Data sent to a rejected subsystem must not be replayed on retry.
            #expect(try channel.readOutbound(as: SSHChannelData.self) == nil)
            channel.pipeline.syncOperations.fireUserInboundEventTriggered(
                SSHChannelRequestEvent.ExecRequest(command: "unused", wantReply: true)
            )
            channel.pipeline.syncOperations.fireUserInboundEventTriggered(
                SSHChannelRequestEvent.ShellRequest(wantReply: true)
            )
            #expect(replies.events == [.success, .failure, .failure])
            try #require(channel.isActive)
            channel.pipeline.syncOperations.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
            #expect(!channel.isActive)
        }
    }

    private func withSession(sftp: SFTPDelegate?, run: (EmbeddedChannel, Replies) throws -> Void) throws {
        let replies = Replies()
        let channel = EmbeddedChannel(handler: replies)
        defer { #expect(throws: Never.self) { _ = try channel.finish(acceptAlreadyClosed: true) } }
        let delegate = CitadelServerDelegate()
        delegate.sftp = sftp
        try delegate.initializeSshChildChannel(channel, .session, username: "test").wait()
        try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 22)).wait()
        try run(channel, replies)
    }

    private func request(_ name: String, wantReply: Bool, on channel: EmbeddedChannel) {
        let event = SSHChannelRequestEvent.SubsystemRequest(subsystem: name, wantReply: wantReply)
        channel.pipeline.syncOperations.fireUserInboundEventTriggered(event)
    }

    private func sendPacket(type: SFTPMessageType, on channel: EmbeddedChannel) throws {
        let packet = ByteBuffer(bytes: [0, 0, 0, 5, type.rawValue, 0, 0, 0, 3])
        try channel.writeInbound(SSHChannelData(type: .channel, data: .byteBuffer(packet)))
    }

    private enum Reply { case success, failure }

    private final class Replies: ChannelOutboundHandler {
        typealias OutboundIn = SSHChannelData
        var events: [Reply] = []
        var failWrites = false

        func triggerUserOutboundEvent(context: ChannelHandlerContext, event: Any, promise: EventLoopPromise<Void>?) {
            switch event {
            case is ChannelSuccessEvent: events.append(.success)
            case is ChannelFailureEvent: events.append(.failure)
            default: return context.triggerUserOutboundEvent(event, promise: promise)
            }
            if failWrites {
                promise?.fail(ChannelError.ioOnClosedChannel)
            } else {
                promise?.succeed(())
            }
        }
    }
}

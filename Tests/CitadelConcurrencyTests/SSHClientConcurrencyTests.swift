// Compile these behavioral tests in Swift 6 to enforce the public Sendable contract.
import Crypto
import NIO
import NIOConcurrencyHelpers
import NIOSSH
import Testing
@testable import Citadel

@Suite("SSH client concurrency", .timeLimit(.minutes(1)))
struct SSHClientConcurrencyTests {
    @Test("Concurrent close and callback registration share one synchronized lifecycle")
    func concurrentCloseIsIdempotent() async throws {
        try await withClientTestServer { server in
            let session = try await server.makeSession()
            let client = SSHClient(session: session, settings: server.settings())
            let count = NIOLockedValueBox(0)
            let disconnected = session.channel.eventLoop.makePromise(of: Void.self)
            let callback: @Sendable () -> Void = {
                count.withLockedValue { $0 += 1 }
                disconnected.succeed(())
            }
            client.onDisconnect(perform: callback)
            try await withThrowingTaskGroup(of: Void.self) { group in
                for _ in 0..<32 {
                    group.addTask {
                        client.onDisconnect(perform: callback)
                        _ = client.isConnected
                        _ = client.eventLoop
                        try await client.close()
                    }
                }
                try await group.waitForAll()
            }
            try await disconnected.futureResult.get()
            try await client.close()
            #expect(count.withLockedValue { $0 } == 1)
            #expect(!client.isConnected)
        }
    }

    @Test("Disconnect callbacks can reenter the client without holding its state lock")
    func disconnectCallbackCanReenter() async throws {
        try await withClientTestServer { server in
            let session = try await server.makeSession()
            let client = SSHClient(session: session, settings: server.settings())
            let disconnected = session.channel.eventLoop.makePromise(of: Void.self)
            client.onDisconnect {
                #expect(!client.isConnected)
                client.onDisconnect {}
                disconnected.succeed(())
            }
            try await client.close()
            try await disconnected.futureResult.get()
        }
    }

    @Test("Close rejects and closes a reconnect that finishes after cancellation")
    func lateReconnectCannotReopenClosedClient() async throws {
        try await withClientTestServer { server in
            let initial = try await server.makeSession()
            let replacement = try await server.makeSession()
            let entered = initial.channel.eventLoop.makePromise(of: Void.self)
            let result = initial.channel.eventLoop.makePromise(of: SSHClientSession.self)
            var settings = server.settings()
            settings.connectTimeout = .seconds(7)
            settings.protocolOptions = [.maximumPacketSize(64 * 1024)]
            var algorithms = SSHAlgorithms()
            algorithms.transportProtectionSchemes = .add([AES128CTR.self])
            settings.algorithms = algorithms
            let client = SSHClient(session: initial, settings: settings,
                                   reconnect: .always(to: "reconnect.example", port: 2202)) { attempt in
                #expect(attempt.host == "reconnect.example" && attempt.port == 2202)
                #expect(attempt.connectTimeout == .seconds(7))
                #expect(attempt.protocolOptions == [.maximumPacketSize(64 * 1024)])
                #expect(attempt.group.any() === initial.channel.eventLoop)
                guard case .add(let algorithms) = attempt.algorithms.transportProtectionSchemes else {
                    Issue.record("Reconnect lost the configured algorithms")
                    throw ClientTestError.unexpectedConfiguration
                }
                #expect(algorithms.map { $0.cipherName } == ["aes128-ctr"])
                entered.succeed(())
                // Deliberately ignore cancellation to exercise a late success.
                return try await result.futureResult.get()
            }
            initial.channel.close(promise: nil)
            try await entered.futureResult.get()
            try await client.close()
            result.succeed(replacement)
            try await replacement.channel.closeFuture.get()
            #expect(client.session === initial)
            #expect(!client.isConnected)
        }
    }

    @Test("A pending reconnect does not retain an abandoned client")
    func reconnectDoesNotRetainClient() async throws {
        try await withClientTestServer { server in
            let initial = try await server.makeSession()
            let replacement = try await server.makeSession()
            let entered = initial.channel.eventLoop.makePromise(of: Void.self)
            let result = initial.channel.eventLoop.makePromise(of: SSHClientSession.self)
            var client: SSHClient? = SSHClient(session: initial, settings: server.settings(),
                                              reconnect: .once(to: "unused", port: 22)) { _ in
                entered.succeed(())
                return try await result.futureResult.get()
            }
            let observed = WeakClientReference(client)
            initial.channel.close(promise: nil)
            try await entered.futureResult.get()
            client = nil
            #expect(observed.value == nil)
            result.succeed(replacement)
            try await replacement.channel.closeFuture.get()
        }
    }

    @Test("Reconnect creates a fresh authentication delegate on the channel event loop")
    func reconnectUsesFreshAuthentication() async throws {
        try await withClientTestServer(authenticates: true) { server in
            let calls = NIOLockedValueBox(0)
            let factory: @Sendable () -> SSHAuthenticationMethod = {
                calls.withLockedValue { $0 += 1 }
                return .passwordBased(username: "test", password: "test-only")
            }
            let client = try await SSHClient.connect(host: "127.0.0.1", port: server.port,
                authenticationMethod: factory(), hostKeyValidator: .acceptAnything(),
                reconnect: .once, group: server.group)
            #expect(calls.withLockedValue { $0 } == 1)
            let initial = client.session
            initial.channel.close(promise: nil)
            try await waitUntil { client.session !== initial && client.isConnected }
            #expect(calls.withLockedValue { $0 } == 2)
            #expect(client.session.channel.eventLoop === initial.channel.eventLoop)
            try await client.close()
        }
    }

    @Test("Jump authentication is installed before the peer receives the channel-open request")
    func jumpInstallsAuthenticationBeforeOpeningChannel() async throws {
        let factoryCalls = NIOLockedValueBox(0)
        let openedChannels = NIOLockedValueBox(0)
        try await withClientTestServer(authenticates: true, acceptsJumps: true, onJump: {
            #expect(factoryCalls.withLockedValue { $0 } == 1)
            openedChannels.withLockedValue { $0 += 1 }
        }) { server in
            let parent = try await SSHClient.connect(to: server.settings())
            var target = server.settings()
            target.authenticationMethod = {
                factoryCalls.withLockedValue { $0 += 1 }
                return .passwordBased(username: "nested", password: "test-only")
            }
            do {
                let nested = try await parent.jump(to: target)
                #expect(openedChannels.withLockedValue { $0 } == 1)
                #expect(factoryCalls.withLockedValue { $0 } == 1)
                #expect(nested.isConnected && parent.isConnected)
                try await nested.close()
                #expect(parent.isConnected)
                try await parent.close()
            } catch {
                try? await parent.close()
                throw error
            }
        }
    }

    @Test("Cancellation closes an in-flight handshake and evaluates its factory once",
          arguments: [false, true])
    func cancellationClosesHandshake(existingChannel: Bool) async throws {
        try await withClientTestServer { server in
            let loop = server.group.next()
            let started = loop.makePromise(of: Void.self)
            let calls = NIOLockedValueBox(0)
            var settings = SSHClientSettings(host: "127.0.0.1", port: server.port,
                authenticationMethod: {
                    #expect(loop.inEventLoop)
                    calls.withLockedValue { $0 += 1 }
                    started.succeed(())
                    return .passwordBased(username: "test", password: "test-only")
                }, hostKeyValidator: .acceptAnything())
            settings.group = loop
            let capturedSettings = settings
            let channel = existingChannel ? try await server.makeChannel(on: loop) : nil
            let operation = Task {
                if let channel { return try await SSHClient.connect(on: channel, settings: capturedSettings) }
                return try await SSHClient.connect(to: capturedSettings)
            }
            try await started.futureResult.get()
            operation.cancel()
            await #expect(throws: CancellationError.self) { _ = try await operation.value }
            if let channel {
                try await channel.closeFuture.get()
                #expect(!channel.isActive)
            }
            #expect(calls.withLockedValue { $0 } == 1)
        }
    }

    @Test("Cancellation closes every address candidate, including an earlier winner",
          arguments: [false, true])
    func cancellationClosesEveryAddressCandidate(laterCandidateAlreadyClosed: Bool) async throws {
        try await withClientTestServer { server in
            let loop = server.group.next()
            let winner = try await server.makeChannel(on: loop)
            defer { winner.close(promise: nil) }
            let laterCandidate = try await server.makeChannel(on: loop)
            defer { laterCandidate.close(promise: nil) }
            let pending = PendingSSHClientConnection()
            #expect(pending.register(winner))
            #expect(pending.register(laterCandidate))

            // A multi-address bootstrap can register a later candidate before the
            // earlier channel wins, then close the loser during its own cleanup.
            if laterCandidateAlreadyClosed {
                try await laterCandidate.close()
            }

            pending.cancel()
            // Both closes are queued on this loop before the snapshot, so the
            // regression can fail immediately without waiting for a leaked socket.
            let (winnerActive, laterCandidateActive) = try await loop.submit {
                (winner.isActive, laterCandidate.isActive)
            }.get()
            #expect(!winnerActive)
            #expect(!laterCandidateActive)
        }
    }

    @Test("Cancellation after handoff leaves the winning session open")
    func completedConnectionIsNotCancelled() async throws {
        try await withClientTestServer { server in
            let loop = server.group.next()
            let winner = try await server.makeChannel(on: loop)
            defer { winner.close(promise: nil) }
            let laterCandidate = try await server.makeChannel(on: loop)
            defer { laterCandidate.close(promise: nil) }
            let pending = PendingSSHClientConnection()
            #expect(pending.register(winner))
            #expect(pending.register(laterCandidate))
            try await laterCandidate.close()

            #expect(pending.finish())
            pending.cancel()

            let winnerActive = try await loop.submit { winner.isActive }.get()
            #expect(winnerActive)
        }
    }

    @Test("A previously cancelled caller closes its provided channel")
    func alreadyCancelledConnectionClosesChannel() async throws {
        try await withClientTestServer { server in
            let channel = try await server.makeChannel()
            let operation = Task {
                withUnsafeCurrentTask { $0?.cancel() }
                return try await SSHClient.connect(on: channel, settings: server.settings())
            }
            await #expect(throws: CancellationError.self) { _ = try await operation.value }
            try await channel.closeFuture.get()
            #expect(!channel.isActive)
        }
    }

    @Test("A throwing authentication factory propagates its error and closes the channel")
    func authenticationFactoryFailureClosesChannel() async throws {
        try await withClientTestServer { server in
            let channel = try await server.makeChannel()
            let settings = SSHClientSettings(host: "127.0.0.1", port: server.port,
                authenticationMethod: {
                    #expect(channel.eventLoop.inEventLoop)
                    throw ClientTestError.unexpectedConfiguration
                }, hostKeyValidator: .acceptAnything())
            await #expect(throws: ClientTestError.self) {
                _ = try await SSHClient.connect(on: channel, settings: settings)
            }
            try await channel.closeFuture.get()
            #expect(!channel.isActive)
        }
    }

    @Test("Close cancels an always-reconnect task after failed attempts")
    func closeCancelsRetryLoop() async throws {
        try await withClientTestServer { server in
            let initial = try await server.makeSession()
            let attempts = NIOLockedValueBox(0)
            let entered = initial.channel.eventLoop.makePromise(of: Void.self)
            let cancelled = initial.channel.eventLoop.makePromise(of: Void.self)
            let release = initial.channel.eventLoop.makePromise(of: SSHClientSession.self)
            let client = SSHClient(session: initial, settings: server.settings(),
                                   reconnect: .always(to: "unused", port: 22)) { _ in
                let count = attempts.withLockedValue { $0 += 1; return $0 }
                if count == 1 { throw ClientTestError.unexpectedConfiguration }
                #expect(count == 2)
                return try await withTaskCancellationHandler {
                    entered.succeed(())
                    return try await release.futureResult.get()
                } onCancel: {
                    cancelled.succeed(())
                }
            }
            initial.channel.close(promise: nil)
            try await entered.futureResult.get()
            try await client.close()
            try await cancelled.futureResult.get()
            release.fail(ClientTestError.unexpectedConfiguration)
            #expect(attempts.withLockedValue { $0 } == 2)
            #expect(!client.isConnected)
        }
    }
}

private enum ClientTestError: Error { case unexpectedConfiguration }

private final class WeakClientReference {
    weak var value: SSHClient?
    init(_ value: SSHClient?) { self.value = value }
}

private func waitUntil(_ condition: @Sendable () -> Bool) async throws {
    let deadline = ContinuousClock.now + .seconds(5)
    while !condition(), ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(1))
    }
    try #require(condition())
}

private struct ClientTestAuthenticator: NIOSSHServerUserAuthenticationDelegate, Sendable {
    let supportedAuthenticationMethods: NIOSSHAvailableUserAuthenticationMethods = [.password]
    func requestReceived(request: NIOSSHUserAuthenticationRequest,
                         responsePromise: EventLoopPromise<NIOSSHUserAuthenticationOutcome>) {
        responsePromise.succeed(.success)
    }
}

final class ClientTestServer: Sendable {
    let group: MultiThreadedEventLoopGroup
    let listener: Channel
    var port: Int { listener.localAddress!.port! }

    init(group: MultiThreadedEventLoopGroup, listener: Channel) {
        self.group = group
        self.listener = listener
    }

    func settings() -> SSHClientSettings {
        var settings = SSHClientSettings(host: "127.0.0.1", port: port,
            authenticationMethod: { .passwordBased(username: "test", password: "test-only") },
            hostKeyValidator: .acceptAnything())
        settings.group = group
        return settings
    }

    func makeChannel(on loop: EventLoop? = nil) async throws -> Channel {
        try await ClientBootstrap(group: loop ?? group.any()).connect(host: "127.0.0.1", port: port).get()
    }

    func makeSession() async throws -> SSHClientSession {
        let channel = try await makeChannel()
        return try await channel.eventLoop.submit {
            let configuration = SSHClientConfiguration(
                userAuthDelegate: SSHAuthenticationMethod.passwordBased(username: "test", password: "test-only"),
                serverAuthDelegate: SSHHostKeyValidator.acceptAnything())
            let handler = NIOSSHHandler(role: .client(configuration), allocator: channel.allocator,
                inboundChildChannelInitializer: { channel, _ in channel.eventLoop.makeSucceededVoidFuture() })
            return SSHClientSession(channel: channel, inboundChannelHandler: SSHClientInboundChannelHandler(), sshHandler: handler)
        }.get()
    }
}

func withClientTestServer(
    authenticates: Bool = false,
    acceptsJumps: Bool = false,
    onJump: @escaping @Sendable () -> Void = {},
    onSession: (@Sendable (Channel) -> EventLoopFuture<Void>)? = nil,
    _ body: @Sendable (ClientTestServer) async throws -> Void
) async throws {
    let group = MultiThreadedEventLoopGroup(numberOfThreads: 2)
    do {
        let key = NIOSSHPrivateKey(ed25519Key: Curve25519.Signing.PrivateKey())
        let listener = try await ServerBootstrap(group: group).childChannelInitializer { channel in
            guard authenticates else { return channel.eventLoop.makeSucceededVoidFuture() }
            do {
                let configuration = SSHServerConfiguration(hostKeys: [key], userAuthDelegate: ClientTestAuthenticator())
                try channel.pipeline.syncOperations.addHandler(NIOSSHHandler(
                    role: .server(configuration), allocator: channel.allocator,
                    inboundChildChannelInitializer: { channel, type in
                        if case .session = type, let onSession { return onSession(channel) }
                        guard acceptsJumps, case .directTCPIP = type else {
                            return channel.eventLoop.makeSucceededVoidFuture()
                        }
                        onJump()
                        do {
                            let nestedConfiguration = SSHServerConfiguration(
                                hostKeys: [key], userAuthDelegate: ClientTestAuthenticator())
                            try channel.pipeline.syncOperations.addHandlers(
                                DataToBufferCodec(),
                                NIOSSHHandler(role: .server(nestedConfiguration), allocator: channel.allocator,
                                    inboundChildChannelInitializer: { channel, _ in
                                        channel.eventLoop.makeSucceededVoidFuture()
                                    }))
                            return channel.eventLoop.makeSucceededVoidFuture()
                        } catch { return channel.eventLoop.makeFailedFuture(error) }
                    }))
                return channel.eventLoop.makeSucceededVoidFuture()
            } catch { return channel.eventLoop.makeFailedFuture(error) }
        }.bind(host: "127.0.0.1", port: 0).get()
        do {
            try await body(ClientTestServer(group: group, listener: listener))
            try await listener.close()
        } catch {
            listener.close(promise: nil)
            throw error
        }
        try await group.shutdownGracefully()
    } catch {
        try? await group.shutdownGracefully()
        throw error
    }
}

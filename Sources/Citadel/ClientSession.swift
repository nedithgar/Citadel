import NIO
import NIOSSH
import Logging
import NIOConcurrencyHelpers

final class SSHClientInboundChannelHandler: Sendable {
    typealias TCPIPForwardHandler = @Sendable (Channel, SSHChannelType.ForwardedTCPIP) -> EventLoopFuture<Void>
    let forwardedTCPIPHosts = NIOLockedValueBox(
        [SSHRemotePortForward: TCPIPForwardHandler]()
    )

    init() {}

    enum HandleRegistrationResult: Error {
        case success
        case alreadyRegistered
    }

    nonisolated func registerForwardedTCPIP(host: String, port: Int, handler: @escaping TCPIPForwardHandler) -> HandleRegistrationResult {
        let bound = SSHRemotePortForward(
            host: host,
            boundPort: port
        )
        return forwardedTCPIPHosts.withLockedValue { hosts in
            if hosts.keys.contains(bound) {
                return .alreadyRegistered
            }
            hosts[bound] = handler
            return .success
        }
    }

    nonisolated func unregisterForwardedTCPIP(host: String, port: Int) {
        let bound = SSHRemotePortForward(
            host: host,
            boundPort: port
        )
        forwardedTCPIPHosts.withLockedValue { hosts in
            _ = hosts.removeValue(forKey: bound)
        }
    }

    nonisolated func handleChannel(channel: Channel, channelType: SSHChannelType) -> EventLoopFuture<Void> {
        switch channelType {
        case .session:
            return channel.eventLoop.makeFailedFuture(CitadelError.unsupported)
        case .directTCPIP:
            return channel.eventLoop.makeFailedFuture(CitadelError.unsupported)
        case .forwardedTCPIP(let forwardedTCPIP):
            let bound = SSHRemotePortForward(host: forwardedTCPIP.listeningHost, boundPort: forwardedTCPIP.listeningPort)
            let handler = forwardedTCPIPHosts.withLockedValue { $0[bound] }
            guard let handler else {
                return channel.eventLoop.makeFailedFuture(CitadelError.channelCreationFailed)
            }
            return handler(channel, forwardedTCPIP)
        }
    }
}

final class ClientHandshakeHandler: ChannelInboundHandler, Sendable {
    typealias InboundIn = Any

    private let promise: EventLoopPromise<Void>
    let logger = Logger(label: "nl.orlandos.citadel.handshake")

    /// A future that will be fulfilled when the handshake is complete.
    public var authenticated: EventLoopFuture<Void> {
        promise.futureResult
    }

    init(eventLoop: EventLoop, loginTimeout: TimeAmount) {
        let promise = eventLoop.makePromise(of: Void.self)
        self.promise = promise

        eventLoop.scheduleTask(deadline: .now() + loginTimeout) {
            promise.fail(ChannelError.connectTimeout(loginTimeout))
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        if event is UserAuthSuccessEvent {
            self.promise.succeed(())
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: any Error) {
        self.promise.fail(error)
    }

    func channelInactive(context: ChannelHandlerContext) {
        promise.fail(ChannelError.eof)
        context.fireChannelInactive()
    }
    
    deinit {
        struct Disconnected: Error {}
        self.promise.fail(Disconnected())
    }
}

public struct SSHClientSettings: Sendable {
    public var host: String
    public var port: Int
    /// Creates fresh, connection-local authentication state on the channel's event loop.
    public var authenticationMethod: @Sendable () throws -> SSHAuthenticationMethod
    public var hostKeyValidator: SSHHostKeyValidator
    public var algorithms: SSHAlgorithms = SSHAlgorithms()
    public var protocolOptions: Set<SSHProtocolOption> = []
    public var group: EventLoopGroup = MultiThreadedEventLoopGroup.singleton
    internal var channelHandlers: [ChannelHandler & Sendable] = []
    public var connectTimeout: TimeAmount = .seconds(30)

    public init(
        host: String,
        port: Int = 22,
        authenticationMethod: @Sendable @escaping () throws -> SSHAuthenticationMethod,
        hostKeyValidator: SSHHostKeyValidator
    ) {
        self.host = host
        self.port = port
        self.authenticationMethod = authenticationMethod
        self.hostKeyValidator = hostKeyValidator
    }
}

final class SSHClientSession: Sendable {
    let channel: Channel
    let sshHandler: NIOLoopBoundBox<NIOSSHHandler>
    let inboundChannelHandler: SSHClientInboundChannelHandler
    
    init(channel: Channel, inboundChannelHandler: SSHClientInboundChannelHandler, sshHandler: NIOSSHHandler) {
        self.channel = channel
        self.inboundChannelHandler = inboundChannelHandler
        self.sshHandler = NIOLoopBoundBox(sshHandler, eventLoop: channel.eventLoop)
    }
    
    /// Creates a new SSH session on the given channel. This allows you to use an existing channel for the SSH session.
    /// - authenticationMethod: The authentication method to use, see `SSHAuthenticationMethod`.
    /// - hostKeyValidator: The host key validator to use, see `SSHHostKeyValidator`.
    /// - algorithms: The algorithms to use, will use the default algorithms if not specified.
    /// - protocolOptions: The protocol options to use, will use the default options if not specified.
    /// - group: The event loop group to use, will use a new group with one thread if not specified.
    static func addHandlers(
        on channel: Channel,
        authenticationMethod: @escaping @Sendable @autoclosure () throws -> SSHAuthenticationMethod,
        inboundChannelHandler: SSHClientInboundChannelHandler,
        hostKeyValidator: SSHHostKeyValidator,
        algorithms: SSHAlgorithms = SSHAlgorithms(),
        protocolOptions: Set<SSHProtocolOption> = []
    ) -> EventLoopFuture<Void> {
        var settings = SSHClientSettings(host: "127.0.0.1", authenticationMethod: authenticationMethod,
                                         hostKeyValidator: hostKeyValidator)
        settings.algorithms = algorithms
        settings.protocolOptions = protocolOptions
        return addHandlers(
            on: channel,
            inboundChannelHandler: inboundChannelHandler,
            settings: settings
        )
    }

    /// Creates a new SSH session on the given channel. This allows you to use an existing channel for the SSH session.
    /// - channel: The channel to use for the SSH session, could be an existing TCP socket or proxy connection.
    /// - settings: The settings to use for the SSH session.
    static func addHandlers(
        on channel: Channel,
        inboundChannelHandler: SSHClientInboundChannelHandler,
        settings: SSHClientSettings
    ) -> EventLoopFuture<Void> {
        guard channel.eventLoop.inEventLoop else {
            return channel.eventLoop.flatSubmit {
                addHandlers(on: channel, inboundChannelHandler: inboundChannelHandler, settings: settings)
            }
        }
        let handshakeHandler = ClientHandshakeHandler(
            eventLoop: channel.eventLoop,
            loginTimeout: .seconds(10)
        )
        do {
            var clientConfiguration = SSHClientConfiguration(
                userAuthDelegate: try settings.authenticationMethod(),
                serverAuthDelegate: settings.hostKeyValidator
            )
            settings.algorithms.apply(to: &clientConfiguration)
            for option in settings.protocolOptions {
                option.apply(to: &clientConfiguration)
            }
            try channel.pipeline.syncOperations.addHandlers(
                NIOSSHHandler(
                    role: .client(clientConfiguration),
                    allocator: channel.allocator,
                    inboundChildChannelInitializer: { channel, channelType in
                        return inboundChannelHandler.handleChannel(channel: channel, channelType: channelType)
                    }
                ),
                handshakeHandler
            )
            return channel.eventLoop.makeSucceededVoidFuture()
        } catch {
            return channel.eventLoop.makeFailedFuture(error)
        }
    }

    /// Creates a new SSH session on a new channel. This will connect to the given host and port.
    /// - settings: The settings to use for the SSH session.
    static func connect(
        settings: SSHClientSettings
    ) async throws -> SSHClientSession {
        let eventLoop = settings.group.any()
        let inboundChannelHandler = SSHClientInboundChannelHandler()
        let pending = PendingSSHClientConnection()
        let bootstrap = ClientBootstrap(group: eventLoop).channelInitializer { channel in
            guard pending.register(channel) else {
                channel.close(promise: nil)
                return channel.eventLoop.makeFailedFuture(CancellationError())
            }
            return Self.addHandlers(on: channel, inboundChannelHandler: inboundChannelHandler, settings: settings)
        }
        .connectTimeout(settings.connectTimeout)
//        .channelOption(ChannelOptions.autoRead, value: true)
        .channelOption(ChannelOptions.socket(SocketOptionLevel(SOL_SOCKET), SO_REUSEADDR), value: 1)
        .channelOption(ChannelOptions.socket(SocketOptionLevel(IPPROTO_TCP), TCP_NODELAY), value: 1)
        
        return try await withTaskCancellationHandler {
            do {
                try Task.checkCancellation()
                let session = try await bootstrap.connect(host: settings.host, port: settings.port).flatMap { channel in
                    authenticatedSession(on: channel, inboundChannelHandler: inboundChannelHandler)
                }.get()
                guard pending.finish() else { throw CancellationError() }
                return session
            } catch {
                pending.cancel()
                if Task.isCancelled { throw CancellationError() }
                throw error
            }
        } onCancel: {
            pending.cancel()
        }
    }

    static func connect(on channel: Channel, settings: SSHClientSettings) async throws -> SSHClientSession {
        let inboundChannelHandler = SSHClientInboundChannelHandler()
        return try await withPendingChannel(channel) {
            addHandlers(on: channel, inboundChannelHandler: inboundChannelHandler, settings: settings)
                .flatMap { authenticatedSession(on: channel, inboundChannelHandler: inboundChannelHandler) }
        }
    }

    /// The jump channel installs handlers in its initializer, before it can receive data.
    static func authenticate(
        on channel: Channel,
        inboundChannelHandler: SSHClientInboundChannelHandler
    ) async throws -> SSHClientSession {
        try await withPendingChannel(channel) {
            authenticatedSession(on: channel, inboundChannelHandler: inboundChannelHandler)
        }
    }

    private static func withPendingChannel(
        _ channel: Channel,
        operation: @Sendable () -> EventLoopFuture<SSHClientSession>
    ) async throws -> SSHClientSession {
        let pending = PendingSSHClientConnection()
        _ = pending.register(channel)
        return try await withTaskCancellationHandler {
            do {
                try Task.checkCancellation()
                let session = try await operation().get()
                guard pending.finish() else { throw CancellationError() }
                return session
            } catch {
                pending.cancel()
                if Task.isCancelled { throw CancellationError() }
                throw error
            }
        } onCancel: {
            pending.cancel()
        }
    }

    private static func authenticatedSession(
        on channel: Channel,
        inboundChannelHandler: SSHClientInboundChannelHandler
    ) -> EventLoopFuture<SSHClientSession> {
        channel.pipeline.handler(type: ClientHandshakeHandler.self).flatMap { $0.authenticated }.flatMap {
            channel.pipeline.handler(type: NIOSSHHandler.self).map { sshHandler in
                SSHClientSession(channel: channel, inboundChannelHandler: inboundChannelHandler, sshHandler: sshHandler)
            }
        }
    }
    
    /// Creates a new SSH session on a new channel. This will connect to the given host and port.
    /// - Parameters:
    ///  - host: The host to connect to.
    /// - port: The port to connect to.
    /// - authenticationMethod: The authentication method to use, see `SSHAuthenticationMethod`.
    /// - hostKeyValidator: The host key validator to use, see `SSHHostKeyValidator`.
    /// - algorithms: The algorithms to use, will use the default algorithms if not specified.
    /// - protocolOptions: The protocol options to use, will use the default options if not specified.
    /// - group: The event loop group to use, will use a new group with one thread if not specified.
    /// - channelHandlers: Pass in an array of channel prehandlers that execute first. Default empty array
    /// - connectTimeout: Pass in the time before the connection times out. Default 30 seconds.
    static func connect(
        host: String,
        port: Int = 22,
        authenticationMethod: @Sendable @escaping @autoclosure () throws -> SSHAuthenticationMethod,
        hostKeyValidator: SSHHostKeyValidator,
        algorithms: SSHAlgorithms = SSHAlgorithms(),
        protocolOptions: Set<SSHProtocolOption> = [],
        group: EventLoopGroup = MultiThreadedEventLoopGroup.singleton,
        channelHandlers: [ChannelHandler & Sendable] = [],
        connectTimeout: TimeAmount = .seconds(30)
    ) async throws -> SSHClientSession {
        var settings = SSHClientSettings(
            host: host,
            port: port,
            authenticationMethod: authenticationMethod,
            hostKeyValidator: hostKeyValidator
        )

        settings.algorithms = algorithms
        settings.protocolOptions = protocolOptions
        settings.group = group
        settings.channelHandlers = channelHandlers
        settings.connectTimeout = connectTimeout
        
        return try await connect(
            settings: settings
        )
    }
}

/// Owns every candidate channel until authentication hands the session to its caller.
/// A multi-address bootstrap may register several channels before an earlier one
/// wins. Cancellation closes all candidates, but never an already delivered session.
final class PendingSSHClientConnection: Sendable {
    private struct State: Sendable {
        var channels: [Channel] = []
        var cancelled = false
        var completed = false
    }
    private let state = NIOLockedValueBox(State())

    func register(_ channel: Channel) -> Bool {
        state.withLockedValue { state in
            guard !state.cancelled, !state.completed else { return false }
            state.channels.append(channel)
            return true
        }
    }

    func finish() -> Bool {
        state.withLockedValue { state in
            guard !state.cancelled else { return false }
            state.completed = true
            state.channels.removeAll()
            return true
        }
    }

    func cancel() {
        let channels = state.withLockedValue { state -> [Channel] in
            guard !state.completed else { return [] }
            state.cancelled = true
            let channels = state.channels
            state.channels.removeAll()
            return channels
        }
        for channel in channels {
            channel.close(promise: nil)
        }
    }
}

public struct InvalidHostKey: Error, Equatable {}

/// A host key validator that can be used to validate an SSH host key. This can be used to validate the host key against a set of trusted keys, or to accept any key.
public struct SSHHostKeyValidator: NIOSSHClientServerAuthenticationDelegate, Sendable {
    private enum Method: Sendable {
        case trustedKeys(Set<NIOSSHPublicKey>)
        case acceptAnything
        case custom(any NIOSSHClientServerAuthenticationDelegate & Sendable)
    }
    
    private let method: Method
    
    public func validateHostKey(hostKey: NIOSSHPublicKey, validationCompletePromise: EventLoopPromise<Void>) {
        switch method {
        case .trustedKeys(let keys):
            if keys.contains(hostKey) {
                validationCompletePromise.succeed(())
            } else {
                validationCompletePromise.fail(InvalidHostKey())
            }
        case .acceptAnything:
            validationCompletePromise.succeed(())
        case .custom(let validator):
            validator.validateHostKey(hostKey: hostKey, validationCompletePromise: validationCompletePromise)
        }
    }
    
    /// Creates a new host key validator that will validate the host key against the given set of trusted keys. If the host key is not in the set, the validation will fail.
    /// - Parameter keys: The set of trusted keys.
    public static func trustedKeys(_ keys: Set<NIOSSHPublicKey>) -> SSHHostKeyValidator {
        SSHHostKeyValidator(method: .trustedKeys(keys))
    }
    
    /// Creates a new host key validator that will accept any host key. This is not recommended for production use.
    public static func acceptAnything() -> SSHHostKeyValidator {
        SSHHostKeyValidator(method: .acceptAnything)
    }
    
    /// Creates a new host key validator that will use the given custom validator. This can be used to implement custom host key validation logic.
    public static func custom(_ validator: any NIOSSHClientServerAuthenticationDelegate & Sendable) -> SSHHostKeyValidator {
        SSHHostKeyValidator(method: .custom(validator))
    }
}

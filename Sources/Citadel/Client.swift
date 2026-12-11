import NIO
import Crypto
import Logging
import NIOSSH
import NIOConcurrencyHelpers

extension SSHAlgorithms.Modification<NIOSSHTransportProtection.Type> {
    func apply(to configuration: inout [any NIOSSHTransportProtection.Type]) {
        switch self {
        case .add(let algorithms):
            configuration.append(contentsOf: algorithms)
            
            for algorithm: any NIOSSHTransportProtection.Type in algorithms {
                NIOSSHAlgorithms.register(transportProtectionScheme: algorithm)
            }
        case .replace(with: let algorithms):
            configuration = algorithms
            
            for algorithm in algorithms {
                NIOSSHAlgorithms.register(transportProtectionScheme: algorithm)
            }
        }
    }
}

extension SSHAlgorithms.Modification<NIOSSHKeyExchangeAlgorithmProtocol.Type> {
    func apply(to configuration: inout [any NIOSSHKeyExchangeAlgorithmProtocol.Type]) {
        switch self {
        case .add(let algorithms):
            configuration.append(contentsOf: algorithms)
            
            for algorithm in algorithms {
                NIOSSHAlgorithms.register(keyExchangeAlgorithm: algorithm)
            }
        case .replace(with: let algorithms):
            configuration = algorithms
            
            for algorithm in algorithms {
                NIOSSHAlgorithms.register(keyExchangeAlgorithm: algorithm)
            }
        }
    }
}

extension SSHAlgorithms.Modification<(NIOSSHPublicKeyProtocol.Type, NIOSSHSignatureProtocol.Type)>{
    func register() {
        switch self {
        case .add(let algorithms):
            for (publicKey, signature) in algorithms {
                NIOSSHAlgorithms.register(publicKey: publicKey, signature: signature)
            }
        case .replace(with: let algorithms):
            for (publicKey, signature) in algorithms {
                NIOSSHAlgorithms.register(publicKey: publicKey, signature: signature)
            }
        }
    }
}

public struct SSHAlgorithms: Sendable {
    static let rsaSha256AuthenticationAlgorithm = NIOSSHUserAuthenticationAlgorithm(
        name: "rsa-sha2-256",
        certificate: .init(
            publicKeyPrefix: "ssh-rsa-cert-v01@openssh.com",
            name: "rsa-sha2-256-cert-v01@openssh.com"
        )
    )

    static let rsaSha512AuthenticationAlgorithm = NIOSSHUserAuthenticationAlgorithm(
        name: "rsa-sha2-512",
        certificate: .init(
            publicKeyPrefix: "ssh-rsa-cert-v01@openssh.com",
            name: "rsa-sha2-512-cert-v01@openssh.com"
        )
    )

    static let legacyRSACertificateAuthenticationAlgorithm = NIOSSHUserAuthenticationAlgorithm(
        name: "ssh-rsa",
        certificate: .init(
            publicKeyPrefix: "ssh-rsa-cert-v01@openssh.com",
            name: "ssh-rsa-cert-v01@openssh.com"
        )
    )

    /// Registers Citadel's RSA key and signature support, including SHA-2 certificate mappings.
    ///
    /// Call this explicitly before loading RSA certificates, using Citadel's plain RSA or SHA-2 RSA
    /// certificate authentication methods without ``all``, constructing RSA certificates directly
    /// with NIOSSH, or configuring a server that needs RSA support without enabling ``all``
    /// algorithms. Registration is process-wide, cannot be undone, and also enables RSA host-key
    /// negotiation in NIOSSH.
    /// This does not enable legacy `ssh-rsa-cert-v01@openssh.com` user authentication; use
    /// ``registerLegacyRSACertificateAuthentication()`` only when compatibility requires it.
    public static func registerRSA() {
        NIOSSHAlgorithms.register(
            publicKey: Insecure.RSA.PublicKey.self,
            signature: Insecure.RSA.Signature.self
        )
        NIOSSHAlgorithms.register(
            publicKey: Insecure.RSA.PublicKey.self,
            signature: Insecure.RSA.Sha256Signature.self,
            userAuthenticationAlgorithm: rsaSha256AuthenticationAlgorithm
        )
        NIOSSHAlgorithms.register(
            publicKey: Insecure.RSA.PublicKey.self,
            signature: Insecure.RSA.Sha512Signature.self,
            userAuthenticationAlgorithm: rsaSha512AuthenticationAlgorithm
        )
    }

    /// Enables legacy `ssh-rsa-cert-v01@openssh.com` user authentication.
    ///
    /// This process-wide registration enables RSA certificate authentication signatures that use
    /// SHA-1. Prefer the SHA-2 mappings registered by ``registerRSA()`` whenever the peer supports
    /// them. Registration is idempotent, but cannot be undone for the lifetime of the process.
    ///
    /// Calling this method does not change the algorithm selected by an authentication method. It
    /// enables
    /// ``SSHAuthenticationMethod/rsaCertificate(username:privateKey:certificate:trustedCAs:clientAddress:validateCertificate:)``
    /// and servers that must accept the legacy RSA certificate authentication name.
    public static func registerLegacyRSACertificateAuthentication() {
        registerRSA()
        NIOSSHAlgorithms.register(
            publicKey: Insecure.RSA.PublicKey.self,
            signature: Insecure.RSA.Signature.self,
            userAuthenticationAlgorithm: legacyRSACertificateAuthenticationAlgorithm
        )
    }

    /// Represents a modification to a list of items.
    ///
    /// - replace: Replaces the existing list of items with the given list of items.
    /// - add: Adds the given list of items to the list of items.
    public enum Modification<T: Sendable>: Sendable {
        case replace(with: [T])
        case add([T])
    }
    
    /// The enabled TransportProtectionSchemes.
    public var transportProtectionSchemes: Modification<NIOSSHTransportProtection.Type>?
    
    /// The enabled KeyExchangeAlgorithms
    public var keyExchangeAlgorithms: Modification<NIOSSHKeyExchangeAlgorithmProtocol.Type>?

    public var publicKeyAlgorihtms: Modification<(NIOSSHPublicKeyProtocol.Type, NIOSSHSignatureProtocol.Type)>?

    private var enablesRSA = false
    private var enablesLegacyRSACertificateAuthentication = false

    func apply(to clientConfiguration: inout SSHClientConfiguration) {
        transportProtectionSchemes?.apply(to: &clientConfiguration.transportProtectionSchemes)
        keyExchangeAlgorithms?.apply(to: &clientConfiguration.keyExchangeAlgorithms)
        registerPublicKeyAlgorithms()
    }
    
    func apply(to serverConfiguration: inout SSHServerConfiguration) {
        transportProtectionSchemes?.apply(to: &serverConfiguration.transportProtectionSchemes)
        keyExchangeAlgorithms?.apply(to: &serverConfiguration.keyExchangeAlgorithms)
        registerPublicKeyAlgorithms()
    }

    private func registerPublicKeyAlgorithms() {
        publicKeyAlgorihtms?.register()
        if enablesLegacyRSACertificateAuthentication {
            Self.registerLegacyRSACertificateAuthentication()
        } else if enablesRSA {
            Self.registerRSA()
        }
    }
    
    public init() {}

    /// All compatibility algorithms implemented by Citadel.
    ///
    /// This includes legacy `ssh-rsa-cert-v01@openssh.com` authentication. Applying this value
    /// performs the same process-wide, one-way registration as
    /// ``registerLegacyRSACertificateAuthentication()``.
    public static let all: SSHAlgorithms = {
        var algorithms = SSHAlgorithms()

        algorithms.transportProtectionSchemes = .add([
            AES128CTR.self
        ])

        algorithms.keyExchangeAlgorithms = .add([
            DiffieHellmanGroup14Sha1.self,
            DiffieHellmanGroup14Sha256.self
        ])

        algorithms.enablesRSA = true
        algorithms.enablesLegacyRSACertificateAuthentication = true

        return algorithms
    }()
}

/// Represents an SSH connection that can be shared between tasks.
///
/// Lifecycle changes are synchronized. Each operation uses one session snapshot,
/// and SSH handlers are accessed only on that session's NIO event loop.
public final class SSHClient: Sendable {
    private struct State: Sendable {
        var session: SSHClientSession
        var reconnect: _SSHReconnectMode
        var userInitiatedClose = false
        var generation: UInt64 = 0
        var handledClose = false
        var onDisconnect: (@Sendable () -> Void)?
        var reconnectTask: Task<Void, Never>?
    }

    typealias SessionConnector = @Sendable (SSHClientSettings) async throws -> SSHClientSession

    private let state: NIOLockedValueBox<State>
    private let settings: SSHClientSettings
    private let connectSession: SessionConnector

    var session: SSHClientSession { state.withLockedValue { $0.session } }

    public let logger = Logger(label: "nl.orlandos.citadel.client")
    public var isConnected: Bool {
        session.channel.isActive
    }
    
    /// The event loop that this SSH connection is running on.
    public var eventLoop: EventLoop {
        session.channel.eventLoop
    }
    
    init(
        session: SSHClientSession,
        settings: SSHClientSettings,
        reconnect: _SSHReconnectMode = .never,
        connectSession: @escaping SessionConnector = { try await SSHClientSession.connect(settings: $0) }
    ) {
        self.state = NIOLockedValueBox(State(session: session, reconnect: reconnect))
        self.settings = settings
        self.connectSession = connectSession
        observe(session, generation: 0)
    }
    
    public func onDisconnect(perform onDisconnect: @escaping @Sendable () -> ()) {
        state.withLockedValue { $0.onDisconnect = onDisconnect }
    }

    /// Connects to an SSH server.
    /// - settings: The settings to use for the connection.
    /// - Returns: An SSH client.
    public static func connect(
        to settings: SSHClientSettings
    ) async throws -> SSHClient {
        let session = try await SSHClientSession.connect(settings: settings)
        
        return SSHClient(session: session, settings: settings)
    }

    /// Authenticates an existing channel using its own event loop.
    ///
    /// The connection attempt owns the channel and closes it if authentication
    /// fails or the calling task is cancelled.
    /// - Parameters:
    ///   - channel: The channel to use for the connection.
    ///   - settings: The settings to use for the connection.
    /// - Returns: An SSH client.
    public static func connect(
        on channel: Channel,
        settings: SSHClientSettings
    ) async throws -> SSHClient {
        let session = try await SSHClientSession.connect(on: channel, settings: settings)
        return SSHClient(session: session, settings: settings)
    }

    public func jump(to settings: SSHClientSettings) async throws -> SSHClient {
        let originatorAddress = try SocketAddress(ipAddress: "fe80::1", port: 22)
        let inboundChannelHandler = SSHClientInboundChannelHandler()
        let channel = try await self.createDirectTCPIPChannel(
            using: SSHChannelType.DirectTCPIP(
                targetHost: settings.host,
                targetPort: settings.port,
                originatorAddress: originatorAddress
            )
        ) { channel in
            SSHClientSession.addHandlers(on: channel, inboundChannelHandler: inboundChannelHandler, settings: settings)
        }
        let session = try await SSHClientSession.authenticate(on: channel, inboundChannelHandler: inboundChannelHandler)
        return SSHClient(session: session, settings: settings)
    }
    
    /// Connects to an SSH server.
    /// - Parameters:
    ///  - channel: The channel to use for the connection.
    /// - authenticationMethod: The authentication method to use. See `SSHAuthenticationMethod` for more information.
    /// - hostKeyValidator: The host key validator to use. See `SSHHostKeyValidator` for more information.
    /// - algorithms: The algorithms to use. See `SSHAlgorithms` for more information.
    /// - protocolOptions: The protocol options to use. See `SSHProtocolOption` for more information.
    /// - Returns: An SSH client.
    public static func connect(
        on channel: Channel,
        authenticationMethod: @escaping @Sendable @autoclosure () throws -> SSHAuthenticationMethod,
        hostKeyValidator: SSHHostKeyValidator,
        algorithms: SSHAlgorithms = SSHAlgorithms(),
        protocolOptions: Set<SSHProtocolOption> = []
    ) async throws -> SSHClient {
        var settings = SSHClientSettings(host: "127.0.0.1", authenticationMethod: authenticationMethod,
                                         hostKeyValidator: hostKeyValidator)
        settings.algorithms = algorithms
        settings.protocolOptions = protocolOptions
        return try await connect(on: channel, settings: settings)
    }
    
    /// Connects to an SSH server.
    /// - Parameters:
    /// - host: The host to connect to.
    /// - port: The port to connect to. Defaults to 22.
    /// - authenticationMethod: The authentication method to use. See `SSHAuthenticationMethod` for more information.
    /// - hostKeyValidator: The host key validator to use. See `SSHHostKeyValidator` for more information.
    /// - reconnect: The reconnect mode to use. See `SSHReconnectMode` for more information.
    /// - algorithms: The algorithms to use. See `SSHAlgorithms` for more information.
    /// - protocolOptions: The protocol options to use. See `SSHProtocolOption` for more information.
    /// - group: The event loop group to use. Defaults to a single-threaded event loop group.
    /// - channelHandlers: Pass in an array of channel prehandlers that execute first. Default empty array
    /// - connectTimeout: Pass in the time before the connection times out. Default 30 seconds.
    /// - Returns: An SSH client.
    public static func connect(
        host: String,
        port: Int = 22,
        authenticationMethod: @escaping @Sendable @autoclosure () throws -> SSHAuthenticationMethod,
        hostKeyValidator: SSHHostKeyValidator,
        reconnect: SSHReconnectMode,
        algorithms: SSHAlgorithms = SSHAlgorithms(),
        protocolOptions: Set<SSHProtocolOption> = [],
        group: MultiThreadedEventLoopGroup = .singleton,
        channelHandlers: [ChannelHandler & Sendable] = [],
        connectTimeout:TimeAmount = .seconds(30)
    ) async throws -> SSHClient {
        var settings = SSHClientSettings(host: host, port: port, authenticationMethod: authenticationMethod,
                                         hostKeyValidator: hostKeyValidator)
        settings.algorithms = algorithms
        settings.protocolOptions = protocolOptions
        settings.group = group
        settings.channelHandlers = channelHandlers
        settings.connectTimeout = connectTimeout
        let mode: _SSHReconnectMode
        switch reconnect.mode {
        case .always:
            mode = .always(to: host, port: port)
        case .once:
            mode = .once(to: host, port: port)
        case .never:
            mode = .never
        }
        let session = try await SSHClientSession.connect(settings: settings)
        return SSHClient(session: session, settings: settings, reconnect: mode)
    }

    private func observe(_ session: SSHClientSession, generation: UInt64) {
        session.channel.closeFuture.whenComplete { [weak self] _ in
            self?.onClose(generation: generation)
        }
    }

    private func onClose(generation: UInt64) {
        let action = state.withLockedValue { state -> State? in
            guard state.generation == generation, !state.handledClose else { return nil }
            state.handledClose = true
            return state
        }
        guard let action else { return }

        let state = self.state
        var settings = self.settings
        settings.group = action.session.channel.eventLoop
        let connectSession = self.connectSession
        let install: @Sendable (SSHClientSession) -> Bool = { [weak self] session in
            self?.install(session, replacing: generation) ?? false
        }
        let reconnectSettings = settings
        // The channel-close callback outlives any calling task. The client owns
        // this background task and cancels it on close or deinitialization.
        let task = Task {
            action.onDisconnect?()
            defer {
                state.withLockedValue { if $0.generation == generation { $0.reconnectTask = nil } }
            }
            let host: String
            let port: Int
            let retry: Bool
            switch action.reconnect.mode {
            case .never: return
            case .once(let reconnectHost, let reconnectPort):
                (host, port, retry) = (reconnectHost, reconnectPort, false)
            case .always(let reconnectHost, let reconnectPort):
                (host, port, retry) = (reconnectHost, reconnectPort, true)
            }
            var attemptSettings = reconnectSettings
            attemptSettings.host = host
            attemptSettings.port = port
            while !Task.isCancelled && state.withLockedValue({ !$0.userInitiatedClose && $0.generation == generation }) {
                do {
                    let session = try await connectSession(attemptSettings)
                    if Task.isCancelled || !install(session) {
                        session.channel.close(promise: nil)
                    }
                    return
                } catch {
                    guard retry, !Task.isCancelled else { return }
                    await Task.yield()
                }
            }
        }
        let cancel = state.withLockedValue { state in
            guard !state.userInitiatedClose, state.generation == generation else { return true }
            state.reconnectTask = task
            return false
        }
        if cancel { task.cancel() }
    }

    private func install(_ session: SSHClientSession, replacing generation: UInt64) -> Bool {
        let nextGeneration = state.withLockedValue { state -> UInt64? in
            guard !state.userInitiatedClose, state.generation == generation else { return nil }
            state.session = session
            state.generation += 1
            state.handledClose = false
            state.reconnectTask = nil
            return state.generation
        }
        guard let nextGeneration else { return false }
        observe(session, generation: nextGeneration)
        return true
    }

    public func close() async throws {
        let shutdown = beginClose()
        shutdown.task?.cancel()
        shutdown.channel.close(promise: nil)
        try await shutdown.channel.closeFuture.get()
    }

    private func beginClose() -> (channel: Channel, task: Task<Void, Never>?) {
        state.withLockedValue { state in
            state.userInitiatedClose = true
            let task = state.reconnectTask
            state.reconnectTask = nil
            return (state.session.channel, task)
        }
    }

    deinit {
        beginClose().task?.cancel()
    }
}

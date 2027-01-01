import NIO
import NIOSSH
import Logging

public enum ShellClientEvent: Sendable {
    case stdin(ByteBuffer)
}

public struct ShellServerEvent: Sendable {
    internal enum Event {
        case stdout(ByteBuffer)
    }
    
    let event: Event

    public static func stdout(_ data: ByteBuffer) -> ShellServerEvent {
        ShellServerEvent(event: .stdout(data))
    }
}

public struct SSHShellContext: Sendable {
    public struct WindowSize: Sendable, Equatable {
        public let columns: Int
        public let rows: Int
        public let pixelWidth: Int
        public let pixelHeight: Int
    }

    public let session: SSHContext
    /// The negotiated terminal type, dimensions and modes, or nil for a shell without a PTY.
    /// The shell delegate provides terminal behavior and can apply these settings to its own PTY.
    public let terminal: SSHChannelRequestEvent.PseudoTerminalRequest?
    /// Starts with the negotiated size. While the consumer is busy only the latest resize is retained.
    public let windowSize: AsyncStream<WindowSize>
    internal let channel: Channel
    internal let output: ShellOutput

    public var isClosed: Bool { !channel.isActive }

    public func close(mode: CloseMode = .all) async throws {
        if mode == .all {
            output.finish(exitStatus: 0)
            try await channel.closeFuture.get()
        } else {
            try await channel.close(mode: mode)
        }
    }
}

public protocol ShellDelegate: Sendable {
    /// Called on the SSH event loop before acknowledging a PTY. This decision must not block.
    func acceptsPseudoTerminal(_ request: SSHChannelRequestEvent.PseudoTerminalRequest, context: SSHContext) -> Bool

    func startShell(
        inbound: AsyncStream<ShellClientEvent>,
        outbound: ShellOutboundWriter,
        context: SSHShellContext
    ) async throws
}

extension ShellDelegate {
    public func acceptsPseudoTerminal(
        _ request: SSHChannelRequestEvent.PseudoTerminalRequest, context: SSHContext
    ) -> Bool { true }
}

public struct ShellOutboundWriter: Sendable {
    let output: ShellOutput

    public func write(_ string: String) { write(ByteBuffer(string: string)) }
    public func write(_ data: [UInt8]) { write(ByteBuffer(bytes: data)) }

    /// For short synchronous writes. Exceeding the 256 KiB pending output limit closes this
    /// shell to avoid corrupting the terminal stream. Use writeAndFlush for sustained output.
    public func write(_ data: ByteBuffer) { output.write(data) }

    /// Suspends as needed for the peer's SSH window and the underlying transport.
    public func writeAndFlush(_ data: ByteBuffer) async throws { try await output.writeAndFlush(data) }

    public func writeAndFlush(_ string: String) async throws {
        try await writeAndFlush(ByteBuffer(string: string))
    }

    public func writeAndFlush(_ data: [UInt8]) async throws {
        try await writeAndFlush(ByteBuffer(bytes: data))
    }
}

final class ShellServerInboundHandler: ChannelInboundHandler {
    typealias InboundIn = ByteBuffer

    private let input: ShellInput
    private let output: ShellOutput
    private let sizes = AsyncStream<SSHShellContext.WindowSize>.makeStream(bufferingPolicy: .bufferingNewest(1))
    private var task: Task<Void, Never>?

    init(after context: ChannelHandlerContext) throws {
        input = ShellInput(channel: context.channel)
        output = ShellOutput(channel: context.channel, logger: .init(label: "nl.orlandos.citadel.shell-server"))
        try context.pipeline.syncOperations.addHandlers(
            SSHChannelDataUnwrapper(),
            SSHOutboundChannelDataWrapper(),
            self,
            CloseErrorHandler(logger: .init(label: "nl.orlandos.citadel.shell-server")),
            position: .after(context.handler)
        )
        try context.channel.syncOptions?.setOption(ChannelOptions.autoRead, value: false)
    }

    func start(
        shell: ShellDelegate, session: SSHContext,
        terminal: SSHChannelRequestEvent.PseudoTerminalRequest?, channel: Channel
    ) {
        if let terminal {
            sizes.continuation.yield(.init(
                columns: terminal.terminalCharacterWidth, rows: terminal.terminalRowHeight,
                pixelWidth: terminal.terminalPixelWidth, pixelHeight: terminal.terminalPixelHeight
            ))
        }
        let context = SSHShellContext(
            session: session, terminal: terminal, windowSize: sizes.stream, channel: channel, output: output
        )
        task = Task { [input, output] in
            do {
                try await shell.startShell(inbound: input.stream, outbound: .init(output: output), context: context)
                output.finish(exitStatus: 0)
            } catch {
                output.finish(exitStatus: 255)
            }
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        input.receive(unwrapInboundIn(data))
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        if context.channel.isWritable { output.scheduleDrain() }
        context.fireChannelWritabilityChanged()
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let event as SSHChannelRequestEvent.WindowChangeRequest:
            sizes.continuation.yield(.init(
                columns: event.terminalCharacterWidth, rows: event.terminalRowHeight,
                pixelWidth: event.terminalPixelWidth, pixelHeight: event.terminalPixelHeight
            ))
        case ChannelEvent.inputClosed:
            input.finish()
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        input.finish()
        sizes.continuation.finish()
        output.abort()
        task?.cancel()
        task = nil
    }
}

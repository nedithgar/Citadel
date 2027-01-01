import NIO
import NIOConcurrencyHelpers
import NIOSSH

/// Exact channel bytes. A server can close the channel without sending an exit status.
public struct SSHCommandCapture: Sendable {
    public internal(set) var stdout = ByteBuffer()
    public internal(set) var stderr = ByteBuffer()
    public internal(set) var exitStatus: Int?
    public internal(set) var reachedLimit = false
}

/// Bound bytes at the producer, before scheduling any work on the consumer's executor.
final class CommandCapture: Sendable {
    private let limit: Int
    private let result = NIOLockedValueBox(SSHCommandCapture())
    var snapshot: SSHCommandCapture { result.withLockedValue { $0 } }

    init(limit: Int) { self.limit = max(0, limit) }

    func append(_ output: ExecCommandOutput) -> Bool {
        result.withLockedValue { result in
            guard !result.reachedLimit else { return false }
            let remaining = limit - result.stdout.readableBytes - result.stderr.readableBytes
            switch output {
            case .stdout(let bytes):
                result.stdout.writeBytes(bytes.readableBytesView.prefix(remaining))
                result.reachedLimit = bytes.readableBytes > remaining
            case .stderr(let bytes):
                result.stderr.writeBytes(bytes.readableBytesView.prefix(remaining))
                result.reachedLimit = bytes.readableBytes > remaining
            }
            return !result.reachedLimit
        }
    }

    func recordExit(_ status: Int) { result.withLockedValue { $0.exitStatus = status } }
}

extension SSHClient {
    /// Runs a single exec request. The caller can revalidate its destination after channel setup.
    public func runCommand(
        _ command: String, maximumBytes: Int, beforeDispatch: @escaping @Sendable () async throws -> Void
    ) async throws -> SSHCommandCapture {
        let capture = CommandCapture(limit: maximumBytes)
        let (channel, events) = try await _executeCommandStream(
            mode: .command(command), beforeDispatch: beforeDispatch, capture: capture
        )
        return try await withTaskCancellationHandler {
            defer { channel.close(promise: nil) }
            // Output is captured by the handler. The stream only signals completion and errors.
            for try await _ in events { try Task.checkCancellation() }
            try Task.checkCancellation()
            return capture.snapshot
        } onCancel: {
            channel.close(promise: nil)
        }
    }

    /// Read from the SSH child channel on demand. A slow terminal stops receiving
    /// window credit without suspending the other channels on the same connection.
    public func withManagedTerminal(
        _ request: SSHChannelRequestEvent.PseudoTerminalRequest,
        beforeDispatch: @escaping @Sendable () async throws -> Void,
        perform: @Sendable (AsyncThrowingStream<ExecCommandOutput, Error>, TTYStdinWriter) async throws -> Void
    ) async throws {
        let session = self.session
        let reads = ManagedTerminalReads(eventLoop: session.channel.eventLoop)
        let handler = ExecCommandHandler(logger: logger) { _, output in reads.receive(output) }
        let channel = try await openCommandChannel(
            session: session, mode: .pty(request), handler: handler, manualReads: true, beforeDispatch: beforeDispatch
        )
        try await withTaskCancellationHandler {
            defer { channel.close(promise: nil) }
            try Task.checkCancellation()
            try await perform(reads.stream(on: channel), TTYStdinWriter(channel: channel))
            try Task.checkCancellation()
        } onCancel: {
            reads.cancel()
            channel.close(promise: nil)
        }
    }
}

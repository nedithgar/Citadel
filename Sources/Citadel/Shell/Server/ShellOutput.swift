import Logging
import NIO
import NIOConcurrencyHelpers
import NIOSSH

/// Admission is synchronous so even a producer running off the event loop cannot
/// enqueue an unbounded number of writes on that loop. One write is in flight at a time.
final class ShellOutput: Sendable {
    static let byteLimit = 256 * 1024
    static let chunkSize = 32 * 1024

    private struct Write {
        var bytes: ByteBuffer
        let completion: EventLoopPromise<Void>?
    }

    private struct State {
        var queue = CircularBuffer<Write>()
        var bytes = 0
        var draining = false
        var space: EventLoopPromise<Void>?
        var exitStatus: Int?
        var closed = false
    }

    private let state = NIOLockedValueBox(State())
    private let channel: Channel
    private let logger: Logger

    init(channel: Channel, logger: Logger) {
        self.channel = channel
        self.logger = logger
    }

    func write(_ bytes: ByteBuffer) {
        guard bytes.readableBytes > 0 else { return }
        do {
            _ = try enqueue(bytes, wait: false)
        } catch CitadelError.commandOutputTooLarge {
            logger.warning("Shell output buffer full. Use writeAndFlush for streaming output.")
            abort(CitadelError.commandOutputTooLarge)
        } catch {
            // The session has already finished.
        }
    }

    func writeAndFlush(_ data: ByteBuffer) async throws {
        try Task.checkCancellation()
        var bytes = data
        try await withTaskCancellationHandler {
            do {
                while bytes.readableBytes > 0,
                      let chunk = bytes.readSlice(length: min(bytes.readableBytes, Self.chunkSize)) {
                    while true {
                        try Task.checkCancellation()
                        let (accepted, future) = try enqueue(chunk, wait: true)
                        try await future?.get()
                        if accepted { break }
                    }
                }
            } catch {
                try Task.checkCancellation()
                throw error
            }
            try Task.checkCancellation()
        } onCancel: {
            self.abort()
        }
    }

    private func enqueue(_ data: ByteBuffer, wait: Bool) throws -> (Bool, EventLoopFuture<Void>?) {
        let result = try state.withLockedValue { state -> (Bool, EventLoopFuture<Void>?) in
            guard !state.closed, state.exitStatus == nil else { throw ChannelError.outputClosed }
            guard data.readableBytes <= Self.byteLimit - state.bytes else {
                guard wait else { throw CitadelError.commandOutputTooLarge }
                if state.space == nil { state.space = channel.eventLoop.makePromise() }
                return (false, state.space?.futureResult)
            }
            state.bytes += data.readableBytes
            // Coalesce small synchronous writes without changing the in-flight head
            // or moving a write past an asynchronous flush.
            if !wait, state.queue.count > 1 {
                let tail = state.queue.index(before: state.queue.endIndex)
                if state.queue[tail].completion == nil,
                   state.queue[tail].bytes.readableBytes + data.readableBytes <= Self.chunkSize {
                    state.queue[tail].bytes.writeImmutableBuffer(data)
                    return (true, nil)
                }
            }
            let completion = wait ? channel.eventLoop.makePromise(of: Void.self) : nil
            // A slice can otherwise pin a much larger backing buffer.
            let bytes = ByteBuffer(bytes: data.readableBytesView)
            state.queue.append(Write(bytes: bytes, completion: completion))
            return (true, completion?.futureResult)
        }
        scheduleDrain()
        return result
    }

    func finish(exitStatus: Int) {
        state.withLockedValue { state in
            guard !state.closed, state.exitStatus == nil else { return }
            state.exitStatus = exitStatus
        }
        scheduleDrain()
    }

    func scheduleDrain() {
        let start = state.withLockedValue { state in
            guard !state.closed, !state.draining, !state.queue.isEmpty || state.exitStatus != nil else { return false }
            state.draining = true
            return true
        }
        if start { channel.eventLoop.execute { self.drain() } }
    }

    private func drain() {
        channel.eventLoop.preconditionInEventLoop()
        let (write, status) = state.withLockedValue { state -> (Write?, Int?) in
            guard !state.closed else { return (nil, nil) }
            if state.queue.isEmpty { return (nil, state.exitStatus) }
            guard channel.isWritable else {
                state.draining = false
                return (nil, nil)
            }
            return (state.queue.first, nil)
        }
        if let status {
            channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: status))
                .whenComplete { [channel] _ in channel.close(promise: nil) }
        } else if let write {
            channel.writeAndFlush(write.bytes).whenComplete { result in
                switch result {
                case .failure(let error):
                    self.abort(error)
                case .success:
                    let (completed, space) = self.state.withLockedValue { state -> (Bool, EventLoopPromise<Void>?) in
                        guard !state.closed else { return (false, nil) }
                        state.bytes -= state.queue.removeFirst().bytes.readableBytes
                        state.draining = false
                        defer { state.space = nil }
                        return (true, state.space)
                    }
                    guard completed else { return }
                    write.completion?.succeed(())
                    space?.succeed(())
                    self.scheduleDrain()
                }
            }
        }
    }

    func abort(_ error: Error = ChannelError.outputClosed) {
        let pending = state.withLockedValue { state -> State? in
            guard !state.closed else { return nil }
            defer { state = State(closed: true) }
            return state
        }
        guard let pending else { return }
        pending.space?.fail(error)
        for write in pending.queue { write.completion?.fail(error) }
        guard channel.isActive else { return }
        if case CitadelError.commandOutputTooLarge = error {
            channel.triggerUserOutboundEvent(SSHChannelRequestEvent.ExitStatus(exitStatus: 255), promise: nil)
        }
        channel.close(promise: nil)
    }
}

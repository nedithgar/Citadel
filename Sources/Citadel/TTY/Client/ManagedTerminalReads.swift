import NIO

/// A single read can deliver a batch of SSH packets. Drain the batch before asking
/// for more. NIOSSH bounds the batch by the child receive window and may also
/// flush its remaining window on close, even with automatic reads turned off.
struct ManagedTerminalReads: Sendable {
    private typealias Next = CheckedContinuation<ExecCommandOutput?, Error>

    private struct State {
        var buffered = CircularBuffer<ExecCommandOutput>()
        var waiter: Next?
        var end: Result<ExecCommandOutput?, Error>?
        var exitStatus: Int?

        mutating func yield(_ output: ExecCommandOutput) {
            if let waiter {
                self.waiter = nil
                waiter.resume(returning: output)
            } else {
                buffered.append(output)
            }
        }

        mutating func finish(_ result: Result<ExecCommandOutput?, Error>) {
            guard end == nil else { return }
            end = result
            waiter?.resume(with: result)
            waiter = nil
        }

        mutating func needsRead(for next: Next) -> Bool {
            if let output = buffered.popFirst() {
                next.resume(returning: output)
            } else if let end {
                next.resume(with: end)
            } else if waiter != nil {
                next.resume(throwing: CitadelError.channelFailure)
            } else {
                waiter = next
                return true
            }
            return false
        }
    }

    private let state: NIOLoopBoundBox<State>

    init(eventLoop: EventLoop) {
        state = .makeBoxSendingValue(State(), eventLoop: eventLoop)
    }

    func receive(_ output: ExecCommandHandler.Output) {
        guard state.value.end == nil else { return }
        switch output {
        case .stdout(let bytes): state.value.yield(.stdout(bytes))
        case .stderr(let bytes): state.value.yield(.stderr(bytes))
        case .channelSuccess: break
        case .exit(let status): state.value.exitStatus = status
        case .eof(let error):
            if let error {
                state.value.finish(.failure(error))
            } else if let status = state.value.exitStatus, status != 0 {
                state.value.finish(.failure(SSHClient.CommandFailed(exitCode: status)))
            } else {
                state.value.finish(.success(nil))
            }
        }
    }

    func stream(on channel: Channel) -> AsyncThrowingStream<ExecCommandOutput, Error> {
        AsyncThrowingStream(unfolding: {
            try Task.checkCancellation()
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { next in
                    // Schedule after the current channelRead batch to avoid reentrant reads.
                    state.eventLoop.execute {
                        if state.value.needsRead(for: next) { channel.read() }
                    }
                }
            } onCancel: {
                // The caller may consume the stream in a separate task.
                cancel()
            }
        })
    }

    func cancel() {
        state.eventLoop.execute {
            state.value.buffered.removeAll()
            state.value.finish(.failure(CancellationError()))
        }
    }
}

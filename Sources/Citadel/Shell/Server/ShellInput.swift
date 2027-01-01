import NIO

/// Issue one SSH child read per demand. NIOSSH can deliver several packets for one
/// read, so consume that batch before releasing more SSH receive window credit.
struct ShellInput: Sendable {
    private struct State {
        var buffered = CircularBuffer<ShellClientEvent>()
        var next: CheckedContinuation<ShellClientEvent?, Never>?
        var finished = false
    }

    private let state: NIOLoopBoundBox<State>
    private let channel: Channel

    init(channel: Channel) {
        self.channel = channel
        state = NIOLoopBoundBox(State(), eventLoop: channel.eventLoop)
    }

    func receive(_ data: ByteBuffer) {
        guard !state.value.finished else { return }
        if let next = state.value.next {
            state.value.next = nil
            next.resume(returning: .stdin(data))
        } else {
            state.value.buffered.append(.stdin(data))
        }
    }

    func finish() {
        state.value.finished = true
        state.value.next?.resume(returning: nil)
        state.value.next = nil
    }

    var stream: AsyncStream<ShellClientEvent> {
        AsyncStream(unfolding: {
            guard !Task.isCancelled, channel.isActive else { return nil }
            return await withCheckedContinuation { next in
                channel.eventLoop.execute {
                    if let event = state.value.buffered.popFirst() {
                        next.resume(returning: event)
                    } else if state.value.finished || state.value.next != nil {
                        next.resume(returning: nil)
                    } else {
                        state.value.next = next
                        channel.read()
                    }
                }
            }
        }, onCancel: {
            if channel.isActive { channel.eventLoop.execute { finish() } }
        })
    }
}

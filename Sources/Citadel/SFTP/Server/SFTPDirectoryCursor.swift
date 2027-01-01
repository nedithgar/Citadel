import NIO

/// Each handle has one consumer. Pipelined READDIRs and CLOSE run in arrival order,
/// while a slow filesystem cannot block another directory or the SSH event loop.
struct SFTPDirectoryCursor: Sendable {
    static let pageSize = 100

    private let requests: AsyncStream<UInt32>.Continuation
    private let worker: Task<SFTPStatusCode, Never>
    // Only the channel event loop accesses this flag.
    private var closing = false

    init(handle: sending SFTPDirectoryHandle, context: SSHContext, channel: Channel) {
        let (stream, requests) = AsyncStream.makeStream(of: UInt32.self, bufferingPolicy: .bufferingOldest(64))
        self.requests = requests
        self.worker = Task {
            let paged = handle as? SFTPPagedDirectoryHandle
            var legacy = LegacyListing()
            var exhausted = false
            for await id in stream {
                guard !Task.isCancelled, channel.isActive else { break }
                let response: SFTPMessage
                do {
                    let entries: [SFTPPathComponent]
                    if exhausted {
                        entries = []
                    } else if let paged {
                        entries = try await paged.readPage(maxEntries: Self.pageSize, context: context)
                        guard entries.count <= Self.pageSize else { throw SFTPStatusCode.failure }
                    } else {
                        entries = try await legacy.next(handle: handle, context: context)
                    }
                    exhausted = entries.isEmpty
                    response = exhausted ? .serverStatus(id, .eof) : .name(.init(requestId: id, components: entries))
                } catch {
                    response = .serverStatus(id, .init(delegateError: error))
                }
                guard !Task.isCancelled, channel.isActive else { break }
                do {
                    try await channel.writeAndFlush(response)
                } catch {
                    break
                }
            }
            do {
                try await paged?.close()
                return .ok
            } catch {
                return .init(delegateError: error)
            }
        }
    }

    /// Never discard a pipelined request silently when the cursor is busy or closing.
    func read(requestID: UInt32) -> Bool {
        if case .enqueued = requests.yield(requestID) { return true }
        return false
    }

    /// Finish the queue separately so CLOSE can always drain the accepted reads.
    mutating func close() -> Task<SFTPStatusCode, Never>? {
        guard !closing else { return nil }
        closing = true
        requests.finish()
        return worker
    }

    func disconnect() {
        worker.cancel()
        requests.finish()
    }

    /// Preserve legacy listing boundaries, splitting large batches without shifting the array.
    private struct LegacyListing {
        var pages: ArraySlice<SFTPFileListing>?
        var entries: ArraySlice<SFTPPathComponent> = []

        mutating func next(handle: SFTPDirectoryHandle, context: SSHContext) async throws -> [SFTPPathComponent] {
            if pages == nil {
                pages = try await handle.listFiles(context: context)[...]
            }
            while entries.isEmpty, let page = pages?.popFirst() {
                entries = page.path[...]
            }
            let page = Array(entries.prefix(SFTPDirectoryCursor.pageSize))
            entries.removeFirst(page.count)
            return page
        }
    }
}

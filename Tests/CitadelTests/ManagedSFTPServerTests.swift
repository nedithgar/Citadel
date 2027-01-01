@testable import Citadel
import Foundation
import NIO
import NIOSSH
import Testing

/// Exercise Citadel's real session handlers with a connection local to each test.
func withManagedServer(
    sftp: SFTPDelegate? = nil, shell: ShellDelegate? = nil, exec: ExecDelegate? = nil,
    run: (SSHClient) async throws -> Void
) async throws {
    let key = NIOSSHPrivateKey(p521Key: .init())
    let server = try await SSHServer.host(
        host: "127.0.0.1", port: 0, hostKeys: [key],
        authenticationDelegate: AuthDelegate(supportedAuthenticationMethods: .password) { request, promise in
            guard case .password(.init(password: "local")) = request.request, request.username == "test" else {
                return promise.succeed(.failure)
            }
            promise.succeed(.success)
        }, group: .singleton
    )
    defer { server.channel.close(promise: nil) }
    if let sftp { server.enableSFTP(withDelegate: sftp) }
    if let shell { server.enableShell(withDelegate: shell) }
    if let exec { server.enableExec(withDelegate: exec) }
    let client = try await SSHClient.connect(
        host: "127.0.0.1", port: try #require(server.channel.localAddress?.port),
        authenticationMethod: .passwordBased(username: "test", password: "local"),
        hostKeyValidator: .trustedKeys([key.publicKey]), reconnect: .never,
        protocolOptions: [.maximumPacketSize(32 * 1024)]
    )
    let channel = client.session.channel
    let watchdog = channel.eventLoop.scheduleTask(in: .seconds(15)) {
        Issue.record("The server did not complete a request")
        channel.close(promise: nil)
    }
    defer {
        watchdog.cancel()
        channel.close(promise: nil)
    }
    try await run(client)
}

@Suite("Managed SFTP server", .timeLimit(.minutes(1)))
struct ManagedSFTPServerTests {
    @Test("POSIX rename replaces the path while FSTAT continues to identify the original file")
    func replace() async throws {
        let files = ManagedTestFiles()
        try await withManagedServer(sftp: files) { client in
            try await client.withSFTP { sftp async throws in
                try #require(sftp.supportsAtomicReplacement)
                try await sftp.withFile(filePath: "/old", flags: .read) { original in
                    try await sftp.replaceAtomically(at: "/old", with: "/new")
                    #expect(try await original.readHandleAttributes().size == 3)
                    #expect(try await sftp.getAttributes(at: "/old").size == 7)
                }
                await expectStatus(.noSuchFile) { try await sftp.replaceAtomically(at: "/old", with: "/new") }
                await expectStatus(.permissionDenied) { try await sftp.replaceAtomically(at: "/old", with: "/denied") }
                #expect(try await sftp.getAttributes(at: "/old").size == 7)
            }
        }
    }

    @Test("Legacy delegates keep STAT and directory behavior and cannot be forced to perform a POSIX rename")
    func legacy() async throws {
        struct Legacy: SFTPDelegate {
            func fileAttributes(atPath path: String, context: SSHContext) async throws -> SFTPFileAttributes {
                .init(size: 11)
            }
            func openDirectory(atPath path: String, context: SSHContext) async throws -> SFTPDirectoryHandle {
                LegacyDirectory()
            }
        }
        try await withManagedServer(sftp: Legacy()) { client in
            try await client.withSFTP { sftp async throws in
                #expect(!sftp.supportsAtomicReplacement)
                await #expect(throws: CitadelError.unsupported) {
                    try await sftp.replaceAtomically(at: "target", with: "source")
                }
                await expectStatus(.unsupportedOperation) {
                    _ = try await sftp.sendRequest(.rename(.init(
                        requestId: sftp.allocateRequestId(), oldPath: "a", newPath: "b", flags: 0, usesPosixRename: true
                    )))
                }
                #expect(try await sftp.linkAttributes(at: "file").size == 11)
                let pages = Pages()
                try await sftp.readDirectoryPages(at: "/") { page in await pages.add(page) }
                #expect(await pages.counts == [100, 5, 1])
            }
        }
    }

    @Test("LSTAT reads the link including a dangling link and reports errors without closing the session")
    func links() async throws {
        try await withManagedServer(sftp: ManagedTestFiles()) { client in
            try await client.withSFTP { sftp async throws in
                #expect(try await sftp.linkAttributes(at: "/link").permissions == 0o120777)
                #expect(try await sftp.getAttributes(at: "/link").size == 3)
                #expect(try await sftp.linkAttributes(at: "/dangling").permissions == 0o120777)
                await expectStatus(.noSuchFile) { _ = try await sftp.getAttributes(at: "/dangling") }
                await expectStatus(.permissionDenied) { _ = try await sftp.linkAttributes(at: "/denied") }
                #expect(try await sftp.linkAttributes(at: "/old").size == 3)
            }
        }
    }

    @Test("Enumeration loads a single page per request and closes on early stop", arguments: [true, false])
    func list(earlyStop: Bool) async throws {
        let files = ManagedTestFiles()
        try await withManagedServer(sftp: files) { client in
            try await client.withSFTP { sftp async throws in
                let pages = Pages()
                try await sftp.readDirectoryPages(at: "/") { page in
                    _ = await pages.add(page)
                    #expect(await files.directory.reads == pages.counts.count)
                    return !earlyStop
                }
                #expect(await pages.counts == (earlyStop ? [100] : [100, 100, 1]))
                #expect(await files.directory.reads == (earlyStop ? 1 : 4))
                #expect(await files.directory.closes == 1)
            }
        }
    }

    @Test("A directory read error is reported, the cursor is closed and the connection remains usable")
    func directoryFailure() async throws {
        let files = ManagedTestFiles()
        try await withManagedServer(sftp: files) { client in
            try await client.withSFTP { sftp async throws in
                await expectStatus(.permissionDenied) { try await sftp.readDirectoryPages(at: "/denied") { _ in true } }
                await expectStatus(.failure) { try await sftp.readDirectoryPages(at: "/broken") { _ in true } }
                await expectStatus(.failure) {
                    _ = try await sftp.sendRequest(.readdir(.init(requestId: sftp.allocateRequestId(), handle: .init())))
                }
                #expect(await files.broken.closes == 1)
                #expect(try await sftp.getAttributes(at: "/old").size == 3)
            }
        }
    }

    @Test("Unknown or malformed extended requests return the original ID and preserve packet framing")
    func invalidExtension() throws {
        let channel = EmbeddedChannel()
        defer { #expect(throws: Never.self) { _ = try channel.finish() } }
        try channel.pipeline.syncOperations.addHandler(ByteToMessageHandler(SFTPMessageParser(isServer: true)))
        var packets = ByteBuffer()
        for (id, name, path) in [(1, "other", "a"), (2, "posix-rename@openssh.com", "a\0b")] {
            var body = ByteBuffer()
            body.writeInteger(UInt8(200))
            body.writeInteger(UInt32(id))
            body.writeSSHString(name)
            body.writeSSHString(path)
            body.writeSSHString("dest")
            packets.writeInteger(UInt32(body.readableBytes))
            packets.writeBuffer(&body)
        }
        // A flags field is invalid in the OpenSSH extended request.
        var extra = SFTPMessage.Rename(requestId: 3, oldPath: "a", newPath: "b", flags: 0, usesPosixRename: true)
        var first = ByteBuffer()
        try SFTPMessageSerializer().encode(data: .rename(extra), out: &first)
        first.setInteger(UInt32(first.readableBytes), at: 0)
        first.writeInteger(UInt32(1))
        packets.writeBuffer(&first)
        extra = .init(requestId: 4, oldPath: "a", newPath: "b", flags: 0, usesPosixRename: true)
        try SFTPMessageSerializer().encode(data: .rename(extra), out: &packets)
        try channel.writeInbound(packets)
        for (id, code) in [(1, SFTPStatusCode.unsupportedOperation), (2, .badMessage), (3, .badMessage)] {
            guard case .status(let response) = try channel.readOutbound(as: SFTPMessage.self) else {
                Issue.record("Missing status for request \(id)")
                return
            }
            #expect(response.requestId == UInt32(id))
            #expect(response.errorCode == code)
        }
        guard case .rename(let parsed) = try channel.readInbound(as: SFTPMessage.self) else {
            Issue.record("Lost valid request following malformed packets")
            return
        }
        #expect(parsed.requestId == 4)
        #expect(parsed.usesPosixRename)
    }

    @Test("EOF is stable until CLOSE and a stale handle is rejected")
    func repeatedEOF() async throws {
        let files = ManagedTestFiles()
        try await withManagedServer(sftp: files) { client in
            try await client.withSFTP { sftp in
                guard case .handle(let handle) = try await sftp.sendRequest(.opendir(.init(
                    requestId: sftp.allocateRequestId(), handle: "/"
                ))) else {
                    Issue.record("Missing directory handle")
                    return
                }
                #expect(await files.directory.reads == 0)
                func next() async throws -> SFTPResponse {
                    try await sftp.sendRequest(.readdir(.init(requestId: sftp.allocateRequestId(), handle: handle.handle)))
                }
                for count in [100, 100, 1] {
                    guard case .name(let page) = try await next() else {
                        Issue.record("Expected a directory page")
                        return
                    }
                    #expect(page.components.count == count)
                }
                for _ in 0..<2 {
                    guard case .status(let response) = try await next() else {
                        Issue.record("Expected EOF")
                        return
                    }
                    #expect(response.errorCode == .eof)
                }
                #expect(await files.directory.reads == 4)
                _ = try await sftp.sendRequest(.closeFile(.init(requestId: sftp.allocateRequestId(), handle: handle.handle)))
                await expectStatus(.failure) { _ = try await next() }
                #expect(await files.directory.closes == 1)
            }
        }
    }

    @Test("Pipelined READDIRs drain in order before a single CLOSE")
    func pipeline() async throws {
        let channel = NIOAsyncTestingChannel()
        try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 22))
        let directory = ManagedTestDirectory()
        var cursor = SFTPDirectoryCursor(handle: directory, context: .init(username: "test"), channel: channel)
        for id in 1...4 { #expect(cursor.read(requestID: UInt32(id))) }
        let closed = cursor.close()
        #expect(!cursor.read(requestID: 5))
        #expect(cursor.close() == nil)
        #expect(await closed?.value == .ok)
        #expect(await directory.closes == 1)
        for (id, start) in [(1, 0), (2, 100), (3, 200)] {
            guard case .name(let page) = try await channel.readOutbound(as: SFTPMessage.self) else {
                Issue.record("Expected page \(id)")
                continue
            }
            #expect(page.requestId == UInt32(id))
            #expect(page.components.first?.filename == "entry-\(start)")
        }
        if case .status(let response) = try await channel.readOutbound(as: SFTPMessage.self) {
            #expect(response.errorCode == .eof)
            #expect(response.requestId == 4)
        } else {
            Issue.record("Missing EOF")
        }
        _ = try await channel.finish()
    }

    @Test("A disconnect cancels an in-flight page even when CLOSE is queued")
    func interruptedPage() async throws {
        actor Suspended: SFTPPagedDirectoryHandle {
            var started = false
            var cancelled = false
            var closes = 0

            func readPage(maxEntries: Int, context: SSHContext) async throws -> [SFTPPathComponent] {
                started = true
                defer { cancelled = Task.isCancelled }
                try await Task.sleep(for: .seconds(5))
                return []
            }
            func close() async throws { closes += 1 }
        }
        let directory = Suspended()
        let channel = NIOAsyncTestingChannel()
        try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 22))
        var cursor = SFTPDirectoryCursor(handle: directory, context: .init(username: "test"), channel: channel)
        #expect(cursor.read(requestID: 1))
        let end = ContinuousClock.now + .seconds(2)
        while await !directory.started && .now < end { try await Task.sleep(for: .milliseconds(2)) }
        let closed = cursor.close()
        cursor.disconnect()
        _ = await closed?.value
        #expect(await directory.cancelled)
        #expect(await directory.closes == 1)
        _ = try await channel.finish()
    }

    @Test("Disconnect releases an idle cursor without fetching a page")
    func disconnect() async throws {
        let files = ManagedTestFiles()
        try await withManagedServer(sftp: files) { client in
            let sftp = try await client.openSFTP()
            guard case .handle = try await sftp.sendRequest(.opendir(.init(
                requestId: sftp.allocateRequestId(), handle: "/"
            ))) else {
                Issue.record("Expected handle")
                return
            }
            try await sftp.close()
            let end = ContinuousClock.now + .seconds(2)
            while await files.directory.closes == 0 && .now < end { try await Task.sleep(for: .milliseconds(2)) }
            #expect(await files.directory.reads == 0)
            #expect(await files.directory.closes == 1)
        }
    }

    private actor Pages {
        var counts: [Int] = []
        func add(_ page: [SFTPPathComponent]) -> Bool {
            counts.append(page.count)
            return true
        }
    }
}

private func expectStatus(_ code: SFTPStatusCode, _ operation: () async throws -> Void) async {
    await #expect { try await operation() } throws: { error in
        (error as? SFTPMessage.Status)?.errorCode == code
    }
}

private func entry(_ index: Int) -> SFTPPathComponent {
    let name = "entry-\(index)"
    return .init(filename: name, longname: name, attributes: .none)
}

private struct LegacyDirectory: SFTPDirectoryHandle {
    func listFiles(context: SSHContext) async throws -> [SFTPFileListing] {
        [.init(path: (0..<105).map(entry)), .init(path: []), .init(path: [entry(105)])]
    }
}

actor ManagedTestDirectory: SFTPPagedDirectoryHandle {
    private var position = 0
    private let broken: Bool
    private(set) var reads = 0
    private(set) var closes = 0
    init(broken: Bool = false) { self.broken = broken }

    func readPage(maxEntries: Int, context: SSHContext) async throws -> [SFTPPathComponent] {
        reads += 1
        if broken { throw SFTPStatusCode.failure }
        let start = position
        position = min(201, position + maxEntries)
        return (start..<position).map(entry)
    }

    func close() async throws { closes += 1 }
}

actor ManagedTestFiles: SFTPPosixRenameDelegate, SFTPLinkAttributesDelegate {
    private var files: [String: UInt64] = ["/old": 3, "/new": 7]
    let directory = ManagedTestDirectory()
    let broken = ManagedTestDirectory(broken: true)
    private(set) var linkRequests = 0

    func posixRename(oldPath: String, newPath: String, context: SSHContext) async throws -> SFTPStatusCode {
        guard oldPath != "/denied" else { return .permissionDenied }
        guard let file = files.removeValue(forKey: oldPath) else { throw SFTPStatusCode.noSuchFile }
        files[newPath] = file
        return .ok
    }

    func fileAttributes(atPath path: String, context: SSHContext) async throws -> SFTPFileAttributes {
        if path == "/" {
            var attributes = SFTPFileAttributes()
            attributes.permissions = 0o040755
            return attributes
        }
        guard let size = files[path == "/link" ? "/old" : path] else { throw SFTPStatusCode.noSuchFile }
        var attributes = SFTPFileAttributes(size: size)
        attributes.permissions = 0o100644
        return attributes
    }

    func linkAttributes(atPath path: String, context: SSHContext) async throws -> SFTPFileAttributes {
        linkRequests += 1
        if path == "/denied" { throw POSIXError(.EACCES) }
        if path == "/link" || path == "/dangling" {
            var attributes = SFTPFileAttributes()
            attributes.permissions = 0o120777
            return attributes
        }
        return try await fileAttributes(atPath: path, context: context)
    }

    func realPath(for canonicalUrl: String, context: SSHContext) async throws -> [SFTPPathComponent] {
        [.init(filename: "/", longname: "/", attributes: .none)]
    }

    func openDirectory(atPath path: String, context: SSHContext) async throws -> SFTPDirectoryHandle {
        guard path != "/denied" else { throw SFTPStatusCode.permissionDenied }
        return path == "/broken" ? broken : directory
    }

    func openFile(_ filePath: String, withAttributes: SFTPFileAttributes, flags: SFTPOpenFileFlags,
                  context: SSHContext) async throws -> SFTPFileHandle {
        Snapshot(attributes: try await fileAttributes(atPath: filePath, context: context))
    }

    private struct Snapshot: SFTPFileHandle {
        let attributes: SFTPFileAttributes
        func readFileAttributes() async throws -> SFTPFileAttributes { attributes }
        func read(at offset: UInt64, length: UInt32) async throws -> ByteBuffer { throw SFTPStatusCode.unsupportedOperation }
        func write(_ data: ByteBuffer, atOffset offset: UInt64) async throws -> SFTPStatusCode { .unsupportedOperation }
        func setFileAttributes(to attributes: SFTPFileAttributes) async throws { throw SFTPStatusCode.unsupportedOperation }
        func close() async throws -> SFTPStatusCode { .ok }
    }
}

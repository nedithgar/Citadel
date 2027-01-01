#if os(macOS) || os(Linux)
@testable import Citadel
import Dispatch
import Foundation
import NIO
import NIOSSH
import Testing

private let serverPaths = [
    "/usr/lib/ssh/sftp-server", "/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
]
private let sftpServerPath = serverPaths.first { FileManager.default.isExecutableFile(atPath: $0) }

private let service: SSHClientSettings? = {
    let env = ProcessInfo.processInfo.environment
    guard let host = env["SSH_HOST"], let port = env["SSH_PORT"].flatMap(Int.init),
          let username = env["SSH_USERNAME"], let password = env["SSH_PASSWORD"] else { return nil }
    return SSHClientSettings(host: host, port: port, authenticationMethod: {
        .passwordBased(username: username, password: password)
    }, hostKeyValidator: .acceptAnything())
}()

@Suite("OpenSSH atomic replacement", .timeLimit(.minutes(1)),
       .enabled(if: service != nil || sftpServerPath != nil, "Requires an SSH test service or local sftp-server"))
struct OpenSSHAtomicReplacementTests {
    @Test("POSIX rename replaces the destination and preserves its previous open handle")
    func replaceExistingFile() async throws {
        try await withOpenSSH { sftp, source, destination in
            try #require(sftp.supportsAtomicReplacement)
            try await sftp.withFile(filePath: destination, flags: .read) { previous in
                try await sftp.replaceAtomically(at: destination, with: source)
                #expect(try await contents(of: destination, on: sftp) == "new")
                #expect(try await previous.read(length: 16) == ByteBuffer(string: "old"))
            }

            await #expect {
                _ = try await sftp.getAttributes(at: source)
            } throws: { error in
                (error as? SFTPMessage.Status)?.errorCode == .noSuchFile
            }

            // Reusing the consumed source must fail without disturbing the replacement.
            do {
                try await sftp.replaceAtomically(at: destination, with: source)
                Issue.record("OpenSSH accepted a missing source")
            } catch let status as SFTPMessage.Status {
                #expect(status.errorCode == .noSuchFile)
            }
            #expect(try await contents(of: destination, on: sftp) == "new")
        }
    }

    @Test("Disabling posix-rename rejects replacement and leaves both files intact")
    func unsupportedReplacement() async throws {
        try await withOpenSSH(disableRename: true) { sftp, source, destination in
            try #require(!sftp.supportsAtomicReplacement)
            await #expect(throws: CitadelError.unsupported) {
                try await sftp.replaceAtomically(at: destination, with: source)
            }
            #expect(try await contents(of: source, on: sftp) == "new")
            #expect(try await contents(of: destination, on: sftp) == "old")
        }
    }

    private func withOpenSSH(
        disableRename: Bool = false,
        _ run: @escaping @Sendable (SFTPClient, String, String) async throws -> Void
    ) async throws {
        if let service {
            try await withConnection(service) { client in
                // Keep the standard subsystem available for cleanup even if the exec channel fails.
                try await client.withSFTP { files in
                    let directory = "/tmp/Citadel-SFTP-\(UUID())"
                    var attributes = SFTPFileAttributes()
                    attributes.permissions = 0o700
                    try await files.createDirectory(atPath: directory, attributes: attributes)
                    try await withCleanup({ try await removeTestDirectory(directory, on: files) }) {
                        guard disableRename else {
                            return try await withTestFiles(on: files, in: directory, run)
                        }
                        try await withRestrictedServer(client, in: directory, run)
                    }
                }
            }
            return
        }

        let files = FileManager.default
        let directory = files.temporaryDirectory.appendingPathComponent("Citadel-SFTP-\(UUID())")
        try files.createDirectory(at: directory, withIntermediateDirectories: false,
                                  attributes: [.posixPermissions: 0o700])
        defer { #expect(throws: Never.self) { try files.removeItem(at: directory) } }

        let bridge = try OpenSSHBridge(directory: directory, disableRename: disableRename)
        try await withCleanup({ await bridge.shutdown() }) {
            try await withClientTestServer(authenticates: true, onSession: { channel in
                channel.pipeline.addHandler(bridge)
            }) { server in
                try await withConnection(server.settings()) { client in
                    if disableRename {
                        return try await withRestrictedServer(client, in: directory.path, run)
                    }
                    try await client.withSFTP { sftp in
                        try await withTestFiles(on: sftp, in: directory.path, run)
                    }
                }
            }
        }
    }
}

// Launch only this session with a denylist. All paths are fixed test constants.
private let restrictedServerCommand = """
for server in \(serverPaths.joined(separator: " ")); do
    if [ -x "$server" ]; then exec "$server" -P posix-rename; fi
done
exit 127
"""

private func withRestrictedServer(
    _ client: SSHClient, in directory: String, _ run: @Sendable (SFTPClient, String, String) async throws -> Void
) async throws {
    let restricted = try await client.openSFTP(server: .command(restrictedServerCommand))
    try await withCleanup({ try await restricted.close() }) {
        try await withTestFiles(on: restricted, in: directory, run)
    }
}

private func removeTestDirectory(_ directory: String, on sftp: SFTPClient) async throws {
    for name in ["source", "destination"] {
        do {
            try await sftp.remove(at: "\(directory)/\(name)")
        } catch let status as SFTPMessage.Status where status.errorCode == .noSuchFile {
            // A successful rename consumes the source. Setup can also fail partway through.
            continue
        } catch {
            Issue.record(error)
        }
    }
    try await sftp.rmdir(at: directory)
}

private func withTestFiles(
    on sftp: SFTPClient, in directory: String,
    _ run: @Sendable (SFTPClient, String, String) async throws -> Void
) async throws {
    let source = "\(directory)/source"
    let destination = "\(directory)/destination"
    for (path, value) in [(source, "new"), (destination, "old")] {
        try await sftp.withFile(filePath: path, flags: [.write, .create, .forceCreate]) { file in
            try await file.write(ByteBuffer(string: value))
        }
    }
    try await run(sftp, source, destination)
}

private func contents(of path: String, on sftp: SFTPClient) async throws -> String {
    try await sftp.withFile(filePath: path, flags: .read) { file in
        String(buffer: try await file.read(length: 16))
    }
}

private func withConnection(
    _ settings: SSHClientSettings, _ body: (SSHClient) async throws -> Void
) async throws {
    let client = try await SSHClient.connect(to: settings)
    try await withCleanup({ try await client.close() }) { try await body(client) }
}

private func withCleanup(_ cleanup: () async throws -> Void, perform: () async throws -> Void) async throws {
    do {
        try await perform()
    } catch {
        await #expect(throws: Never.self) { try await cleanup() }
        throw error
    }
    try await cleanup()
}

/// Bridge the loopback SSH session to the real OpenSSH subsystem over stdin/stdout.
private final class OpenSSHBridge: ChannelInboundHandler, Sendable {
    typealias InboundIn = SSHChannelData
    private let input = Pipe()
    private let output = Pipe()
    private let reader = DispatchGroup()
    private let process = Process()
    private let disableRename: Bool

    init(directory: URL, disableRename: Bool) throws {
        self.disableRename = disableRename
        if disableRename {
            // Run the same fixed command as CI. Never execute strings received over SSH.
            process.executableURL = URL(fileURLWithPath: "/bin/sh")
            process.arguments = ["-c", restrictedServerCommand]
        } else {
            process.executableURL = URL(fileURLWithPath: try #require(sftpServerPath))
        }
        process.currentDirectoryURL = directory
        process.standardInput = input
        process.standardOutput = output
        try process.run()
    }

    func shutdown() async {
        // EOF shuts down sftp-server. Reap it and join the reader before removing the files.
        #expect(throws: Never.self) { try input.fileHandleForWriting.close() }
        await withCheckedContinuation { done in
            reader.notify(queue: .global()) { [process] in
                process.waitUntilExit()
                done.resume()
            }
        }
        #expect(throws: Never.self) { try output.fileHandleForReading.close() }
        #expect(process.terminationStatus == 0)
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case let request as SSHChannelRequestEvent.SubsystemRequest:
            #expect(!disableRename)
            #expect(request == .init(subsystem: "sftp", wantReply: true))
        case let request as SSHChannelRequestEvent.ExecRequest:
            #expect(disableRename)
            #expect(request == .init(command: restrictedServerCommand, wantReply: true))
        default:
            return context.fireUserInboundEventTriggered(event)
        }
        let channel = context.channel
        // Close stalled requests even when the client is awaiting a non-cancellable NIO future.
        let timeout = channel.eventLoop.scheduleTask(in: .seconds(15)) { channel.close(promise: nil) }
        channel.closeFuture.whenComplete { _ in timeout.cancel() }
        channel.triggerUserOutboundEvent(ChannelSuccessEvent(), promise: nil)

        // A blocking pipe read must never occupy the SSH event loop.
        DispatchQueue.global().async(group: reader) { [output] in
            while true {
                let bytes = output.fileHandleForReading.availableData
                guard !bytes.isEmpty else { break }
                let reply = SSHChannelData(type: .channel, data: .byteBuffer(ByteBuffer(bytes: bytes)))
                channel.writeAndFlush(reply, promise: nil)
            }
            if channel.isActive { channel.close(promise: nil) }
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        guard case .byteBuffer(let bytes) = unwrapInboundIn(data).data else { return }
        do {
            try input.fileHandleForWriting.write(contentsOf: Data(bytes.readableBytesView))
        } catch {
            Issue.record(error)
            context.close(promise: nil)
        }
    }
}
#endif

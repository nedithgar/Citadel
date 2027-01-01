#if os(macOS) || os(Linux)
@testable import Citadel
import Foundation
import NIO
import NIOSSH
import Testing

private let installed = ["ssh", "sftp", "ssh-keygen"].allSatisfy {
    FileManager.default.isExecutableFile(atPath: "/usr/bin/\($0)")
}

@Suite("OpenSSH clients against Citadel", .timeLimit(.minutes(1)),
       .enabled(if: installed, "Requires the OpenSSH command line tools"))
struct OpenSSHManagedServerTests {
    @Test("OpenSSH negotiates POSIX rename and reads multiple directory pages")
    func sftp() async throws {
        let files = ManagedTestFiles()
        let output = try await runClient("sftp", options: ["-b", "-"], input: """
        rename /new /old
        ls -1 /
        ls -l /link
        quit

        """) { server in server.enableSFTP(withDelegate: files) }
        #expect(output.contains("entry-0"))
        #expect(output.contains("entry-200"))
        #expect(await files.directory.reads == 4)
        #expect(await files.directory.closes == 1)
        #expect(await files.linkRequests > 0)
        let attributes = try await files.fileAttributes(atPath: "/old", context: .init(username: "test"))
        #expect(attributes.size == 7)
    }

    @Test("OpenSSH requests a terminal and receives the last buffered bytes before exit")
    func terminal() async throws {
        struct Shell: ShellDelegate {
            func startShell(inbound: AsyncStream<ShellClientEvent>, outbound: ShellOutboundWriter,
                            context: SSHShellContext) async throws {
                let term = try #require(context.terminal?.term)
                try await outbound.writeAndFlush("terminal=\(term)\n")
                for await case .stdin(let bytes) in inbound {
                    outbound.write(bytes)
                }
                outbound.write("finished\n")
            }
        }
        let output = try await runClient("ssh", options: ["-tt"], input: "hello\n") {
            $0.enableShell(withDelegate: Shell())
        }
        #expect(output == "terminal=xterm-256color\nhello\nfinished\n")
    }

    private func runClient(
        _ tool: String, options: [String], input: String, configure: (SSHServer) -> Void
    ) async throws -> String {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("Citadel-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let identity = directory.appendingPathComponent("identity").path
        _ = try await run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", identity], in: directory)
        let key = try NIOSSHPublicKey(openSSHPublicKey: String(contentsOfFile: identity + ".pub", encoding: .utf8))
        let host = NIOSSHPrivateKey(p521Key: .init())
        let auth = AuthDelegate(supportedAuthenticationMethods: .publicKey) { request, promise in
            guard case .publicKey(let offer) = request.request, offer.publicKey == key, request.username == "test"
            else { return promise.succeed(.failure) }
            promise.succeed(.success)
        }
        let server = try await SSHServer.host(host: "127.0.0.1", port: 0, hostKeys: [host],
                                              authenticationDelegate: auth, group: .singleton)
        defer { server.channel.close(promise: nil) }
        configure(server)
        let port = try #require(server.channel.localAddress?.port)
        let known = directory.appendingPathComponent("known_hosts")
        try "[127.0.0.1]:\(port) \(String(openSSHPublicKey: host.publicKey))\n".write(
            to: known, atomically: true, encoding: .utf8
        )
        let args = [
            "-F", "/dev/null", "-oPort=\(port)", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
            "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
            "-oUserKnownHostsFile=\(known.path)", "-i", identity
        ] + options + ["test@127.0.0.1"]
        return try await run(tool, args, in: directory, input: input)
    }

    private func run(_ tool: String, _ args: [String], in directory: URL, input: String = "") async throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/\(tool)")
        process.arguments = args
        process.environment = ["PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "LC_ALL": "C"]
        let stdin = directory.appendingPathComponent("stdin")
        let stdout = directory.appendingPathComponent("stdout")
        let stderr = directory.appendingPathComponent("stderr")
        try Data(input.utf8).write(to: stdin)
        try Data().write(to: stdout)
        try Data().write(to: stderr)
        process.standardInput = try FileHandle(forReadingFrom: stdin)
        process.standardOutput = try FileHandle(forWritingTo: stdout)
        process.standardError = try FileHandle(forWritingTo: stderr)
        let status: Int32 = try await withCheckedThrowingContinuation { done in
            let watchdog = DispatchWorkItem { [weak process] in
                if let process, process.isRunning { process.terminate() }
            }
            process.terminationHandler = { child in
                watchdog.cancel()
                done.resume(returning: child.terminationStatus)
            }
            do {
                try process.run()
                DispatchQueue.global().asyncAfter(deadline: .now() + 15, execute: watchdog)
            } catch { done.resume(throwing: error) }
        }
        let log = try String(contentsOf: stderr, encoding: .utf8)
        try #require(status == 0, "OpenSSH \(tool) failed: \(log)")
        return try String(contentsOf: stdout, encoding: .utf8)
    }
}
#endif

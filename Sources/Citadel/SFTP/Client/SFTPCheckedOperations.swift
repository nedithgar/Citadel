import NIO
import Logging

extension SSHClient {
    /// For callers that handle sensitive remote paths.
    public func openPrivateSFTP() async throws -> SFTPClient {
        try await openSFTP(logger: Logger(label: "citadel.sftp.private") { _ in SwiftLogNoOpLogHandler() })
    }
}

extension SFTPClient {
    static let posixRenameExtension = "posix-rename@openssh.com"

    static func supportsPosixRename(_ advertised: [(String, String)]) -> Bool {
        advertised.contains { $0.0 == posixRenameExtension && $0.1 == "1" }
    }

    /// Reflects the capabilities negotiated on this subsystem channel.
    public var supportsAtomicReplacement: Bool {
        negotiatedPosixRename.withLockedValue { $0 }
    }

    /// Replace a destination with POSIX rename semantics. Never emulate this with remove + rename.
    public func replaceAtomically(at destination: String, with source: String) async throws {
        guard supportsAtomicReplacement else { throw CitadelError.unsupported }
        try Task.checkCancellation()
        let request = SFTPMessage.Rename(
            requestId: allocateRequestId(), oldPath: source, newPath: destination,
            flags: 0, usesPosixRename: true
        )
        guard case .status(let status) = try await sendRequest(.rename(request)),
              status.errorCode == .ok else { throw SFTPError.invalidResponse }
    }

    /// Inspect the directory entry itself, including when it is a symbolic link.
    public func linkAttributes(at path: String) async throws -> SFTPFileAttributes {
        let response = try await sendRequest(.lstat(.init(requestId: allocateRequestId(), path: path)))
        guard case .attributes(let result) = response else { throw SFTPError.invalidResponse }
        return result.attributes
    }

    /// Consume one server page at a time. Return false to stop after the current page.
    public func readDirectoryPages(
        at path: String, consume: @Sendable ([SFTPPathComponent]) async throws -> Bool
    ) async throws {
        try Task.checkCancellation()
        let opened = try await sendRequest(.opendir(.init(requestId: allocateRequestId(), handle: path)))
        guard case .handle(let directory) = opened else { throw SFTPError.invalidResponse }
        func closeDirectory() async throws {
            let result = try await sendRequest(.closeFile(.init(requestId: allocateRequestId(), handle: directory.handle)))
            guard case .status(let status) = result, status.errorCode == .ok else {
                throw SFTPError.invalidResponse
            }
        }
        do {
            while true {
                try Task.checkCancellation()
                let result = try await sendRequest(.readdir(.init(requestId: allocateRequestId(), handle: directory.handle)))
                if case .status(let status) = result, status.errorCode == .eof { break }
                guard case .name(let page) = result, !page.components.isEmpty else {
                    throw SFTPError.invalidResponse
                }
                if try await !consume(page.components) { break }
            }
        } catch {
            try? await closeDirectory()
            throw error
        }
        try await closeDirectory()
    }
}

extension SFTPFile {
    /// Fetch attributes for this open handle even if its original path now names another file.
    public func readHandleAttributes() async throws -> SFTPFileAttributes {
        guard isActive else { throw SFTPError.fileHandleInvalid }
        let response = try await client.sendRequest(.fstat(.init(requestId: client.allocateRequestId(), handle: handle)))
        guard case .attributes(let result) = response else { throw SFTPError.invalidResponse }
        return result.attributes
    }
}

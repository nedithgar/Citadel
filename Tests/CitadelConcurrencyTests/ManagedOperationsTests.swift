import NIO
import Testing
@testable import Citadel

@Suite("Managed channel and SFTP requests")
struct ManagedOperationsTests {
    @Test func capturePreservesBytesAndDistinguishesNoExitStatus() {
        let capture = CommandCapture(limit: 5)
        #expect(capture.append(.stdout(ByteBuffer(bytes: [255, 0]))))
        #expect(capture.append(.stderr(ByteBuffer(bytes: [1, 2, 3]))))
        #expect(capture.snapshot.exitStatus == nil)
        #expect(!capture.snapshot.reachedLimit)
        #expect(!capture.append(.stdout(ByteBuffer(bytes: [4]))))
        capture.recordExit(17)
        let value = capture.snapshot
        #expect(value.exitStatus == 17)
        #expect(value.reachedLimit)
        #expect(Array(value.stdout.readableBytesView) == [255, 0])
        #expect(Array(value.stderr.readableBytesView) == [1, 2, 3])
    }

    @Test func atomicRenameNegotiatesExactVersionAndUsesExtendedPacket() throws {
        let name = "posix-rename@openssh.com"
        #expect(!SFTPClient.supportsPosixRename([]))
        #expect(!SFTPClient.supportsPosixRename([(name, "2"), ("other", "1")]))
        #expect(SFTPClient.supportsPosixRename([(name, "2"), (name, "1")]))
        let rename = SFTPMessage.Rename(requestId: 32, oldPath: "a", newPath: "b", flags: 0, usesPosixRename: true)
        var bytes = ByteBuffer()
        try SFTPMessageSerializer().encode(data: .rename(rename), out: &bytes)
        let size = bytes.readInteger(as: UInt32.self)
        #expect(size == UInt32(bytes.readableBytes))
        #expect(bytes.readInteger(as: UInt8.self) == 200)
        #expect(bytes.readInteger(as: UInt32.self) == 32)
        for string in [name, "a", "b"] {
            #expect(bytes.readInteger(as: UInt32.self) == UInt32(string.utf8.count))
            #expect(bytes.readString(length: string.utf8.count) == string)
        }
        #expect(bytes.readableBytes == 0)
        var basic = rename
        basic.usesPosixRename = false
        #expect(SFTPMessage.rename(basic).messageType == .rename)
    }
}

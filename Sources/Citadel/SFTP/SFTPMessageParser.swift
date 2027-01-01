import Foundation
import NIO

struct SFTPMessageParser: ByteToMessageDecoder {
    typealias InboundOut = SFTPMessage
    var isServer = false
    
    mutating func decode(context: ChannelHandlerContext, buffer: inout ByteBuffer) throws -> DecodingState {
        let oldReaderIndex = buffer.readerIndex
        
        guard let length = buffer.readInteger(as: UInt32.self) else { return .needMoreData }
        guard length > 0 else { throw SFTPError.unknownMessage }
        guard
            let typeByte = buffer.readInteger(as: UInt8.self),
            var payload = buffer.readSlice(length: Int(length) - 1) // 1 for the already parsed type
        else {
            buffer.moveReaderIndex(to: oldReaderIndex)
            return .needMoreData
        }
        
        guard let type = SFTPMessageType(rawValue: typeByte) else {
            throw SFTPError.unknownMessage
        }
        
        let requestId = payload.getInteger(at: payload.readerIndex, as: UInt32.self)
        do {
            let message = try parse(type, payload: &payload)
            context.fireChannelRead(wrapInboundOut(message))
        } catch {
            // A complete request with a known ID can be rejected without losing framing.
            guard isServer, let requestId, [.extended, .lstat, .opendir, .readdir, .closeFile].contains(type)
            else { throw error }
            let code = error as? SFTPStatusCode ?? .badMessage
            context.channel.writeAndFlush(SFTPMessage.serverStatus(requestId, code), promise: nil)
        }
        return .continue
    }

    private func parse(_ type: SFTPMessageType, payload: inout ByteBuffer) throws -> SFTPMessage {
        let message: SFTPMessage
        switch type {
        case .initialize:
            guard let version = payload.readInteger(as: UInt32.self) else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .initialize(.init(version: .init(version)))
        case .version:
            guard let version = payload.readInteger(as: UInt32.self) else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            var extensionData = [(String, String)]()
            
            while payload.readableBytes > 0 {
                guard
                    let key = payload.readSSHString(),
                    let value = payload.readSSHString()
                else {
                    throw SFTPError.invalidPayload(type: type)
                }
                
                extensionData.append((key, value))
            }
            
            message = .version(
                .init(
                    version: .init(version),
                    extensionData: extensionData
                )
            )
        case .openFile:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let filePath = payload.readSSHString(),
                let pFlags = payload.readInteger(as: UInt32.self),
                let attributes = payload.readSFTPFileAttributes()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .openFile(
                .init(
                    requestId: requestId,
                    filePath: filePath,
                    pFlags: SFTPOpenFileFlags(rawValue: pFlags),
                    attributes: attributes
                )
            )
        case .closeFile:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer(),
                payload.readableBytes == 0
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .closeFile(
                .init(
                    requestId: requestId,
                    handle: handle
                )
            )
        case .read:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer(),
                let offset = payload.readInteger(as: UInt64.self),
                let length = payload.readInteger(as: UInt32.self)
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .read(
                .init(
                    requestId: requestId,
                    handle: handle,
                    offset: offset,
                    length: length
                )
            )
        case .write:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer(),
                let offset = payload.readInteger(as: UInt64.self),
                let data = payload.readSSHBuffer()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .write(
                .init(
                    requestId: requestId,
                    handle: handle,
                    offset: offset,
                    data: data
                )
            )
        case .status:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let errorCode = payload.readInteger(as: UInt32.self),
                let errorMessage = payload.readSSHString(),
                let languageTag = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .status(
                .init(
                    requestId: requestId,
                    errorCode: .init(errorCode),
                    message: errorMessage,
                    languageTag: languageTag
                )
            )
        case .handle:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .handle(
                .init(
                    requestId: requestId,
                    handle: handle.slice()
                )
            )
        case .data:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let data = payload.readSSHBuffer()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .data(
                .init(
                    requestId: requestId,
                    data: data.slice()
                )
            )
        case .stat:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .stat(
                .init(
                    requestId: requestId,
                    path: path
                )
            )
        case .mkdir:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSSHString(),
                let attributes = payload.readSFTPFileAttributes()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .mkdir(
                .init(
                    requestId: requestId,
                    filePath: path,
                    attributes: attributes
                )
            )
        case .rmdir:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .rmdir(
                .init(
                    requestId: requestId,
                    filePath: path
                )
            )
        case .lstat:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSFTPPath(),
                payload.readableBytes == 0
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .lstat(
                .init(
                    requestId: requestId,
                    path: path
                )
            )
        case .realpath:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .realpath(
                .init(
                    requestId: requestId,
                    path: path
                )
            )
        case .opendir:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSFTPPath(),
                payload.readableBytes == 0
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .opendir(
                .init(
                    requestId: requestId,
                    handle: handle
                )
            )
        case .readdir:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer(),
                payload.readableBytes == 0
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .readdir(
                .init(
                    requestId: requestId,
                    handle: handle
                )
            )
        case .attributes:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let attributes = payload.readSFTPFileAttributes()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .attributes(
                .init(
                    requestId: requestId,
                    attributes: attributes
                )
            )
        case .name:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let componentCount: UInt32 = payload.readInteger()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            var components = [SFTPPathComponent]()
            
            for _ in 0..<componentCount {
                guard
                    let filename = payload.readSSHString(),
                    let longname = payload.readSSHString(),
                    let attributes = payload.readSFTPFileAttributes()
                else {
                    throw SFTPError.invalidPayload(type: type)
                }
                
                components.append(
                    .init(
                        filename: filename,
                        longname: longname,
                        attributes: attributes
                    )
                )
            }
            
            message = .name(
                .init(
                    requestId: requestId,
                    components: components
                )
            )
        case .fstat:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .fstat(
                .init(
                    requestId: requestId,
                    handle: handle.slice()
                )
            )
        case .remove:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let filename = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .remove(
                .init(
                    requestId: requestId,
                    filename: filename
                )
            )
        case .setstat:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSSHString(),
                let attributes = payload.readSFTPFileAttributes()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .setstat(
                .init(
                    requestId: requestId,
                    path: path,
                    attributes: attributes
                )
            )
        case .fsetstat:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let handle = payload.readSSHBuffer(),
                let attributes = payload.readSFTPFileAttributes()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .fsetstat(
                .init(
                    requestId: requestId,
                    handle: handle,
                    attributes: attributes
                )
            )
        case .rename:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let oldPath = payload.readSSHString(),
                let newPath = payload.readSSHString(),
                let flags = payload.readInteger(as: UInt32.self)
            else {
                throw SFTPError.invalidPayload(type: type)
            }

            message = .rename(
                .init(
                    requestId: requestId,
                    oldPath: oldPath,
                    newPath: newPath,
                    flags: flags
                )
            )

        case .readlink:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let path = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .readlink(
                .init(
                    requestId: requestId,
                    path: path
                )
            )
        case .symlink:
            guard
                let requestId = payload.readInteger(as: UInt32.self),
                let linkPath = payload.readSSHString(),
                let targetPath = payload.readSSHString()
            else {
                throw SFTPError.invalidPayload(type: type)
            }
            
            message = .symlink(
                .init(
                    requestId: requestId,
                    linkPath: linkPath,
                    targetPath: targetPath
                )
            )
        case .extended:
            guard let requestId = payload.readInteger(as: UInt32.self),
                  let name = payload.readSSHString() else { throw SFTPError.invalidPayload(type: type) }
            guard name == SFTPMessage.Rename.posixExtension else { throw SFTPStatusCode.unsupportedOperation }
            guard let oldPath = payload.readSFTPPath(), let newPath = payload.readSFTPPath(),
                  payload.readableBytes == 0 else { throw SFTPError.invalidPayload(type: type) }
            message = .rename(.init(requestId: requestId, oldPath: oldPath, newPath: newPath,
                                    flags: 0, usesPosixRename: true))
        case .extendedReply:
            throw SFTPError.invalidPayload(type: type)
        }
        return message
    }
}

private extension ByteBuffer {
    // Never substitute replacement characters or pass embedded NULs to a filesystem delegate.
    mutating func readSFTPPath() -> String? {
        guard let bytes = readSSHBuffer(), !bytes.readableBytesView.contains(0) else { return nil }
        return String(bytes: bytes.readableBytesView, encoding: .utf8)
    }
}

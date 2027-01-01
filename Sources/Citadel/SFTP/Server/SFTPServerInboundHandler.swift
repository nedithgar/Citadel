import Foundation
import NIO
import Logging

/// SSH subsystem negotiation is complete here. SFTP errors must never produce another SSH request reply.
final class SFTPServerInboundHandler: ChannelInboundHandler {
    typealias InboundIn = SFTPMessage
    
    let logger: Logger
    let delegate: SFTPDelegate
    private var posixRenameDelegate: SFTPPosixRenameDelegate?
    var currentHandleID: UInt32 = 0
    var files = [UInt32: SFTPFileHandle]()
    private var directories = [UInt32: SFTPDirectoryCursor]()
    var previousTask: EventLoopFuture<Void>
    let username: String?
    
    init(logger: Logger, delegate: SFTPDelegate, eventLoop: EventLoop, username: String?) {
        self.logger = logger
        self.delegate = delegate
        self.previousTask = eventLoop.makeSucceededVoidFuture()
        self.username = username
    }
    
    func initialize(command: SFTPMessage.Initialize, context: ChannelHandlerContext) {
        guard command.version >= .v3 else {
            return context.channel.close(promise: nil)
        }
        
        // Dispatch extended requests only to the capability advertised on this channel.
        posixRenameDelegate = delegate as? SFTPPosixRenameDelegate
        context.writeAndFlush(
            NIOAny(SFTPMessage.version(
                .init(
                    version: .v3,
                    extensionData: posixRenameDelegate == nil ? [] : [(SFTPMessage.Rename.posixExtension, "1")]
                )
            )),
            promise: nil
        )
    }
    
    func makeContext() -> SSHContext {
        SSHContext(username: self.username)
    }
    
    func openFile(command: SFTPMessage.OpenFile, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: SFTPFileHandle.self)
        promise.completeWithTask {
            try await self.delegate.openFile(
                command.filePath,
                withAttributes: command.attributes,
                flags: command.pFlags,
                context: self.makeContext()
            )
        }
        
        _ = promise.futureResult.map { file -> SFTPMessage in
            let handle = self.currentHandleID
            self.files[handle] = file
            self.currentHandleID &+= 1
            
            return SFTPMessage.handle(
                SFTPMessage.Handle(
                    requestId: command.requestId,
                    handle: ByteBuffer(integer: handle, endianness: .big)
                )
            )
        }.flatMap { handle in
            context.writeAndFlush(NIOAny(handle))
        }
    }
    
    func closeFile(command: SFTPMessage.CloseFile, context: ChannelHandlerContext) {
        guard command.handle.readableBytes == 4,
              let id: UInt32 = command.handle.getInteger(at: command.handle.readerIndex) else {
            return context.channel.writeAndFlush(SFTPMessage.serverStatus(command.requestId, .failure), promise: nil)
        }
        
        if let file = files[id] {
            previousTask = previousTask.flatMap {
                let promise = context.eventLoop.makePromise(of: SFTPStatusCode.self)
                promise.completeWithTask {
                    try await file.close()
                }
                self.files[id] = nil
                return promise.futureResult.flatMap { status in
                    context.channel.writeAndFlush(
                        SFTPMessage.status(
                            SFTPMessage.Status(
                                requestId: command.requestId,
                                errorCode: status,
                                message: "uploaded",
                                languageTag: "EN"
                            )
                        )
                    )
                }.flatMapError { _ in
                    context.channel.close()
                }
            }
        } else if let worker = directories[id]?.close() {
            // Keep the cursor reachable for cancellation if the channel closes during a read.
            let channel = context.channel
            let closed = channel.eventLoop.makePromise(of: SFTPStatusCode.self)
            closed.completeWithTask { await worker.value }
            closed.futureResult.whenSuccess { status in
                self.directories[id] = nil
                if channel.isActive {
                    channel.writeAndFlush(SFTPMessage.serverStatus(command.requestId, status), promise: nil)
                }
            }
        } else {
            context.channel.writeAndFlush(SFTPMessage.serverStatus(command.requestId, .failure), promise: nil)
        }
    }

    func readFile(command: SFTPMessage.ReadFile, context: ChannelHandlerContext) {
        previousTask = previousTask.flatMap {
            self.withFileHandle(command.handle, context: context) { file -> ByteBuffer in
                try await file.read(at: command.offset, length: command.length)
            }.flatMap { data -> EventLoopFuture<Void> in
                if data.readableBytes == 0 {
                    return context.channel.writeAndFlush(
                        SFTPMessage.status(
                            .init(
                                requestId: command.requestId,
                                errorCode: .eof,
                                message: "EOF",
                                languageTag: "EN"
                            )
                        )
                    )
                } else {
                    return context.channel.writeAndFlush(
                        SFTPMessage.data(
                            SFTPMessage.FileData(
                                requestId: command.requestId,
                                data: data
                            )
                        )
                    )
                }
            }.flatMapError { _ in
                context.channel.close()
            }
        }
    }
    
    func writeFile(command: SFTPMessage.WriteFile, context: ChannelHandlerContext) {
        previousTask = previousTask.flatMap {
            self.withFileHandle(command.handle, context: context) { file -> SFTPStatusCode in
                try await file.write(command.data, atOffset: command.offset)
            }.flatMap { status -> EventLoopFuture<Void> in
                context.channel.writeAndFlush(
                    SFTPMessage.status(
                        SFTPMessage.Status(
                            requestId: command.requestId,
                            errorCode: status,
                            message: "",
                            languageTag: "EN"
                        )
                    )
                )
            }.flatMapError { _ in
                context.channel.close()
            }
        }
    }
    
    func createDir(command: SFTPMessage.MkDir, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: SFTPStatusCode.self)
        promise.completeWithTask {
            try await self.delegate.createDirectory(
                command.filePath,
                withAttributes: command.attributes,
                context: self.makeContext()
            )
        }
        
        _ = promise.futureResult.flatMap { status -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: status,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }.flatMapError { _ in
            context.channel.close()
        }
    }
    
    func removeDir(command: SFTPMessage.RmDir, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: SFTPStatusCode.self)
        promise.completeWithTask {
            try await self.delegate.removeDirectory(
                command.filePath,
                context: self.makeContext()
            )
        }
        
        _ =  promise.futureResult.flatMap { status -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: status,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }.flatMapError { _ in
            context.channel.close()
        }
    }
    
    private func attributes(path: String, requestID: UInt32, followLinks: Bool, context: ChannelHandlerContext) {
        let session = makeContext()
        respond(requestID, on: context.channel) { [delegate] in
            let attributes: SFTPFileAttributes
            if !followLinks, let links = delegate as? SFTPLinkAttributesDelegate {
                attributes = try await links.linkAttributes(atPath: path, context: session)
            } else {
                attributes = try await delegate.fileAttributes(atPath: path, context: session)
            }
            return .attributes(.init(requestId: requestID, attributes: attributes))
        }
    }

    private func respond(_ id: UInt32, on channel: Channel, operation: @escaping @Sendable () async throws -> SFTPMessage) {
        let result = channel.eventLoop.makePromise(of: SFTPMessage.self)
        result.completeWithTask { try await operation() }
        result.futureResult.whenComplete { outcome in
            guard channel.isActive else { return }
            switch outcome {
            case .success(let reply): channel.writeAndFlush(reply, promise: nil)
            case .failure(let error):
                channel.writeAndFlush(SFTPMessage.serverStatus(id, .init(delegateError: error)), promise: nil)
            }
        }
    }

    func realPath(command: SFTPMessage.RealPath, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: [SFTPPathComponent].self)
        promise.completeWithTask {
            try await self.delegate.realPath(for: command.path, context: self.makeContext())
        }
        
        _ = promise.futureResult.flatMap { components -> EventLoopFuture<Void> in
            context.writeAndFlush(
                NIOAny(SFTPMessage.name(
                    .init(
                        requestId: command.requestId,
                        components: components
                    )
                ))
            )
        }.flatMapErrorThrowing { _ in }
    }
    
    func openDir(command: SFTPMessage.OpenDir, context: ChannelHandlerContext) {
        let session = makeContext()
        let channel = context.channel
        let opened = context.eventLoop.makePromise(of: SFTPDirectoryCursor.self)
        opened.completeWithTask { [delegate] in
            let handle = try await delegate.openDirectory(atPath: command.handle, context: session)
            return SFTPDirectoryCursor(handle: handle, context: session, channel: channel)
        }
        opened.futureResult.whenComplete { result in
            switch result {
            case .success(let cursor):
                guard channel.isActive else { return cursor.disconnect() }
                let id = self.currentHandleID
                self.currentHandleID &+= 1
                self.directories[id] = cursor
                channel.writeAndFlush(SFTPMessage.handle(.init(
                    requestId: command.requestId, handle: ByteBuffer(integer: id)
                )), promise: nil)
            case .failure(let error):
                channel.writeAndFlush(SFTPMessage.serverStatus(command.requestId, .init(delegateError: error)), promise: nil)
            }
        }
    }

    func readDir(command: SFTPMessage.ReadDir, context: ChannelHandlerContext) {
        guard command.handle.readableBytes == 4,
              let id: UInt32 = command.handle.getInteger(at: command.handle.readerIndex),
              let cursor = directories[id], cursor.read(requestID: command.requestId) else {
            return context.channel.writeAndFlush(SFTPMessage.serverStatus(command.requestId, .failure), promise: nil)
        }
    }

    func channelInactive(context: ChannelHandlerContext) {
        for cursor in directories.values { cursor.disconnect() }
        directories.removeAll()
        context.fireChannelInactive()
    }

    func fileStat(command: SFTPMessage.FileStat, context: ChannelHandlerContext) {
        _ = self.withFileHandle(command.handle, context: context) { file in
            try await file.readFileAttributes()
        }.flatMap { attributes -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.attributes(
                    .init(
                        requestId: command.requestId,
                        attributes: attributes
                    )
                )
            )
        }.flatMapError { _ -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: .failure,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }
    }
    
    func removeFile(command: SFTPMessage.Remove, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: SFTPStatusCode.self)
        promise.completeWithTask {
            try await self.delegate.removeFile(command.filename, context: self.makeContext())
        }
        _ = promise.futureResult.flatMap { status -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: status,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }.flatMapErrorThrowing { _ in }
    }
    
    func fileSetStat(command: SFTPMessage.FileSetStat, context: ChannelHandlerContext) {
        _ = self.withFileHandle(command.handle, context: context) { handle in
            try await handle.setFileAttributes(to: command.attributes)
        }.flatMap { () -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: .ok,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }.flatMapError { _ -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: .failure,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }
    }
    
    func setStat(command: SFTPMessage.SetStat, context: ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: SFTPStatusCode.self)
        promise.completeWithTask {
            try await self.delegate.setFileAttributes(
                to: command.attributes,
                atPath: command.path,
                context: self.makeContext()
            )
        }
        _ = promise.futureResult.flatMap { status -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: status,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }.flatMapErrorThrowing { _ in }
    }
    
    func symlink(command: SFTPMessage.Symlink, context:ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: SFTPStatusCode.self)
        promise.completeWithTask {
            try await self.delegate.addSymlink(
                linkPath: command.linkPath,
                targetPath: command.targetPath,
                context: self.makeContext()
            )
        }
        _ = promise.futureResult.flatMap { status -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: status,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }.flatMapErrorThrowing { _ in }
    }

    func rename(command: SFTPMessage.Rename, context: ChannelHandlerContext) {
        let session = makeContext()
        respond(command.requestId, on: context.channel) { [delegate, posixRenameDelegate] in
            let status: SFTPStatusCode
            if command.usesPosixRename {
                guard let posix = posixRenameDelegate else {
                    throw SFTPStatusCode.unsupportedOperation
                }
                status = try await posix.posixRename(oldPath: command.oldPath, newPath: command.newPath, context: session)
            } else {
                status = try await delegate.rename(oldPath: command.oldPath, newPath: command.newPath,
                                                   flags: command.flags, context: session)
            }
            return .serverStatus(command.requestId, status)
        }
    }

    func readlink(command: SFTPMessage.Readlink, context:ChannelHandlerContext) {
        let promise = context.eventLoop.makePromise(of: [SFTPPathComponent].self)
        promise.completeWithTask {
            try await self.delegate.readSymlink(
                atPath: command.path,
                context: self.makeContext()
            )
        }
        _ = promise.futureResult.flatMap { components -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.name(
                    SFTPMessage.Name(
                        requestId: command.requestId,
                        components: components
                    )
                )
            )
        }.flatMapError { _ -> EventLoopFuture<Void> in
            context.channel.writeAndFlush(
                SFTPMessage.status(
                    SFTPMessage.Status(
                        requestId: command.requestId,
                        errorCode: .failure,
                        message: "",
                        languageTag: "EN"
                    )
                )
            )
        }
    }
    
    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        switch unwrapInboundIn(data) {
        case .initialize(let command):
            initialize(command: command, context: context)
        case .openFile(let command):
            openFile(command: command, context: context)
        case .closeFile(let command):
            closeFile(command: command, context: context)
        case .read(let command):
            readFile(command: command, context: context)
        case .write(let command):
            writeFile(command: command, context: context)
        case .mkdir(let command):
            createDir(command: command, context: context)
        case .opendir(let command):
            openDir(command: command, context: context)
        case .rmdir(let command):
            removeDir(command: command, context: context)
        case .stat(let command):
            attributes(path: command.path, requestID: command.requestId, followLinks: true, context: context)
        case .lstat(let command):
            attributes(path: command.path, requestID: command.requestId, followLinks: false, context: context)
        case .realpath(let command):
            realPath(command: command, context: context)
        case .readdir(let command):
            readDir(command: command, context: context)
        case .fstat(let command):
            fileStat(command: command, context: context)
        case .remove(let command):
            removeFile(command: command, context: context)
        case .fsetstat(let command):
            fileSetStat(command: command, context: context)
        case .setstat(let command):
            setStat(command: command, context: context)
        case .symlink(let command):
            symlink(command: command, context: context)
        case .readlink(let command):
            readlink(command: command, context: context)
        case .rename(let command):
            rename(command: command, context: context)
        case .version, .handle, .status, .data, .attributes, .name:
            // Client cannot send these messages
            context.channel.close(promise: nil)
        }
    }
    
    func withFileHandle<T>(_ handle: ByteBuffer, context: ChannelHandlerContext, perform: @Sendable @escaping (SFTPFileHandle) async throws -> T) -> EventLoopFuture<T> {
        guard
            let id: UInt32 = handle.getInteger(at: 0),
            let file = files[id]
        else {
            logger.error("bad SFTP file handle")
            return context.eventLoop.makeFailedFuture(SFTPError.fileHandleInvalid)
        }
        
        let promise = context.eventLoop.makePromise(of: T.self)
        promise.completeWithTask {
            try await perform(file)
        }
        return promise.futureResult
    }
    
    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case ChannelEvent.inputClosed:
            context.channel.close(promise: nil)
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }
}

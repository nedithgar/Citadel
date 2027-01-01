import Foundation
import NIO
import NIOSSH
import Logging

final class SFTPClientInboundHandler: ChannelInboundHandler {
    typealias InboundIn = SFTPMessage
    
    private enum State {
        case awaitingConfirmation
        case awaitingVersion
        case ready
    }

    private var state = State.awaitingConfirmation
    private let responses: SFTPResponses
    private let version: EventLoopPromise<SFTPMessage.Version>
    private let logger: Logger

    init(responses: SFTPResponses, version: EventLoopPromise<SFTPMessage.Version>, logger: Logger) {
        self.responses = responses
        self.version = version
        self.logger = logger
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        switch event {
        case is ChannelSuccessEvent where state == .awaitingConfirmation:
            guard version.futureResult.assumeIsolated().result == nil else { return }
            state = .awaitingVersion
            let initialize = SFTPMessage.initialize(.init(version: .v3))
            logger.debug("SSH accepted the SFTP request, starting SFTP v3")
            logger.trace("SFTP OUT: \(initialize.debugDescription)")
            context.channel.writeAndFlush(initialize).cascadeFailure(to: version)
        case is ChannelFailureEvent where state == .awaitingConfirmation:
            logger.warning("SSH rejected the SFTP request")
            version.fail(CitadelError.channelFailure)
        case ChannelEvent.inputClosed where state != .ready:
            version.fail(SFTPError.connectionClosed)
        default:
            context.fireUserInboundEventTriggered(event)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        if state != .ready { version.fail(error) }
        context.fireErrorCaught(error)
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let message = unwrapInboundIn(data)

        if state != .ready {
            guard state == .awaitingVersion, case .version(let reply) = message else {
                return version.fail(SFTPError.invalidResponse)
            }
            guard reply.version == .v3 else {
                logger.warning("Unsupported SFTP version \(reply.version.rawValue)")
                return version.fail(SFTPError.unsupportedVersion(reply.version))
            }
            state = .ready
            version.succeed(reply)
        } else if let response = SFTPResponse(message: message) {
            if let promise = responses.responses.removeValue(forKey: response.requestId) {
                if case .status(let status) = response {
                    switch status.errorCode {
                    case .eof, .ok:
                        promise.succeed(response)
                    default:
                        // logged as debug rather than warning because there are many cases in which a protocol error is
                        // not only nonfatal, but even expected (such as SSH_FX_EOF).
                        self.logger.debug("SFTP error received: \(status)")
                        promise.fail(status)
                    }
                } else {
                    promise.succeed(response)
                }
            } else {
                self.logger.warning("SFTP response received for nonexistent request, this is a protocol error")
                context.fireErrorCaught(SFTPError.noResponseTarget)
            }
        } else {
            self.logger.warning("SFTP received unrecognized response message, this is a protocol error")
            context.fireErrorCaught(SFTPError.invalidResponse)
        }
    }
}

import Foundation
import NIO

extension SFTPMessage {
    static func serverStatus(_ id: UInt32, _ code: SFTPStatusCode) -> SFTPMessage {
        .status(.init(requestId: id, errorCode: code, message: code.debugDescription, languageTag: "en"))
    }
}

extension SFTPStatusCode {
    /// Preserve an explicit status without sending the delegate's private error text or request ID.
    init(delegateError error: Error) {
        switch error {
        case let code as SFTPStatusCode: self = code
        case let status as SFTPMessage.Status: self = status.errorCode
        case SFTPError.errorStatus(let status): self = status.errorCode
        case CitadelError.unsupported: self = .unsupportedOperation
        case CitadelError.unauthorized: self = .permissionDenied
        case let error as POSIXError: self.init(fileError: error.code.rawValue)
        case let error as IOError: self.init(fileError: error.errnoCode)
        default: self = .failure
        }
        if self == .ok || self == .eof { self = .failure }
    }

    private init(fileError code: Int32) {
        switch code {
        case ENOENT, ENOTDIR: self = .noSuchFile
        case EPERM, EACCES: self = .permissionDenied
        case ENOSYS, ENOTSUP: self = .unsupportedOperation
        default: self = .failure
        }
    }
}

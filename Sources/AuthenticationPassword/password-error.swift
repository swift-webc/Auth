import Foundation

public enum PasswordError:
    Error,
    LocalizedError,
    Sendable,
    Equatable
{
    case invalidEncodedHash
    case invalidPolicy
    case hashingFailed
    /// The stored password names a pepper this service doesn't hold: a
    /// configuration fault, not a wrong password.
    case unknownPepper(String)
    case invalidLimit

    public var errorDescription: String? {
        switch self {
        case .invalidEncodedHash:
            return "The encoded password hash is malformed or unsupported."

        case .invalidPolicy:
            return "The password-hashing policy contains invalid limits."

        case .hashingFailed:
            return "The password could not be securely hashed."

        case .unknownPepper(let identifier):
            return "The password was hashed with pepper \(identifier), which is not configured."

        case .invalidLimit:
            return "The password-hashing concurrency limit must be at least 1."
        }
    }
}

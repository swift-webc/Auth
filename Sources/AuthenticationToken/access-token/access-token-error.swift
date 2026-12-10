import Foundation

public enum AccessTokenError:
    Error,
    LocalizedError,
    Sendable,
    Equatable
{
    case invalidPolicy
    case invalidConstraints
    case invalidTemporalClaims
    case invalidToken
    case invalidKey
    /// ML-DSA needs macOS 26 or later (or Linux).
    case algorithmUnavailable
    case signingFailed
    case verificationFailed
    /// No verification key has the token's `kid`.
    case unknownKey
    /// The header's `alg` is not the algorithm of the key with that `kid`.
    case algorithmMismatch
    case expired
    case notYetValid
    case unexpectedIssuer
    case unexpectedAudience
    case invalidTokenType
    case invalidClaims

    public var errorDescription: String? {
        switch self {
        case .invalidPolicy:
            return "The access-token policy is invalid."

        case .invalidConstraints:
            return "The access-token constraints are invalid."

        case .invalidTemporalClaims:
            return "The access token contains invalid temporal claims."

        case .invalidToken:
            return "The encoded access token is malformed."

        case .invalidKey:
            return "The access-token signing or verification key is invalid."

        case .algorithmUnavailable:
            return "This algorithm is not available on this system (ML-DSA needs macOS 26 or Linux)."

        case .signingFailed:
            return "Access-token signing failed."

        case .verificationFailed:
            return "Access-token verification failed."

        case .unknownKey:
            return "The access token was signed with an unknown key."

        case .algorithmMismatch:
            return "The access token's algorithm does not match its key."

        case .expired:
            return "The access token has expired."

        case .notYetValid:
            return "The access token is not valid yet."

        case .unexpectedIssuer:
            return "The access token was issued by an unexpected authority."

        case .unexpectedAudience:
            return "The access token is not intended for this audience."

        case .invalidTokenType:
            return "The token is not an access token."

        case .invalidClaims:
            return "The access token contains invalid claims."
        }
    }
}

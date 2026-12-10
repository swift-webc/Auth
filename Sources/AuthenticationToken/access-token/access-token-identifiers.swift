import Authentication
import Foundation
import Primitives

/// The token's own id (`jti`).
public struct AccessTokenIdentifier:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(StringIdentifierValidationError) {
        self.raw = try identifierText(raw, field: "token_identifier")
    }

    public static func random() -> Self {
        Self(unchecked: UUID().uuidString.lowercased())
    }

    private init(
        unchecked raw: String
    ) {
        self.raw = raw
    }

    public var description: String {
        raw
    }
}

public enum AccessTokenKeyIdentifierError:
    Error,
    LocalizedError,
    Sendable,
    Equatable
{
    case invalid(String)

    public var errorDescription: String? {
        switch self {
        case .invalid(let value):
            return "A key identifier is 1–64 of A–Z, a–z, 0–9, - and _, not \(value)."
        }
    }
}

/// Names a signing key (`kid`, `signing_keys.kid`): 1–64 characters of
/// A–Z, a–z, 0–9, `-` and `_`, so it is safe in a JWS header and a URL.
public struct AccessTokenKeyIdentifier:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(AccessTokenKeyIdentifierError) {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)

        guard
            (1...64).contains(value.utf8.count),
            value.utf8.allSatisfy(Base64URL.isAlphabet)
        else {
            throw .invalid(value)
        }

        self.raw = value
    }

    public var description: String {
        raw
    }
}

/// Who issued the token (`iss`).
public struct AccessTokenIssuerIdentifier:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(StringIdentifierValidationError) {
        self.raw = try identifierText(raw, field: "issuer")
    }

    public var description: String {
        raw
    }
}

/// Who the token is for (`aud`).
public struct AccessTokenAudienceIdentifier:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(StringIdentifierValidationError) {
        self.raw = try identifierText(raw, field: "audience")
    }

    public var description: String {
        raw
    }
}

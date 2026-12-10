import Crypto
import Foundation
import Primitives

public enum SessionSecretError:
    Error,
    LocalizedError,
    Sendable,
    Equatable
{
    case invalid_secret
    case invalid_digest
    case invalid_policy

    public var errorDescription: String? {
        switch self {
        case .invalid_secret:
            return "The session secret is malformed."
        case .invalid_digest:
            return "A session secret digest is 32 bytes."
        case .invalid_policy:
            return "The session rotation policy is invalid."
        }
    }
}

/// The secret in a session cookie: 32 random bytes, base64url without
/// padding (43 characters). The server stores only its `digest`
/// (`sessions.secret_digest`), so a database leak hands out no sessions.
/// Never printed.
public struct SessionSecret:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible,
    CustomDebugStringConvertible
{
    public static let byteCount = 32

    /// The cookie value.
    public let raw: String

    public init(
        _ raw: String
    ) throws(SessionSecretError) {
        guard
            raw.utf8.count == 43,
            let bytes = SessionBase64URL.decode(raw),
            bytes.count == Self.byteCount
        else {
            throw .invalid_secret
        }

        self.raw = raw
    }

    public static func generate() -> Self {
        var generator = SystemRandomNumberGenerator()
        let bytes = (0..<byteCount).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return Self(unchecked: SessionBase64URL.encode(bytes))
    }

    private init(
        unchecked raw: String
    ) {
        self.raw = raw
    }

    public var digest: SessionSecretDigest {
        SessionSecretDigest(unchecked: Data(SHA256.hash(data: Data(raw.utf8))))
    }

    public var description: String {
        "SessionSecret(redacted)"
    }

    public var debugDescription: String {
        description
    }
}

/// SHA-256 of a session secret: 32 bytes. Compared in constant time.
public struct SessionSecretDigest:
    CodableInvariant,
    Sendable,
    Hashable
{
    public let raw: Data

    public init(
        _ raw: Data
    ) throws(SessionSecretError) {
        guard raw.count == 32 else {
            throw .invalid_digest
        }
        self.raw = raw
    }

    fileprivate init(
        unchecked raw: Data
    ) {
        self.raw = raw
    }

    /// Constant time: how much of a digest matches says nothing.
    public func matches(
        _ other: SessionSecretDigest
    ) -> Bool {
        var difference: UInt8 = 0
        for (a, b) in zip(raw, other.raw) {
            difference |= a ^ b
        }
        return difference == 0
    }
}

internal enum SessionBase64URL {
    static func encode(
        _ bytes: [UInt8]
    ) -> String {
        Data(bytes)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(
        _ text: String
    ) -> Data? {
        guard text.utf8.allSatisfy({ byte in
            switch byte {
            case 0x30...0x39, 0x41...0x5A, 0x61...0x7A, 0x2D, 0x5F:
                return true
            default:
                return false
            }
        }) else {
            return nil
        }

        var base64 = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        while base64.utf8.count % 4 != 0 {
            base64 += "="
        }

        return Data(base64Encoded: base64)
    }
}

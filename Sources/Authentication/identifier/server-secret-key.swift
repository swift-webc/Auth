import Crypto
import Foundation
import Primitives

public enum ServerSecretKeyError:
    Error,
    LocalizedError,
    Sendable,
    Equatable
{
    case invalid_identifier(String)
    case too_short(minimumBytes: Int)

    public var errorDescription: String? {
        switch self {
        case .invalid_identifier(let value):
            return "A server key identifier is 1–32 of a–z, 0–9, - and _, not \(value)."

        case .too_short(let minimum):
            return "A server key needs at least \(minimum) bytes."
        }
    }
}

/// Names a server key, so a stored value records which key made it and keys
/// can rotate lazily (`password_credentials.pepper_id`, `totp_credentials.key_id`).
public struct ServerSecretKeyIdentifier:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(ServerSecretKeyError) {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)

        guard
            (1...32).contains(value.utf8.count),
            value.utf8.allSatisfy({ byte in
                switch byte {
                case 0x61...0x7A, 0x30...0x39, 0x2D, 0x5F:
                    return true
                default:
                    return false
                }
            })
        else {
            throw .invalid_identifier(value)
        }

        self.raw = value
    }

    public var description: String {
        raw
    }
}

/// A symmetric server-side secret (a pepper, a digest key, a sealing key),
/// loaded by the service from wherever it keeps keys. At least 32 bytes.
/// Never printed.
public struct ServerSecretKey:
    Sendable,
    CustomStringConvertible,
    CustomDebugStringConvertible
{
    public static let minimumByteCount = 32

    public let identifier: ServerSecretKeyIdentifier
    public let key: SymmetricKey

    public init(
        identifier: ServerSecretKeyIdentifier,
        bytes: some DataProtocol
    ) throws(ServerSecretKeyError) {
        guard bytes.count >= Self.minimumByteCount else {
            throw .too_short(minimumBytes: Self.minimumByteCount)
        }

        self.identifier = identifier
        self.key = SymmetricKey(data: Data(bytes))
    }

    /// HMAC-SHA256 of `data` under this key: 32 bytes.
    public func authenticationCode(
        for data: some DataProtocol
    ) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: data, using: key))
    }

    public var description: String {
        "ServerSecretKey(\(identifier.raw), redacted)"
    }

    public var debugDescription: String {
        description
    }
}

/// The keys a service holds for one purpose: the current one for new values,
/// older ones to read values made before a rotation.
public struct ServerSecretKeyRing:
    Sendable
{
    public let current: ServerSecretKey
    private let byIdentifier: [ServerSecretKeyIdentifier: ServerSecretKey]

    public init(
        current: ServerSecretKey,
        previous: [ServerSecretKey] = []
    ) {
        var keys: [ServerSecretKeyIdentifier: ServerSecretKey] = [:]

        for key in previous {
            keys[key.identifier] = key
        }

        keys[current.identifier] = current

        self.current = current
        self.byIdentifier = keys
    }

    public func key(
        _ identifier: ServerSecretKeyIdentifier
    ) -> ServerSecretKey? {
        byIdentifier[identifier]
    }

    /// Every key, current first: for values looked up by a keyed digest
    /// (compute one digest per key and match any).
    public var all: [ServerSecretKey] {
        [current] + byIdentifier.values
            .filter { $0.identifier != current.identifier }
            .sorted { $0.identifier.raw < $1.identifier.raw }
    }
}

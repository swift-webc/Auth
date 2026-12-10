import Authentication
import Foundation
import Primitives

/// A one-time code for a lost second factor: 10 Base32 characters (50 bits),
/// shown as `xxxxx-xxxxx`. Typed input is lowercased, and dashes and spaces
/// are dropped. Only a keyed digest is stored (`recovery_codes.code_digest`).
/// Never printed.
public struct RecoveryCode:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible,
    CustomDebugStringConvertible
{
    public static let length = 10

    /// Normalized: 10 characters, a–z and 2–7, no dash.
    public let raw: String

    public init(
        _ raw: String
    ) throws(FactorError) {
        let value = raw
            .lowercased()
            .filter { $0 != "-" && !$0.isWhitespace }

        guard
            value.count == Self.length,
            value.utf8.allSatisfy({ (0x61...0x7A).contains($0) || (0x32...0x37).contains($0) })
        else {
            throw .invalid_recovery_code
        }

        self.raw = value
    }

    /// A set of new codes (10 by default); show them once.
    public static func generate(
        count: Int = 10
    ) -> [RecoveryCode] {
        (0..<max(count, 0)).map { _ in
            var generator = SystemRandomNumberGenerator()
            // 7 random bytes give 56 bits; the first 10 Base32 characters use 50.
            let bytes = (0..<7).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
            let text = String(Base32.encode(bytes).lowercased().prefix(length))
            return RecoveryCode(unchecked: text)
        }
    }

    private init(
        unchecked raw: String
    ) {
        self.raw = raw
    }

    /// How it is shown to the person.
    public var display: String {
        "\(raw.prefix(5))-\(raw.suffix(5))"
    }

    /// HMAC-SHA256 under the server key: 32 bytes, stored with the key's id
    /// (`recovery_codes.pepper_id`). Lookup is by digest, so it is keyed,
    /// not salted.
    public func digest(
        with key: ServerSecretKey
    ) -> Data {
        key.authenticationCode(for: Data(raw.utf8))
    }

    public var description: String {
        "RecoveryCode(redacted)"
    }

    public var debugDescription: String {
        description
    }
}

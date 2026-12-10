import Crypto
import Foundation
import Primitives

/// A TOTP shared secret (RFC 6238). Never printed.
public struct TOTPSecret:
    Sendable,
    Hashable,
    CustomStringConvertible,
    CustomDebugStringConvertible
{
    public static let generatedByteCount = 20
    public static let minimumByteCount = 16

    public let bytes: Data

    public init(
        bytes: some DataProtocol
    ) throws(FactorError) {
        guard bytes.count >= Self.minimumByteCount else {
            throw .invalid_secret
        }
        self.bytes = Data(bytes)
    }

    /// From the Base32 text an authenticator app shows.
    public init(
        base32: String
    ) throws(FactorError) {
        guard let bytes = Base32.decode(base32) else {
            throw .invalid_secret
        }
        try self.init(bytes: bytes)
    }

    /// 20 random bytes (160 bits, the RFC's recommendation for SHA-1).
    public static func generate() -> Self {
        Self(unchecked: Data(SymmetricKey(size: .init(bitCount: generatedByteCount * 8)).withUnsafeBytes { Data($0) }))
    }

    private init(
        unchecked bytes: Data
    ) {
        self.bytes = bytes
    }

    public var base32: String {
        Base32.encode(bytes)
    }

    public var description: String {
        "TOTPSecret(redacted)"
    }

    public var debugDescription: String {
        description
    }
}

public enum TOTPAlgorithm:
    String,
    Sendable,
    Codable,
    Hashable,
    CaseIterable,
    StringParsableEnum
{
    case sha1 = "SHA1"
    case sha256 = "SHA256"
    case sha512 = "SHA512"
}

/// The code shape (`totp_credentials.algorithm`, `.digits`, `.period_seconds`).
/// The default, SHA-1 / 6 digits / 30 s, is what every authenticator app
/// supports (Apple Passwords included); HMAC-SHA-1 is not weakened by SHA-1
/// collisions.
public struct TOTPParameters:
    Sendable,
    Hashable,
    Codable
{
    public let algorithm: TOTPAlgorithm
    public let digits: Int
    public let period: Int

    public static let standard = TOTPParameters(unchecked: .sha1, digits: 6, period: 30)

    public init(
        algorithm: TOTPAlgorithm,
        digits: Int,
        period: Int
    ) throws(FactorError) {
        guard [6, 8].contains(digits), [30, 60].contains(period) else {
            throw .invalid_parameters
        }
        self.init(unchecked: algorithm, digits: digits, period: period)
    }

    private init(
        unchecked algorithm: TOTPAlgorithm,
        digits: Int,
        period: Int
    ) {
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
    }
}

/// Generates and checks TOTP codes.
public struct TOTP:
    Sendable
{
    public let secret: TOTPSecret
    public let parameters: TOTPParameters

    public init(
        secret: TOTPSecret,
        parameters: TOTPParameters = .standard
    ) {
        self.secret = secret
        self.parameters = parameters
    }

    /// The time step a moment falls in (`totp_credentials.last_used_step`).
    public func step(
        at date: Date
    ) -> Int64 {
        Int64((date.timeIntervalSince1970 / Double(parameters.period)).rounded(.down))
    }

    public func code(
        step: Int64
    ) -> String {
        var counter = UInt64(bitPattern: step).bigEndian
        let message = withUnsafeBytes(of: &counter) { Data($0) }
        let key = SymmetricKey(data: secret.bytes)

        let mac: [UInt8]
        switch parameters.algorithm {
        case .sha1:
            mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        case .sha256:
            mac = Array(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case .sha512:
            mac = Array(HMAC<SHA512>.authenticationCode(for: message, using: key))
        }

        // RFC 4226 dynamic truncation.
        let offset = Int(mac[mac.count - 1] & 0x0F)
        let binary = (UInt32(mac[offset] & 0x7F) << 24)
            | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8)
            | UInt32(mac[offset + 3])

        var modulus: UInt32 = 1
        for _ in 0..<parameters.digits {
            modulus *= 10
        }

        let value = String(binary % modulus)
        return String(repeating: "0", count: parameters.digits - value.count) + value
    }

    public func code(
        at date: Date
    ) -> String {
        code(step: step(at: date))
    }

    /// The step a typed code matches, within `window` steps either side of
    /// now, and later than `lastUsedStep` (so a code works once). Nil: no
    /// match. Store the returned step as `last_used_step`. Spaces in the
    /// typed code are ignored.
    public func verify(
        _ typed: String,
        at date: Date = Date(),
        window: Int64 = 1,
        after lastUsedStep: Int64? = nil
    ) -> Int64? {
        let code = typed.filter { !$0.isWhitespace }

        guard code.count == parameters.digits, code.allSatisfy(\.isASCII), code.allSatisfy(\.isNumber) else {
            return nil
        }

        let now = step(at: date)
        var matched: Int64?

        // Every candidate is computed and compared, so timing doesn't say
        // which step matched.
        for candidate in (now - window)...(now + window) {
            if constantTimeEqual(self.code(step: candidate), code), matched == nil {
                matched = candidate
            }
        }

        guard let matched else {
            return nil
        }

        if let lastUsedStep, matched <= lastUsedStep {
            return nil
        }

        return matched
    }

    /// The `otpauth://` link an authenticator app scans (as a QR code) or
    /// opens. `issuer` is the service name shown in the app; `account`
    /// tells the person which login it is (an email or username).
    public func provisioningURI(
        issuer: String,
        account: String
    ) throws(FactorError) -> String {
        guard
            !issuer.isEmpty, !account.isEmpty,
            !issuer.contains(":"), !account.contains(":")
        else {
            throw .invalid_label
        }

        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = "totp"
        components.path = "/\(issuer):\(account)"
        components.queryItems = [
            URLQueryItem(name: "secret", value: secret.base32),
            URLQueryItem(name: "issuer", value: issuer),
            URLQueryItem(name: "algorithm", value: parameters.algorithm.rawValue),
            URLQueryItem(name: "digits", value: String(parameters.digits)),
            URLQueryItem(name: "period", value: String(parameters.period)),
        ]

        guard let uri = components.string else {
            throw .invalid_label
        }

        return uri
    }
}

internal func constantTimeEqual(
    _ a: String,
    _ b: String
) -> Bool {
    let left = Array(a.utf8)
    let right = Array(b.utf8)

    guard left.count == right.count else {
        return false
    }

    var difference: UInt8 = 0
    for (x, y) in zip(left, right) {
        difference |= x ^ y
    }
    return difference == 0
}

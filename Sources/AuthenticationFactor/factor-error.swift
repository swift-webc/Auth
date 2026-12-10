import Foundation

public enum FactorError:
    Error,
    LocalizedError,
    Sendable,
    Equatable
{
    case invalid_secret
    case invalid_parameters
    case invalid_label
    case invalid_recovery_code
    case invalid_sealed_secret
    case unknown_key(String)
    case sealing_failed
    case opening_failed

    public var errorDescription: String? {
        switch self {
        case .invalid_secret:
            return "A TOTP secret is at least 16 bytes (Base32 when typed)."
        case .invalid_parameters:
            return "TOTP takes SHA1, SHA256 or SHA512, 6 or 8 digits, 30 or 60 seconds."
        case .invalid_label:
            return "The issuer and account name must not be empty or contain a colon."
        case .invalid_recovery_code:
            return "A recovery code is 10 characters of a–z and 2–7 (dashes and spaces are ignored)."
        case .invalid_sealed_secret:
            return "The sealed secret is malformed."
        case .unknown_key(let identifier):
            return "The secret was sealed with key \(identifier), which is not configured."
        case .sealing_failed:
            return "The secret could not be sealed."
        case .opening_failed:
            return "The sealed secret could not be opened: wrong key, wrong context, or tampered."
        }
    }
}

/// RFC 4648 Base32 (A–Z, 2–7), without padding: the alphabet of TOTP
/// secrets in `otpauth://` links, and of recovery codes (lowercased).
internal enum Base32 {
    static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    static func encode(
        _ data: some DataProtocol
    ) -> String {
        var output: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0

        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bits += 8

            while bits >= 5 {
                output.append(alphabet[Int((buffer >> UInt32(bits - 5)) & 0x1F)])
                bits -= 5
            }
        }

        if bits > 0 {
            output.append(alphabet[Int((buffer << UInt32(5 - bits)) & 0x1F)])
        }

        return String(decoding: output, as: UTF8.self)
    }

    /// Case-insensitive; spaces, dashes and `=` are skipped.
    static func decode(
        _ text: String
    ) -> Data? {
        var output: [UInt8] = []
        var buffer: UInt32 = 0
        var bits = 0

        for byte in text.uppercased().utf8 {
            if byte == 0x20 || byte == 0x2D || byte == 0x3D {
                continue
            }

            guard let value = alphabet.firstIndex(of: byte) else {
                return nil
            }

            buffer = (buffer << 5) | UInt32(value)
            bits += 5

            if bits >= 8 {
                output.append(UInt8((buffer >> UInt32(bits - 8)) & 0xFF))
                bits -= 8
            }
        }

        return Data(output)
    }
}

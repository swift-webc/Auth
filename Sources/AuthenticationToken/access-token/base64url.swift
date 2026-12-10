import Foundation

/// Base64url without padding (RFC 4648 §5), as JOSE uses it.
internal enum Base64URL {
    static func encode(
        _ data: some DataProtocol
    ) -> String {
        Data(data)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(
        _ text: some StringProtocol
    ) -> Data? {
        guard text.utf8.allSatisfy(isAlphabet) else {
            return nil
        }

        var base64 = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")

        switch base64.utf8.count % 4 {
        case 0:
            break
        case 2:
            base64 += "=="
        case 3:
            base64 += "="
        default:
            return nil
        }

        return Data(base64Encoded: base64)
    }

    static func isAlphabet(
        _ byte: UInt8
    ) -> Bool {
        switch byte {
        case 0x30...0x39, 0x41...0x5A, 0x61...0x7A, 0x2D, 0x5F:
            return true
        default:
            return false
        }
    }
}

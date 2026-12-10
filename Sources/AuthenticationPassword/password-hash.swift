import Primitives

/// A self-contained Argon2id PHC string (`$argon2id$v=19$m=…,t=…,p=…$salt$hash`),
/// as stored in `password_credentials.password_hash`.
public struct PasswordHash:
    CodableInvariant,
    Sendable,
    Hashable
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(PasswordError) {
        guard Self.isSupported(raw) else {
            throw .invalidEncodedHash
        }

        self.raw = raw
    }
}

private extension PasswordHash {
    static func isSupported(
        _ encoded: String
    ) -> Bool {
        let bytes = Array(encoded.utf8)

        guard
            !bytes.isEmpty,
            bytes.count <= 127,
            bytes.allSatisfy({ byte in
                (0x21...0x7E).contains(byte)
            })
        else {
            return false
        }

        let parts = encoded.split(
            separator: "$",
            omittingEmptySubsequences: false
        )

        guard
            parts.count == 6,
            parts[0].isEmpty,
            parts[1] == "argon2id",
            parts[2] == "v=19"
        else {
            return false
        }

        let parameters = parts[3].split(
            separator: ",",
            omittingEmptySubsequences: false
        )

        guard
            parameters.count == 3,
            positiveValue(
                parameters[0],
                prefix: "m="
            ) != nil,
            positiveValue(
                parameters[1],
                prefix: "t="
            ) != nil,
            positiveValue(
                parameters[2],
                prefix: "p="
            ) != nil,
            isUnpaddedBase64(parts[4]),
            isUnpaddedBase64(parts[5])
        else {
            return false
        }

        return true
    }

    static func positiveValue(
        _ component: Substring,
        prefix: String
    ) -> Int? {
        guard component.hasPrefix(prefix) else {
            return nil
        }

        let rawValue = component.dropFirst(
            prefix.count
        )

        guard
            let value = Int(rawValue),
            value > 0
        else {
            return nil
        }

        return value
    }

    static func isUnpaddedBase64(
        _ value: Substring
    ) -> Bool {
        guard !value.isEmpty else {
            return false
        }

        return value.utf8.allSatisfy { byte in
            switch byte {
            case 0x30...0x39,
                 0x41...0x5A,
                 0x61...0x7A,
                 0x2B,
                 0x2F:
                return true

            default:
                return false
            }
        }
    }
}

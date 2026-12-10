import Authentication
import Crypto
import Foundation

/// A secret the server must be able to read back (a TOTP secret), encrypted
/// with AES-256-GCM under a server key (`totp_credentials.secret_ciphertext`,
/// `.key_id`). The `context` is bound in as associated data, so a ciphertext
/// copied onto another account's row fails to open.
public struct SealedSecret:
    Sendable,
    Hashable
{
    public let key: ServerSecretKeyIdentifier
    /// Nonce, ciphertext and tag (AES-GCM combined form).
    public let ciphertext: Data

    public init(
        key: ServerSecretKeyIdentifier,
        ciphertext: Data
    ) throws(FactorError) {
        // 12-byte nonce + 16-byte tag around at least one byte.
        guard ciphertext.count > 28 else {
            throw .invalid_sealed_secret
        }

        self.key = key
        self.ciphertext = ciphertext
    }

    public static func seal(
        _ plaintext: some DataProtocol,
        context: String,
        with keys: ServerSecretKeyRing
    ) throws(FactorError) -> SealedSecret {
        let key = keys.current

        let box: AES.GCM.SealedBox
        do {
            box = try AES.GCM.seal(
                Data(plaintext),
                using: key.key,
                authenticating: Data(context.utf8)
            )
        } catch {
            throw .sealing_failed
        }

        guard let combined = box.combined else {
            throw .sealing_failed
        }

        return try SealedSecret(key: key.identifier, ciphertext: combined)
    }

    public func open(
        context: String,
        with keys: ServerSecretKeyRing
    ) throws(FactorError) -> Data {
        guard let serverKey = keys.key(key) else {
            throw .unknown_key(key.raw)
        }

        do {
            return try AES.GCM.open(
                AES.GCM.SealedBox(combined: ciphertext),
                using: serverKey.key,
                authenticating: Data(context.utf8)
            )
        } catch {
            throw .opening_failed
        }
    }
}

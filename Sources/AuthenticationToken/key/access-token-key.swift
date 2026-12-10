import Crypto
import Foundation

// One internal seam per algorithm, so the ML-DSA code can carry its
// availability (CryptoKit's ML-DSA on macOS needs 26; on Linux swift-crypto
// uses BoringSSL) while the key types stay usable everywhere.

internal protocol AccessTokenSigner: Sendable {
    func signature(for data: Data) throws -> Data
}

internal protocol AccessTokenSignatureVerifier: Sendable {
    func isValidSignature(_ signature: Data, for data: Data) -> Bool
}

@available(macOS 26, iOS 26, *)
private struct MLDSA65Signer: AccessTokenSigner {
    let key: MLDSA65.PrivateKey

    func signature(for data: Data) throws -> Data {
        try key.signature(for: data)
    }
}

@available(macOS 26, iOS 26, *)
private struct MLDSA65Verifier: AccessTokenSignatureVerifier {
    let key: MLDSA65.PublicKey

    func isValidSignature(_ signature: Data, for data: Data) -> Bool {
        key.isValidSignature(signature, for: data)
    }
}

private struct ES256Signer: AccessTokenSigner {
    let key: P256.Signing.PrivateKey

    /// JWS wants the raw `r || s` form (64 bytes), not DER.
    func signature(for data: Data) throws -> Data {
        try key.signature(for: data).rawRepresentation
    }
}

private struct ES256Verifier: AccessTokenSignatureVerifier {
    let key: P256.Signing.PublicKey

    func isValidSignature(_ signature: Data, for data: Data) -> Bool {
        guard let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else {
            return false
        }
        return key.isValidSignature(parsed, for: data)
    }
}

/// A private key that signs access tokens. Never printed.
public struct AccessTokenSigningKey:
    Sendable,
    CustomStringConvertible,
    CustomDebugStringConvertible
{
    public let identifier: AccessTokenKeyIdentifier
    public let algorithm: AccessTokenAlgorithm
    /// The matching public key, for `signing_keys.public_key` and the JWKS.
    public let verificationKey: AccessTokenVerificationKey

    internal let signer: any AccessTokenSigner

    /// An ML-DSA-65 key from its 32-byte seed (the form to keep in a key file).
    public static func mldsa65(
        identifier: AccessTokenKeyIdentifier,
        seed: some DataProtocol
    ) throws(AccessTokenError) -> Self {
        guard #available(macOS 26, iOS 26, *) else {
            throw .algorithmUnavailable
        }

        let key: MLDSA65.PrivateKey
        do {
            key = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
        } catch {
            throw .invalidKey
        }

        return Self(
            identifier: identifier,
            algorithm: .mldsa65,
            verificationKey: AccessTokenVerificationKey(
                identifier: identifier,
                algorithm: .mldsa65,
                publicKey: key.publicKey.rawRepresentation,
                verifier: MLDSA65Verifier(key: key.publicKey)
            ),
            signer: MLDSA65Signer(key: key)
        )
    }

    /// A new ML-DSA-65 key and its seed. Store the seed; it is the key.
    public static func generateMLDSA65(
        identifier: AccessTokenKeyIdentifier
    ) throws(AccessTokenError) -> (key: Self, seed: Data) {
        guard #available(macOS 26, iOS 26, *) else {
            throw .algorithmUnavailable
        }

        let seed: Data
        do {
            seed = try MLDSA65.PrivateKey().seedRepresentation
        } catch {
            throw .invalidKey
        }

        return (try mldsa65(identifier: identifier, seed: seed), seed)
    }

    /// An ES256 key from PEM (SEC1 `EC PRIVATE KEY` or PKCS#8).
    public static func es256(
        identifier: AccessTokenKeyIdentifier,
        privateKeyPEM: String
    ) throws(AccessTokenError) -> Self {
        let key: P256.Signing.PrivateKey
        do {
            key = try P256.Signing.PrivateKey(
                pemRepresentation: privateKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        } catch {
            throw .invalidKey
        }

        return Self(
            identifier: identifier,
            algorithm: .es256,
            verificationKey: AccessTokenVerificationKey(
                identifier: identifier,
                algorithm: .es256,
                publicKey: key.publicKey.x963Representation,
                verifier: ES256Verifier(key: key.publicKey)
            ),
            signer: ES256Signer(key: key)
        )
    }

    private init(
        identifier: AccessTokenKeyIdentifier,
        algorithm: AccessTokenAlgorithm,
        verificationKey: AccessTokenVerificationKey,
        signer: any AccessTokenSigner
    ) {
        self.identifier = identifier
        self.algorithm = algorithm
        self.verificationKey = verificationKey
        self.signer = signer
    }

    public var description: String {
        "AccessTokenSigningKey(\(identifier.raw), \(algorithm.rawValue), redacted)"
    }

    public var debugDescription: String {
        description
    }
}

/// A public key that verifies access tokens.
public struct AccessTokenVerificationKey:
    Sendable
{
    public let identifier: AccessTokenKeyIdentifier
    public let algorithm: AccessTokenAlgorithm
    /// ML-DSA-65: the raw 1952-byte key. ES256: the uncompressed point
    /// (X9.63, 65 bytes). What `signing_keys.public_key` stores.
    public let publicKey: Data

    internal let verifier: any AccessTokenSignatureVerifier

    /// From the stored form (`signing_keys.algorithm`, `.public_key`).
    public init(
        identifier: AccessTokenKeyIdentifier,
        algorithm: AccessTokenAlgorithm,
        publicKey: some DataProtocol
    ) throws(AccessTokenError) {
        let bytes = Data(publicKey)

        switch algorithm {
        case .mldsa65:
            guard #available(macOS 26, iOS 26, *) else {
                throw .algorithmUnavailable
            }

            do {
                self.verifier = MLDSA65Verifier(key: try MLDSA65.PublicKey(rawRepresentation: bytes))
            } catch {
                throw .invalidKey
            }

        case .es256:
            do {
                self.verifier = ES256Verifier(key: try P256.Signing.PublicKey(x963Representation: bytes))
            } catch {
                throw .invalidKey
            }
        }

        self.identifier = identifier
        self.algorithm = algorithm
        self.publicKey = bytes
    }

    /// An ES256 key from a PEM `PUBLIC KEY`.
    public static func es256(
        identifier: AccessTokenKeyIdentifier,
        publicKeyPEM: String
    ) throws(AccessTokenError) -> Self {
        let key: P256.Signing.PublicKey
        do {
            key = try P256.Signing.PublicKey(
                pemRepresentation: publicKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines)
            )
        } catch {
            throw .invalidKey
        }

        return Self(
            identifier: identifier,
            algorithm: .es256,
            publicKey: key.x963Representation,
            verifier: ES256Verifier(key: key)
        )
    }

    internal init(
        identifier: AccessTokenKeyIdentifier,
        algorithm: AccessTokenAlgorithm,
        publicKey: Data,
        verifier: any AccessTokenSignatureVerifier
    ) {
        self.identifier = identifier
        self.algorithm = algorithm
        self.publicKey = publicKey
        self.verifier = verifier
    }
}

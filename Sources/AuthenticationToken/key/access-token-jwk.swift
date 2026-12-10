import Foundation

/// A public verification key as a JSON Web Key, for the key set services
/// fetch from the issuer. ML-DSA uses the `AKP` key type from the JOSE ML-DSA
/// specification (`pub`: the raw public key); ES256 the usual `EC`/`P-256`.
public struct AccessTokenJWK:
    Sendable,
    Codable,
    Hashable
{
    public let kty: String
    public let kid: String
    public let alg: String
    public let use: String
    /// AKP.
    public let pub: String?
    /// EC.
    public let crv: String?
    public let x: String?
    public let y: String?

    public init(
        _ key: AccessTokenVerificationKey
    ) {
        self.kid = key.identifier.raw
        self.alg = key.algorithm.rawValue
        self.use = "sig"

        switch key.algorithm {
        case .mldsa65:
            self.kty = "AKP"
            self.pub = Base64URL.encode(key.publicKey)
            self.crv = nil
            self.x = nil
            self.y = nil

        case .es256:
            // X9.63 uncompressed: 0x04 || x (32) || y (32).
            let point = key.publicKey.dropFirst()
            self.kty = "EC"
            self.pub = nil
            self.crv = "P-256"
            self.x = Base64URL.encode(point.prefix(32))
            self.y = Base64URL.encode(point.suffix(32))
        }
    }

    /// Parses back into a verification key; anything unexpected is refused.
    public func verificationKey() throws(AccessTokenError) -> AccessTokenVerificationKey {
        let identifier: AccessTokenKeyIdentifier
        do {
            identifier = try AccessTokenKeyIdentifier(kid)
        } catch {
            throw .invalidKey
        }

        guard use == "sig", let algorithm = AccessTokenAlgorithm(rawValue: alg) else {
            throw .invalidKey
        }

        switch (algorithm, kty) {
        case (.mldsa65, "AKP"):
            guard let pub, let bytes = Base64URL.decode(pub) else {
                throw .invalidKey
            }
            return try AccessTokenVerificationKey(
                identifier: identifier,
                algorithm: .mldsa65,
                publicKey: bytes
            )

        case (.es256, "EC"):
            guard
                crv == "P-256",
                let x, let y,
                let xBytes = Base64URL.decode(x), xBytes.count == 32,
                let yBytes = Base64URL.decode(y), yBytes.count == 32
            else {
                throw .invalidKey
            }
            return try AccessTokenVerificationKey(
                identifier: identifier,
                algorithm: .es256,
                publicKey: Data([0x04]) + xBytes + yBytes
            )

        default:
            throw .invalidKey
        }
    }
}

/// `{"keys": [...]}`, what the issuer's key route serves.
public struct AccessTokenJWKSet:
    Sendable,
    Codable,
    Hashable
{
    public let keys: [AccessTokenJWK]

    public init(
        _ keys: [AccessTokenVerificationKey]
    ) {
        self.keys = keys.map(AccessTokenJWK.init)
    }

    public init(
        keys: [AccessTokenJWK]
    ) {
        self.keys = keys
    }

    /// Every key, or the first failure: a key set with a bad key is refused
    /// whole rather than half-loaded.
    public func verificationKeys() throws(AccessTokenError) -> [AccessTokenVerificationKey] {
        var parsed: [AccessTokenVerificationKey] = []
        for key in keys {
            parsed.append(try key.verificationKey())
        }
        return parsed
    }
}

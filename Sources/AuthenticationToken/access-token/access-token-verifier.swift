import Foundation

/// Verifies access tokens against a set of public keys (several during a
/// key rotation). The key is chosen by `kid`, and the header's `alg` must be
/// that key's algorithm: a token never chooses how it is checked.
public struct AccessTokenVerifier:
    Sendable
{
    public let policy: AccessTokenPolicy

    private let keys: [AccessTokenKeyIdentifier: AccessTokenVerificationKey]

    public init(
        verificationKeys: [AccessTokenVerificationKey],
        policy: AccessTokenPolicy
    ) throws(AccessTokenError) {
        guard !verificationKeys.isEmpty else {
            throw .invalidKey
        }

        var keys: [AccessTokenKeyIdentifier: AccessTokenVerificationKey] = [:]

        for key in verificationKeys {
            guard keys[key.identifier] == nil else {
                throw .invalidKey
            }
            keys[key.identifier] = key
        }

        self.policy = policy
        self.keys = keys
    }

    public func verify(
        _ token: AccessToken,
        at now: Date = Date()
    ) throws(AccessTokenError) -> AccessTokenClaims {
        let parts = token.raw.split(separator: ".", omittingEmptySubsequences: false)

        guard
            parts.count == 3,
            let headerData = Base64URL.decode(parts[0]),
            let payloadData = Base64URL.decode(parts[1]),
            let signature = Base64URL.decode(parts[2]),
            let header = try? JSONDecoder().decode(AccessTokenHeader.self, from: headerData)
        else {
            throw .invalidToken
        }

        guard header.typ == AccessTokenHeader.type else {
            throw .invalidTokenType
        }

        guard
            let identifier = try? AccessTokenKeyIdentifier(header.kid),
            let key = keys[identifier]
        else {
            throw .unknownKey
        }

        guard header.alg == key.algorithm.rawValue else {
            throw .algorithmMismatch
        }

        let signingInput = Data("\(parts[0]).\(parts[1])".utf8)

        guard key.verifier.isValidSignature(signature, for: signingInput) else {
            throw .verificationFailed
        }

        guard let payload = try? JSONDecoder().decode(AccessTokenPayload.self, from: payloadData) else {
            throw .invalidClaims
        }

        guard payload.iss == policy.issuer.raw else {
            throw .unexpectedIssuer
        }

        guard payload.aud == policy.audience.raw else {
            throw .unexpectedAudience
        }

        let leeway = policy.leewaySeconds

        guard now.addingTimeInterval(-leeway) < AccessTokenPayload.date(payload.exp) else {
            throw .expired
        }

        guard now.addingTimeInterval(leeway) >= AccessTokenPayload.date(payload.nbf) else {
            throw .notYetValid
        }

        do {
            return try payload.claims()
        } catch {
            throw .invalidClaims
        }
    }
}

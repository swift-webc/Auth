import Authorization
import Authentication
import AuthenticationToken
import Foundation
import TestFlows

extension AuthenticationFlowSuite {
    static var mldsaAccessTokenFlow: TestFlow {
        TestFlow(
            "access-token-mldsa",
            tags: [
                "authentication",
                "token",
                "jws",
                "ml-dsa",
                "post-quantum",
            ]
        ) {
            Step("ML-DSA-65 token round-trips and names its algorithm") {
                let fixture = try mldsaFixture()
                let token = try fixture.issuer.issue(
                    systemIdentity: fixture.systemIdentity,
                    session: fixture.session,
                    client: fixture.client,
                    authenticationMethods: [.pwd, .otp, .mfa]
                )

                let header = try jsonSegment(token, 0)
                try Expect.equal(header["alg"] as? String, "ML-DSA-65", "mldsa.header.alg")
                try Expect.equal(header["typ"] as? String, "at+jwt", "mldsa.header.typ")
                try Expect.equal(header["kid"] as? String, "pq-1", "mldsa.header.kid")

                let claims = try fixture.verifier.verify(token)
                try Expect.equal(claims.systemIdentity, fixture.systemIdentity, "mldsa.claims.sub")
                try Expect.equal(claims.authenticationMethods, [.pwd, .otp, .mfa], "mldsa.claims.amr")

                let payload = try jsonSegment(token, 1)
                try Expect.equal(payload["amr"] as? [String], ["mfa", "otp", "pwd"], "mldsa.payload.amr-sorted")
                try Expect.equal(payload["client_id"] as? String, "client:test-api", "mldsa.payload.client-id")
            }

            Step("seed reproduces the same key") {
                let generated = try AccessTokenSigningKey.generateMLDSA65(identifier: AccessTokenKeyIdentifier("pq-seed"))
                try Expect.equal(generated.seed.count, 32, "mldsa.seed.size")

                let reloaded = try AccessTokenSigningKey.mldsa65(identifier: AccessTokenKeyIdentifier("pq-seed"), seed: generated.seed)
                try Expect.equal(
                    reloaded.verificationKey.publicKey,
                    generated.key.verificationKey.publicKey,
                    "mldsa.seed.same-public-key"
                )
                try Expect.equal(reloaded.verificationKey.publicKey.count, 1952, "mldsa.public-key.size")
                try Expect.true("\(reloaded)".hasSuffix("redacted)"), "mldsa.key.redacted")
            }

            Step("a token can't choose its own algorithm or key") {
                let fixture = try mldsaFixture()
                let token = try fixture.issuer.issue(
                    systemIdentity: fixture.systemIdentity,
                    session: fixture.session,
                    client: fixture.client
                )

                let downgraded = try replacingHeader(token, ["alg": "ES256", "kid": "pq-1", "typ": "at+jwt"])
                try Expect.throwsError("mldsa.alg-mismatch") {
                    _ = try fixture.verifier.verify(downgraded)
                }

                let none = try replacingHeader(token, ["alg": "none", "kid": "pq-1", "typ": "at+jwt"])
                try Expect.throwsError("mldsa.alg-none") {
                    _ = try fixture.verifier.verify(none)
                }

                let unknown = try replacingHeader(token, ["alg": "ML-DSA-65", "kid": "other", "typ": "at+jwt"])
                try Expect.throwsError("mldsa.unknown-kid") {
                    _ = try fixture.verifier.verify(unknown)
                }

                let retyped = try replacingHeader(token, ["alg": "ML-DSA-65", "kid": "pq-1", "typ": "JWT"])
                try Expect.throwsError("mldsa.typ") {
                    _ = try fixture.verifier.verify(retyped)
                }
            }

            Step("expiry and leeway") {
                let fixture = try mldsaFixture()
                let issuedAt = Date(timeIntervalSince1970: 1_800_000_000)
                let token = try fixture.issuer.issue(
                    systemIdentity: fixture.systemIdentity,
                    session: fixture.session,
                    client: fixture.client,
                    issuedAt: issuedAt
                )

                _ = try fixture.verifier.verify(token, at: issuedAt.addingTimeInterval(299))

                try Expect.throwsError("mldsa.expired") {
                    _ = try fixture.verifier.verify(token, at: issuedAt.addingTimeInterval(300))
                }

                let lenient = try AccessTokenVerifier(
                    verificationKeys: [fixture.signingKey.verificationKey],
                    policy: AccessTokenPolicy(
                        issuer: fixture.policy.issuer,
                        audience: fixture.policy.audience,
                        lifetimeSeconds: 300,
                        leewaySeconds: 30
                    )
                )
                _ = try lenient.verify(token, at: issuedAt.addingTimeInterval(320))
                _ = try lenient.verify(token, at: issuedAt.addingTimeInterval(-20))
            }

            Step("key set round-trips both algorithms; ES256 and ML-DSA verify side by side") {
                let fixture = try mldsaFixture()
                let es256 = try AccessTokenSigningKey.es256(
                    identifier: AccessTokenKeyIdentifier("ec-1"),
                    privateKeyPEM: es256TestPrivateKeyPEM
                )

                let set = AccessTokenJWKSet([fixture.signingKey.verificationKey, es256.verificationKey])
                let decoded = try JSONDecoder().decode(AccessTokenJWKSet.self, from: JSONEncoder().encode(set))
                try Expect.equal(decoded.keys.map(\.kty), ["AKP", "EC"], "jwks.kty")

                let verifier = try AccessTokenVerifier(
                    verificationKeys: try decoded.verificationKeys(),
                    policy: fixture.policy
                )

                let pq = try fixture.issuer.issue(systemIdentity: fixture.systemIdentity, session: fixture.session, client: fixture.client)
                let ec = try AccessTokenIssuer(signingKey: es256, policy: fixture.policy)
                    .issue(systemIdentity: fixture.systemIdentity, session: fixture.session, client: fixture.client)

                _ = try verifier.verify(pq)
                _ = try verifier.verify(ec)

                let stored = try AccessTokenVerificationKey(
                    identifier: AccessTokenKeyIdentifier("pq-1"),
                    algorithm: .mldsa65,
                    publicKey: fixture.signingKey.verificationKey.publicKey
                )
                _ = try AccessTokenVerifier(verificationKeys: [stored], policy: fixture.policy).verify(pq)
            }

            Step("duplicate key ids are refused") {
                let fixture = try mldsaFixture()
                try Expect.throwsError("verifier.duplicate-kid") {
                    _ = try AccessTokenVerifier(
                        verificationKeys: [fixture.signingKey.verificationKey, fixture.signingKey.verificationKey],
                        policy: fixture.policy
                    )
                }
            }
        }
    }
}

private struct MLDSAFixture {
    let policy: AccessTokenPolicy
    let signingKey: AccessTokenSigningKey
    let issuer: AccessTokenIssuer
    let verifier: AccessTokenVerifier
    let systemIdentity: SystemIdentityIdentifier
    let session: SessionIdentifier
    let client: ClientIdentifier
}

private func mldsaFixture() throws -> MLDSAFixture {
    let policy = try AccessTokenPolicy(
        issuer: AccessTokenIssuerIdentifier("https://auth.example.com"),
        audience: AccessTokenAudienceIdentifier("api.example.com"),
        lifetimeSeconds: 300
    )

    let key = try AccessTokenSigningKey.mldsa65(
        identifier: AccessTokenKeyIdentifier("pq-1"),
        seed: [UInt8](repeating: 0x42, count: 32)
    )

    return MLDSAFixture(
        policy: policy,
        signingKey: key,
        issuer: AccessTokenIssuer(signingKey: key, policy: policy),
        verifier: try AccessTokenVerifier(verificationKeys: [key.verificationKey], policy: policy),
        systemIdentity: try SystemIdentityIdentifier("45b788e8-8078-4a94-9f56-e1ddba460d28"),
        session: try SessionIdentifier("6873abe1-e093-4323-9791-98de24e0f918"),
        client: try ClientIdentifier("client:test-api")
    )
}

private func base64url(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func segmentData(_ token: AccessToken, _ index: Int) throws -> Data {
    var text = String(token.raw.split(separator: ".")[index])
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    while text.count % 4 != 0 { text += "=" }
    guard let data = Data(base64Encoded: text) else { throw AccessTokenError.invalidToken }
    return data
}

private func jsonSegment(_ token: AccessToken, _ index: Int) throws -> [String: Any] {
    guard let object = try JSONSerialization.jsonObject(with: segmentData(token, index)) as? [String: Any] else {
        throw AccessTokenError.invalidToken
    }
    return object
}

private func replacingHeader(_ token: AccessToken, _ header: [String: String]) throws -> AccessToken {
    let parts = token.raw.split(separator: ".").map(String.init)
    let encoded = base64url(try JSONSerialization.data(withJSONObject: header, options: [.sortedKeys]))
    return try AccessToken([encoded, parts[1], parts[2]].joined(separator: "."))
}

private let es256TestPrivateKeyPEM = """
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIMh5X0M3qRTra62fccbjPirzgTrrldER2+wDvoS1J0/UoAoGCCqGSM49
AwEHoUQDQgAE2XPUh8nAqh1dG7e52X4zuKB7BHoxlASqlkBeijgo4LEMZj2smXUi
e3KTjCUMMunYtbu+dLIcdgUVRzrX0wje9g==
-----END EC PRIVATE KEY-----
"""

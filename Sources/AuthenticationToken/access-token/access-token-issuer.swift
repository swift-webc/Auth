import Authorization
import Authentication
import Foundation

/// Signs access tokens with one key. Times are whole seconds, as they travel.
public struct AccessTokenIssuer:
    Sendable
{
    public let policy: AccessTokenPolicy
    public let signingKey: AccessTokenSigningKey

    public init(
        signingKey: AccessTokenSigningKey,
        policy: AccessTokenPolicy
    ) {
        self.policy = policy
        self.signingKey = signingKey
    }

    public func issue(
        systemIdentity: SystemIdentityIdentifier,
        session: SessionIdentifier,
        client: ClientIdentifier,
        scopes: Set<AuthorizationScope> = [],
        authenticationMethods: Set<AuthenticationMethod> = [],
        assurances: Set<AuthenticationAssurance> = [],
        authenticatedAt: Date? = nil,
        issuedAt: Date = Date(),
        tokenIdentifier: AccessTokenIdentifier = .random()
    ) throws(AccessTokenError) -> AccessToken {
        let issuedAt = AccessTokenPayload.date(AccessTokenPayload.seconds(issuedAt))
        let authenticatedAt = authenticatedAt.map {
            AccessTokenPayload.date(AccessTokenPayload.seconds($0))
        } ?? issuedAt

        let claims = try AccessTokenClaims(
            tokenIdentifier: tokenIdentifier,
            issuer: policy.issuer,
            audience: policy.audience,
            systemIdentity: systemIdentity,
            session: session,
            client: client,
            scopes: scopes,
            authenticationMethods: authenticationMethods,
            assurances: assurances,
            authenticatedAt: authenticatedAt,
            issuedAt: issuedAt,
            notBefore: issuedAt,
            expiresAt: issuedAt.addingTimeInterval(policy.lifetimeSeconds)
        )

        let header = AccessTokenHeader(
            alg: signingKey.algorithm.rawValue,
            kid: signingKey.identifier.raw,
            typ: AccessTokenHeader.type
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]

        let signingInput: String
        let signature: Data

        do {
            signingInput = Base64URL.encode(try encoder.encode(header))
                + "."
                + Base64URL.encode(try encoder.encode(AccessTokenPayload(claims)))
            signature = try signingKey.signer.signature(for: Data(signingInput.utf8))
        } catch {
            throw .signingFailed
        }

        return try AccessToken(signingInput + "." + Base64URL.encode(signature))
    }
}

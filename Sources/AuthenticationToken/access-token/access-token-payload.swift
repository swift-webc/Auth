import Authorization
import Authentication
import Foundation
import Primitives

/// The JWS header. `typ` is `at+jwt` (RFC 9068), so an access token can't be
/// passed off as another kind of JWT signed by the same key.
internal struct AccessTokenHeader:
    Codable
{
    static let type = "at+jwt"

    let alg: String
    let kid: String
    let typ: String
}

/// The claims as they travel: RFC 9068 names, times in whole seconds.
internal struct AccessTokenPayload:
    Codable
{
    let iss: String
    let aud: String
    let sub: String
    let jti: String
    let client_id: String
    let sid: String

    let iat: Int64
    let nbf: Int64
    let exp: Int64
    let auth_time: Int64

    /// Space-separated, sorted.
    let scope: String
    /// RFC 8176 values, sorted.
    let amr: [String]
    let assurance: [String]

    init(
        _ claims: AccessTokenClaims
    ) {
        self.iss = claims.issuer.raw
        self.aud = claims.audience.raw
        self.sub = claims.systemIdentity.stringValue
        self.jti = claims.tokenIdentifier.raw
        self.client_id = claims.client.raw
        self.sid = claims.session.stringValue

        self.iat = Self.seconds(claims.issuedAt)
        self.nbf = Self.seconds(claims.notBefore)
        self.exp = Self.seconds(claims.expiresAt)
        self.auth_time = Self.seconds(claims.authenticatedAt)

        self.scope = claims.scopes.map(\.rawValue).sorted().joined(separator: " ")
        self.amr = claims.authenticationMethods.map(\.rawValue).sorted()
        self.assurance = claims.assurances.map(\.rawValue).sorted()
    }

    static func seconds(
        _ date: Date
    ) -> Int64 {
        Int64(date.timeIntervalSince1970.rounded(.down))
    }

    static func date(
        _ seconds: Int64
    ) -> Date {
        Date(timeIntervalSince1970: TimeInterval(seconds))
    }

    func claims() throws -> AccessTokenClaims {
        let scopes = try Set(
            scope
                .split(separator: " ", omittingEmptySubsequences: true)
                .map { try AuthorizationScope(String($0)) }
        )

        return try AccessTokenClaims(
            tokenIdentifier: AccessTokenIdentifier(jti),
            issuer: AccessTokenIssuerIdentifier(iss),
            audience: AccessTokenAudienceIdentifier(aud),
            systemIdentity: SystemIdentityIdentifier(sub),
            session: SessionIdentifier(sid),
            client: ClientIdentifier(client_id),
            scopes: scopes,
            authenticationMethods: try parseEnumSet(amr, as: AuthenticationMethod.self),
            assurances: try parseEnumSet(assurance, as: AuthenticationAssurance.self),
            authenticatedAt: Self.date(auth_time),
            issuedAt: Self.date(iat),
            notBefore: Self.date(nbf),
            expiresAt: Self.date(exp)
        )
    }
}

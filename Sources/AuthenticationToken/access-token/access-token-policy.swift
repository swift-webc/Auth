import Foundation

public struct AccessTokenPolicy:
    Sendable,
    Equatable
{
    public let issuer: AccessTokenIssuerIdentifier
    public let audience: AccessTokenAudienceIdentifier
    public let lifetimeSeconds: TimeInterval
    /// Clock difference tolerated between issuer and verifier when checking
    /// `exp` and `nbf`.
    public let leewaySeconds: TimeInterval

    public init(
        issuer: AccessTokenIssuerIdentifier,
        audience: AccessTokenAudienceIdentifier,
        lifetimeSeconds: TimeInterval = 300,
        leewaySeconds: TimeInterval = 0
    ) throws(AccessTokenError) {
        guard
            lifetimeSeconds.isFinite,
            lifetimeSeconds > 0,
            leewaySeconds.isFinite,
            leewaySeconds >= 0,
            leewaySeconds < lifetimeSeconds
        else {
            throw .invalidPolicy
        }

        self.issuer = issuer
        self.audience = audience
        self.lifetimeSeconds = lifetimeSeconds
        self.leewaySeconds = leewaySeconds
    }
}

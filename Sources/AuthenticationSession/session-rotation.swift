import Foundation

/// What a presented cookie secret is, for one session row.
public enum SessionSecretMatch:
    Sendable,
    Equatable
{
    /// The current secret.
    case current
    /// The secret it was rotated from, within the grace window (a request
    /// that was already in flight, or a second tab): accept, don't rotate again.
    case previous
    /// The old secret after the grace window: someone else holds a copy.
    /// Revoke the session (`revocation_reason = 'reuse'`).
    case reuse
    /// Neither: not this session's secret.
    case none
}

/// Rotation of session secrets with reuse detection. Every `rotateAfter` the
/// server issues a new secret and keeps the old digest for `grace`; a stolen
/// cookie then stops working at the next rotation, and using it after that
/// reveals the theft.
public struct SessionSecretRotation:
    Sendable,
    Equatable
{
    public let rotateAfter: TimeInterval
    public let grace: TimeInterval

    public init(
        rotateAfter: TimeInterval = 15 * 60,
        grace: TimeInterval = 60
    ) throws(SessionSecretError) {
        guard
            rotateAfter.isFinite, rotateAfter > 0,
            grace.isFinite, grace >= 0,
            grace < rotateAfter
        else {
            throw .invalid_policy
        }

        self.rotateAfter = rotateAfter
        self.grace = grace
    }

    /// `rotatedAt`: when `current` replaced `previous` (`sessions.rotated_at`).
    public func match(
        _ presented: SessionSecretDigest,
        current: SessionSecretDigest,
        previous: SessionSecretDigest?,
        rotatedAt: Date?,
        at now: Date = Date()
    ) -> SessionSecretMatch {
        if presented.matches(current) {
            return .current
        }

        guard let previous, presented.matches(previous) else {
            return .none
        }

        guard let rotatedAt, now.timeIntervalSince(rotatedAt) <= grace else {
            return .reuse
        }

        return .previous
    }

    /// `since`: the last rotation, or the session's creation.
    public func isDue(
        since: Date,
        at now: Date = Date()
    ) -> Bool {
        now.timeIntervalSince(since) >= rotateAfter
    }
}

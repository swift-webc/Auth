import Primitives

/// An encoded access token: a compact JWS, three base64url segments.
/// Parsing checks the shape only; `AccessTokenVerifier` checks the rest.
public struct AccessToken:
    CodableInvariant,
    Sendable,
    Hashable
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(AccessTokenError) {
        let parts = raw.split(
            separator: ".",
            omittingEmptySubsequences: false
        )

        guard
            parts.count == 3,
            parts.allSatisfy({ part in
                !part.isEmpty && part.utf8.allSatisfy(Base64URL.isAlphabet)
            })
        else {
            throw .invalidToken
        }

        self.raw = raw
    }
}

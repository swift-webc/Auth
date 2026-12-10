import Primitives

/// The JWS algorithm of a signing key (`alg`, `signing_keys.algorithm`).
///
/// `mldsa65` (ML-DSA-65, FIPS 204) is the default: a post-quantum signature,
/// so tokens recorded today can't be forged once quantum computers break
/// elliptic curves. `es256` (ECDSA P-256) remains for verifying keys that
/// predate it and for peers that can't do ML-DSA yet.
public enum AccessTokenAlgorithm:
    String,
    Sendable,
    Codable,
    Hashable,
    CaseIterable,
    StringParsableEnum
{
    case mldsa65 = "ML-DSA-65"
    case es256 = "ES256"
}

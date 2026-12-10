import Authentication
import Foundation
import Sodium

/// What a service stores for a password: the Argon2id hash and the pepper it
/// was made with (`password_credentials.password_hash`, `.pepper_id`).
public struct StoredPassword:
    Sendable,
    Hashable
{
    public let hash: PasswordHash
    /// Nil: hashed without a pepper.
    public let pepper: ServerSecretKeyIdentifier?

    public init(
        hash: PasswordHash,
        pepper: ServerSecretKeyIdentifier?
    ) {
        self.hash = hash
        self.pepper = pepper
    }
}

/// Argon2id password hashing with an optional server pepper.
///
/// With a pepper, the password is first run through HMAC-SHA256 under the
/// pepper key and the 32-byte result is what Argon2id hashes. A stolen
/// database alone then can't be brute-forced: the pepper lives with the
/// service, not in the database. Peppers rotate lazily: `verify` reports
/// `rehash: true` when the stored password used an older pepper (or none),
/// or weaker Argon2id limits than the policy, and the caller stores a new
/// hash from the password it just checked.
///
/// Hashing is deliberately slow and memory-hungry; run calls through a
/// `PasswordHashingGate` so a burst of logins can't exhaust memory.
public struct PasswordAuthentication:
    Sendable
{
    public let policy: PasswordPolicy
    public let peppers: ServerSecretKeyRing?

    /// `peppers` nil: no pepper (only for tests and migrations of old data).
    public init(
        policy: PasswordPolicy = .interactive,
        peppers: ServerSecretKeyRing?
    ) {
        self.policy = policy
        self.peppers = peppers
    }

    public func hash(
        _ password: String
    ) throws(PasswordError) -> StoredPassword {
        let pepper = peppers?.current
        var input = Self.input(password, pepper: pepper)

        defer {
            Sodium().utils.zero(&input)
        }

        guard let encoded = Sodium().pwHash.str(
            passwd: input,
            opsLimit: policy.operations,
            memLimit: policy.memoryBytes
        ) else {
            throw .hashingFailed
        }

        guard let hash = try? PasswordHash(encoded) else {
            throw .hashingFailed
        }

        return StoredPassword(
            hash: hash,
            pepper: pepper?.identifier
        )
    }

    public func verify(
        _ password: String,
        against stored: StoredPassword
    ) throws(PasswordError) -> PasswordVerification {
        let pepper: ServerSecretKey?

        switch (stored.pepper, peppers) {
        case (let identifier?, let ring?):
            guard let key = ring.key(identifier) else {
                throw .unknownPepper(identifier.raw)
            }
            pepper = key

        case (let identifier?, nil):
            throw .unknownPepper(identifier.raw)

        case (nil, _):
            pepper = nil
        }

        var input = Self.input(password, pepper: pepper)

        defer {
            Sodium().utils.zero(&input)
        }

        let sodium = Sodium()

        guard sodium.pwHash.strVerify(
            hash: stored.hash.raw,
            passwd: input
        ) else {
            return .rejected
        }

        let weakerLimits = sodium.pwHash.strNeedsRehash(
            hash: stored.hash.raw,
            opsLimit: policy.operations,
            memLimit: policy.memoryBytes
        )

        let olderPepper = stored.pepper != peppers?.current.identifier

        return .accepted(
            rehash: weakerLimits || olderPepper
        )
    }

    private static func input(
        _ password: String,
        pepper: ServerSecretKey?
    ) -> [UInt8] {
        var bytes = Array(password.utf8)

        guard let pepper else {
            return bytes
        }

        defer {
            Sodium().utils.zero(&bytes)
        }

        return Array(pepper.authenticationCode(for: bytes))
    }
}

/// Bounds how many password hashes run at once. Each Argon2id call holds
/// `PasswordPolicy.memoryBytes` and a CPU core for its duration; size the
/// limit from the machine (cores, and memory / memoryBytes).
public actor PasswordHashingGate {
    public let limit: Int

    private var running = 0
    private var waiting: [CheckedContinuation<Void, Never>] = []

    public init(
        limit: Int
    ) throws(PasswordError) {
        guard limit >= 1 else {
            throw .invalidLimit
        }

        self.limit = limit
    }

    /// Runs `body` once a slot is free. The work itself runs outside the
    /// actor, so other callers can queue meanwhile.
    public nonisolated func run<Value: Sendable>(
        _ body: @Sendable () throws -> Value
    ) async rethrows -> Value {
        await acquire()

        do {
            let value = try body()
            await release()
            return value
        } catch {
            await release()
            throw error
        }
    }

    private func acquire() async {
        if running < limit {
            running += 1
            return
        }

        await withCheckedContinuation { continuation in
            waiting.append(continuation)
        }
    }

    private func release() {
        if waiting.isEmpty {
            running -= 1
        } else {
            waiting.removeFirst().resume()
        }
    }
}

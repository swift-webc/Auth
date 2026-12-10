import Authentication
import AuthenticationPassword
import Foundation
import TestFlows

extension AuthenticationFlowSuite {
    static var passwordFlow: TestFlow {
        TestFlow(
            "password",
            tags: [
                "authentication",
                "password",
                "cryptography",
            ]
        ) {
            Step("correct password is accepted, incorrect rejected") {
                let passwords = PasswordAuthentication(peppers: try pepperRing("p1"))
                let stored = try passwords.hash("correct horse battery staple")

                try Expect.equal(stored.pepper?.raw, "p1", "password.pepper-recorded")

                try Expect.equal(
                    try passwords.verify("correct horse battery staple", against: stored),
                    .accepted(rehash: false),
                    "password.correct.verification"
                )

                try Expect.equal(
                    try passwords.verify("incorrect password", against: stored),
                    .rejected,
                    "password.incorrect.verification"
                )
            }

            Step("same password produces distinct salted hashes") {
                let passwords = PasswordAuthentication(peppers: try pepperRing("p1"))
                let first = try passwords.hash("same password")
                let second = try passwords.hash("same password")

                try Expect.notEqual(first, second, "password.salt.distinct-hashes")
                try Expect.hasPrefix(first.hash.raw, "$argon2id$", "password.first.algorithm")
                try Expect.hasPrefix(second.hash.raw, "$argon2id$", "password.second.algorithm")
            }

            Step("the pepper is required: the hash alone doesn't verify") {
                let peppered = PasswordAuthentication(peppers: try pepperRing("p1"))
                let stored = try peppered.hash("pepper test")

                let otherKey = PasswordAuthentication(peppers: try pepperRing("p1", fill: 0x22))
                try Expect.equal(
                    try otherKey.verify("pepper test", against: stored),
                    .rejected,
                    "password.pepper.wrong-key"
                )

                let unpeppered = PasswordAuthentication(peppers: nil)
                try Expect.throwsError("password.pepper.not-configured") {
                    _ = try unpeppered.verify("pepper test", against: stored)
                }
            }

            Step("pepper rotation verifies the old one and asks to rehash") {
                let old = try pepperKey("p1", fill: 0x11)
                let new = try pepperKey("p2", fill: 0x33)

                let before = PasswordAuthentication(peppers: ServerSecretKeyRing(current: old))
                let stored = try before.hash("rotation test")

                let after = PasswordAuthentication(peppers: ServerSecretKeyRing(current: new, previous: [old]))
                try Expect.equal(
                    try after.verify("rotation test", against: stored),
                    .accepted(rehash: true),
                    "password.pepper.rotation-rehash"
                )

                let rehashed = try after.hash("rotation test")
                try Expect.equal(rehashed.pepper?.raw, "p2", "password.pepper.rehash-current")

                let unpepperedStored = try PasswordAuthentication(peppers: nil).hash("legacy")
                try Expect.equal(
                    try after.verify("legacy", against: unpepperedStored),
                    .accepted(rehash: true),
                    "password.pepper.legacy-rehash"
                )

                let dropped = PasswordAuthentication(peppers: ServerSecretKeyRing(current: new))
                try Expect.throwsError("password.pepper.unknown") {
                    _ = try dropped.verify("rotation test", against: stored)
                }
            }

            Step("malformed hashes are rejected") {
                let malformedValues = [
                    "",
                    "not-a-password-hash",
                    "$argon2i$v=19$m=65536,t=2,p=1$salt$digest",
                    "$argon2id$v=18$m=65536,t=2,p=1$salt$digest",
                    "$argon2id$v=19$m=0,t=2,p=1$salt$digest",
                    "$argon2id$v=19$m=65536,t=2,p=1$salt with spaces$digest",
                ]

                for (index, malformed) in malformedValues.enumerated() {
                    try Expect.throwsError("password.hash.malformed.\(index)") {
                        _ = try PasswordHash(malformed)
                    }
                }
            }

            Step("Unicode password is preserved") {
                let passwords = PasswordAuthentication(peppers: try pepperRing("p1"))
                let password = "påsswörd—密碼—🔐"
                let stored = try passwords.hash(password)

                try Expect.equal(
                    try passwords.verify(password, against: stored),
                    .accepted(rehash: false),
                    "password.unicode.verification"
                )
            }

            Step("changed policy requires rehashing") {
                let currentPolicy = PasswordPolicy.interactive
                let ring = try pepperRing("p1")
                let stored = try PasswordAuthentication(policy: currentPolicy, peppers: ring).hash("policy migration test")

                let changedPolicy = try PasswordPolicy(
                    operations: currentPolicy.operations + 1,
                    memoryBytes: currentPolicy.memoryBytes
                )

                try Expect.equal(
                    try PasswordAuthentication(policy: changedPolicy, peppers: ring).verify("policy migration test", against: stored),
                    .accepted(rehash: true),
                    "password.policy.rehash"
                )
            }

            Step("invalid policy and gate limit are rejected") {
                try Expect.throwsError("password.policy.zero-operations") {
                    _ = try PasswordPolicy(operations: 0, memoryBytes: 1)
                }
                try Expect.throwsError("password.policy.zero-memory") {
                    _ = try PasswordPolicy(operations: 1, memoryBytes: 0)
                }
                try Expect.throwsError("password.gate.zero") {
                    _ = try PasswordHashingGate(limit: 0)
                }
            }

            Step("the gate never runs more than its limit at once") {
                let gate = try PasswordHashingGate(limit: 2)
                let counter = ConcurrencyCounter()

                await withTaskGroup(of: Void.self) { group in
                    for _ in 0..<8 {
                        group.addTask {
                            await gate.run {
                                counter.enter()
                                Thread.sleep(forTimeInterval: 0.02)
                                counter.leave()
                            }
                        }
                    }
                }

                try Expect.true(counter.peak <= 2, "password.gate.peak")
                try Expect.true(counter.peak >= 1, "password.gate.ran")
            }

            Step("decoding cannot bypass hash validation") {
                try Expect.throwsError("password.hash.decoding-validation") {
                    _ = try JSONDecoder().decode(
                        PasswordHash.self,
                        from: Data("\"not-a-password-hash\"".utf8)
                    )
                }
            }
        }
    }
}

func pepperKey(
    _ identifier: String,
    fill: UInt8 = 0x11
) throws -> ServerSecretKey {
    try ServerSecretKey(
        identifier: ServerSecretKeyIdentifier(identifier),
        bytes: [UInt8](repeating: fill, count: 32)
    )
}

func pepperRing(
    _ identifier: String,
    fill: UInt8 = 0x11
) throws -> ServerSecretKeyRing {
    ServerSecretKeyRing(current: try pepperKey(identifier, fill: fill))
}

final class ConcurrencyCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var current = 0
    private(set) var peak = 0

    func enter() {
        lock.lock()
        current += 1
        peak = max(peak, current)
        lock.unlock()
    }

    func leave() {
        lock.lock()
        current -= 1
        lock.unlock()
    }
}

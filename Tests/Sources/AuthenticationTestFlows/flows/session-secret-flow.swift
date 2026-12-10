import AuthenticationSession
import Foundation
import TestFlows

extension AuthenticationFlowSuite {
    static var sessionSecretFlow: TestFlow {
        TestFlow(
            "session-secret",
            tags: [
                "authentication",
                "session",
                "rotation",
            ]
        ) {
            Step("secrets are 43 base64url characters and parse back") {
                let secret = SessionSecret.generate()
                try Expect.equal(secret.raw.count, 43, "session.secret.length")
                try Expect.equal(try SessionSecret(secret.raw), secret, "session.secret.parse")
                try Expect.true(SessionSecret.generate() != secret, "session.secret.random")
                try Expect.true(!"\(secret)".contains(secret.raw), "session.secret.redacted")
                try Expect.equal(secret.digest.raw.count, 32, "session.digest.size")

                for bad in ["", "short", String(repeating: "a", count: 44), String(repeating: "+", count: 43)] {
                    try Expect.throwsError("session.secret.malformed") {
                        _ = try SessionSecret(bad)
                    }
                }
            }

            Step("rotation: current, previous within grace, reuse after, unknown") {
                let rotation = try SessionSecretRotation(rotateAfter: 900, grace: 60)
                let old = SessionSecret.generate().digest
                let new = SessionSecret.generate().digest
                let rotatedAt = Date(timeIntervalSince1970: 1_800_000_000)

                try Expect.equal(
                    rotation.match(new, current: new, previous: old, rotatedAt: rotatedAt, at: rotatedAt),
                    .current,
                    "session.match.current"
                )
                try Expect.equal(
                    rotation.match(old, current: new, previous: old, rotatedAt: rotatedAt, at: rotatedAt.addingTimeInterval(30)),
                    .previous,
                    "session.match.previous"
                )
                try Expect.equal(
                    rotation.match(old, current: new, previous: old, rotatedAt: rotatedAt, at: rotatedAt.addingTimeInterval(61)),
                    .reuse,
                    "session.match.reuse"
                )
                try Expect.equal(
                    rotation.match(SessionSecret.generate().digest, current: new, previous: old, rotatedAt: rotatedAt),
                    .none,
                    "session.match.none"
                )

                try Expect.true(!rotation.isDue(since: rotatedAt, at: rotatedAt.addingTimeInterval(899)), "session.rotation.not-due")
                try Expect.true(rotation.isDue(since: rotatedAt, at: rotatedAt.addingTimeInterval(900)), "session.rotation.due")

                try Expect.throwsError("session.rotation.grace-too-long") {
                    _ = try SessionSecretRotation(rotateAfter: 60, grace: 60)
                }
            }
        }
    }
}

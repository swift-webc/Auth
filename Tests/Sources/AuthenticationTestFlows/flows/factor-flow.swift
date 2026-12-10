import Authentication
import AuthenticationFactor
import Foundation
import TestFlows

extension AuthenticationFlowSuite {
    static var factorFlow: TestFlow {
        TestFlow(
            "factors",
            tags: [
                "authentication",
                "totp",
                "recovery",
                "sealing",
            ]
        ) {
            Step("TOTP matches the RFC 6238 test vectors") {
                // Appendix B: the ASCII seed, repeated to the hash's length.
                let vectors: [(TOTPAlgorithm, String, [(TimeInterval, String)])] = [
                    (.sha1, "12345678901234567890", [(59, "94287082"), (1_111_111_109, "07081804"), (20_000_000_000, "65353130")]),
                    (.sha256, "12345678901234567890123456789012", [(59, "46119246"), (1_111_111_109, "68084774"), (20_000_000_000, "77737706")]),
                    (.sha512, "1234567890123456789012345678901234567890123456789012345678901234", [(59, "90693936"), (1_111_111_109, "25091201"), (20_000_000_000, "47863826")]),
                ]

                for (algorithm, seed, cases) in vectors {
                    let totp = TOTP(
                        secret: try TOTPSecret(bytes: Data(seed.utf8)),
                        parameters: try TOTPParameters(algorithm: algorithm, digits: 8, period: 30)
                    )

                    for (time, expected) in cases {
                        try Expect.equal(
                            totp.code(at: Date(timeIntervalSince1970: time)),
                            expected,
                            "totp.rfc6238.\(algorithm.rawValue).\(Int(time))"
                        )
                    }
                }
            }

            Step("TOTP verify: window, replay, malformed") {
                let totp = TOTP(secret: TOTPSecret.generate())
                let now = Date(timeIntervalSince1970: 1_800_000_000)
                let step = totp.step(at: now)

                try Expect.equal(totp.verify(totp.code(at: now), at: now), step, "totp.verify.now")
                try Expect.equal(totp.verify(totp.code(step: step - 1), at: now), step - 1, "totp.verify.previous-step")
                try Expect.equal(totp.verify(totp.code(step: step - 2), at: now), nil, "totp.verify.outside-window")

                let spaced = totp.code(at: now)
                let typed = "\(spaced.prefix(3)) \(spaced.suffix(3))"
                try Expect.equal(totp.verify(typed, at: now), step, "totp.verify.spaces")

                try Expect.equal(totp.verify(totp.code(at: now), at: now, after: step), nil, "totp.verify.replay")
                try Expect.equal(totp.verify("12345", at: now), nil, "totp.verify.short")
                try Expect.equal(totp.verify("abcdef", at: now), nil, "totp.verify.letters")
            }

            Step("TOTP secrets, parameters and the otpauth link") {
                let secret = TOTPSecret.generate()
                try Expect.equal(secret.bytes.count, 20, "totp.secret.size")
                try Expect.equal(try TOTPSecret(base32: secret.base32.lowercased()), secret, "totp.secret.base32")
                try Expect.true(!"\(secret)".contains(secret.base32), "totp.secret.redacted")

                try Expect.throwsError("totp.secret.short") { _ = try TOTPSecret(bytes: [UInt8](repeating: 1, count: 10)) }
                try Expect.throwsError("totp.parameters.digits") { _ = try TOTPParameters(algorithm: .sha1, digits: 7, period: 30) }
                try Expect.throwsError("totp.parameters.period") { _ = try TOTPParameters(algorithm: .sha1, digits: 6, period: 45) }

                let uri = try TOTP(secret: secret).provisioningURI(issuer: "Example", account: "person@example.com")
                try Expect.hasPrefix(uri, "otpauth://totp/Example:person@example.com?secret=\(secret.base32)", "totp.uri.prefix")
                try Expect.true(uri.contains("issuer=Example") && uri.contains("digits=6") && uri.contains("period=30"), "totp.uri.parameters")

                try Expect.throwsError("totp.uri.colon") {
                    _ = try TOTP(secret: secret).provisioningURI(issuer: "Ex:ample", account: "a")
                }
            }

            Step("sealed secrets open only with the right key and context") {
                let ring = ServerSecretKeyRing(current: try pepperKey("k1", fill: 0x44))
                let secret = TOTPSecret.generate()

                let sealed = try SealedSecret.seal(secret.bytes, context: "totp:account-a", with: ring)
                try Expect.equal(sealed.key.raw, "k1", "sealed.key-id")
                try Expect.equal(try sealed.open(context: "totp:account-a", with: ring), secret.bytes, "sealed.open")

                try Expect.throwsError("sealed.other-context") {
                    _ = try sealed.open(context: "totp:account-b", with: ring)
                }

                let otherKey = ServerSecretKeyRing(current: try pepperKey("k1", fill: 0x55))
                try Expect.throwsError("sealed.other-key") {
                    _ = try sealed.open(context: "totp:account-a", with: otherKey)
                }

                let rotated = ServerSecretKeyRing(current: try pepperKey("k2", fill: 0x66), previous: [try pepperKey("k1", fill: 0x44)])
                try Expect.equal(try sealed.open(context: "totp:account-a", with: rotated), secret.bytes, "sealed.rotated-ring")

                let dropped = ServerSecretKeyRing(current: try pepperKey("k2", fill: 0x66))
                try Expect.throwsError("sealed.unknown-key") {
                    _ = try sealed.open(context: "totp:account-a", with: dropped)
                }
            }

            Step("recovery codes: shape, normalization, keyed digest") {
                let codes = RecoveryCode.generate()
                try Expect.equal(codes.count, 10, "recovery.count")
                try Expect.equal(Set(codes).count, 10, "recovery.distinct")

                let code = codes[0]
                try Expect.equal(code.raw.count, 10, "recovery.length")
                try Expect.equal(code.display.count, 11, "recovery.display")
                try Expect.equal(try RecoveryCode(" \(code.display.uppercased()) "), code, "recovery.typed")

                let key = try pepperKey("p1")
                try Expect.equal(code.digest(with: key).count, 32, "recovery.digest.size")
                try Expect.equal(code.digest(with: key), try RecoveryCode(code.display).digest(with: key), "recovery.digest.stable")
                try Expect.notEqual(code.digest(with: key), code.digest(with: try pepperKey("p1", fill: 0x99)), "recovery.digest.keyed")

                for bad in ["", "abcde-fghi", "abcde-fghij1", "abcde-fgh1j", "abcde-fghi!"] {
                    try Expect.throwsError("recovery.malformed") {
                        _ = try RecoveryCode(bad)
                    }
                }
            }
        }
    }
}

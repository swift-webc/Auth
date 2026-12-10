import Primitives

/// How a session was authenticated, as RFC 8176 Authentication Method
/// Reference values (the `amr` claim), plus two custom ones. A login usually
/// carries more than one: a TOTP code is `otp`, a code sent by email is
/// `otp` + `email`, a password plus TOTP is `pwd` + `otp` + `mfa`.
public enum AuthenticationMethod:
    String,
    Sendable,
    Codable,
    Hashable,
    CaseIterable,
    StringParsableEnum
{
    /// Password.
    case pwd
    /// One-time code (TOTP, or a code sent to an address or number).
    case otp
    /// Proof of a hardware-bound key (a device-bound passkey).
    case hwk
    /// Proof of a software key (a synced passkey).
    case swk
    /// User verification on the authenticator (biometric or PIN).
    case user
    /// More than one factor.
    case mfa
    /// Confirmation by SMS.
    case sms
    /// Confirmation by a call or a message to a phone (e.g. WhatsApp).
    case tel
    /// Custom: confirmation through an email inbox (link or code).
    case email
    /// Custom: a recovery code.
    case recovery
}

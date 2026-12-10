import Primitives

/// A permission a token or session carries (`staff`, `links:read`).
///
/// Keeps `ValidatedStringIdentifier` (`rawValue`) because services outside
/// this package already use it; moving it to `CodableInvariant` means
/// updating every service's pin in one deploy.
public struct AuthorizationScope:
    ValidatedStringIdentifier
{
    public let rawValue: String

    public init(
        _ rawValue: String
    ) throws {
        do {
            self.rawValue = try StringIdentifierValue(rawValue).rawValue
        } catch .empty {
            throw StringIdentifierValidationError.empty(field: "scope")
        } catch .whitespace_not_allowed {
            throw StringIdentifierValidationError.whitespace_not_allowed(field: "scope")
        }
    }
}

import Primitives

/// The site or service a session belongs to (`clients.identifier`).
public struct ClientIdentifier:
    CodableInvariant,
    Sendable,
    Hashable,
    CustomStringConvertible
{
    public let raw: String

    public init(
        _ raw: String
    ) throws(StringIdentifierValidationError) {
        self.raw = try identifierText(raw, field: "client")
    }

    public var description: String {
        raw
    }
}

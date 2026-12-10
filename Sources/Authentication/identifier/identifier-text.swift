import Primitives

/// The shared rule for text identifiers: trimmed, not empty, no whitespace.
/// A failure names the field it came from.
package func identifierText(
    _ raw: String,
    field: String
) throws(StringIdentifierValidationError) -> String {
    do {
        return try StringIdentifierValue(raw).rawValue
    } catch .empty {
        throw .empty(field: field)
    } catch .whitespace_not_allowed {
        throw .whitespace_not_allowed(field: field)
    }
}

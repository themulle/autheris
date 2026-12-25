namespace Autheris.Application.Governance.Services;

/// <summary>The part of a manifest policy that failed validation.</summary>
public enum DeclarativeManifestViolation
{
    /// <summary>The owner-authored description is invalid.</summary>
    Description = 0,

    /// <summary>A column rule has a blank scope entry or a scope entry that contains a comma.</summary>
    ScopeEntry = 1,

    /// <summary>The grantee type is the retired role type or is not a supported type.</summary>
    GranteeType = 2,

    /// <summary>A proposal names its object by a pattern; a proposal may name objects explicitly only (no `secret` object through a pattern).</summary>
    Pattern = 3,

    /// <summary>A row filter has an invalid column name, value source, operator or a value that does not fit the operator.</summary>
    RowFilter = 4,

    /// <summary>The value of a row filter does not fit the type of its column.</summary>
    RowFilterValue = 5
}

/// <summary>
/// A manifest policy failed validation. The message is fixed and names only the policy index and the violated rule; it never carries the
/// rejected text or character.
/// </summary>
public sealed class DeclarativeManifestValidationException(int policyIndex, DeclarativeManifestViolation violation = DeclarativeManifestViolation.Description)
    : ArgumentException(Describe(policyIndex, violation))
{
    public int PolicyIndex { get; } = policyIndex;

    public DeclarativeManifestViolation Violation { get; } = violation;

    /// <summary>The fixed client-facing text for a violation; endpoints build the response from it, never from <see cref="Exception.Message"/>.</summary>
    public static string Describe(int policyIndex, DeclarativeManifestViolation violation) => violation switch
    {
        DeclarativeManifestViolation.ScopeEntry =>
            $"Manifest policy at index {policyIndex} has a column rule with a blank scope entry or a scope entry that contains a comma; list scope names only (an empty list sets the base level for all scopes).",
        DeclarativeManifestViolation.GranteeType =>
            $"Manifest policy at index {policyIndex} has an unsupported grantee type; use user, group or service principal.",
        DeclarativeManifestViolation.Pattern =>
            $"Manifest policy at index {policyIndex} names its object by a pattern; a proposal must name every domain, schema and table explicitly.",
        DeclarativeManifestViolation.RowFilter =>
            $"Manifest policy at index {policyIndex} has an invalid row filter; use a supported operator (EQ, NEQ, LT, LTE, GT, GTE, LIKE, IN) with a JSON scalar value (a non-empty JSON array for IN) on a valid column name.",
        DeclarativeManifestViolation.RowFilterValue =>
            $"Manifest policy at index {policyIndex} has a row filter whose value does not fit the type of its column; for a text column a number needs quotes in every filter except EQ and IN of an allow policy.",
        _ => $"Manifest policy at index {policyIndex} has an invalid description.",
    };
}

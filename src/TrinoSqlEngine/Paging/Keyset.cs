namespace TrinoSqlEngine;

using System;
using System.Collections.Immutable;
using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// The declared primary key (or non-nullable unique index keys when no primary key is declared) of the one table a paged statement reads,
/// supplied by the caller (never derived from client text). The compiler decides whether the statement is eligible for keyset continuation
/// and reports the outcome on the compiled result.
/// </summary>
public sealed record KeysetCandidate(
    ImmutableArray<string> KeyColumns,
    ImmutableArray<ImmutableArray<string>> AlternateKeys = default);

/// <summary>One branch of a deterministic leading <c>CASE</c> expression in an eligible keyset <c>ORDER BY</c>.</summary>
public sealed record KeysetCaseBranch(
    string ParameterName,
    object LiteralValue,
    Ast.Nodes.LiteralType LiteralType,
    int OutputOrdinal);

/// <summary>
/// Value-free descriptor of a deterministic leading <c>CASE</c> expression in an eligible keyset <c>ORDER BY</c>.
/// Evaluated once per page against the request's bound parameters to resolve the output column ordinal (or -1 for NULL).
/// </summary>
public sealed record KeysetCaseSwitch(
    ImmutableArray<KeysetCaseBranch> Branches,
    int ElseOutputOrdinal);

/// <summary>
/// The compiler-resolved keyset shape of an eligible statement: keyset items in ORDER BY order (zero or more leading non-key
/// columns or deterministic <c>CASE</c> expressions followed by the full tiebreaker key) with their directions, the output ordinal
/// of each column in the result row (-1 for a leading <c>CASE</c> resolved via <see cref="LeadingSwitches"/>), a hash of the shape
/// (names/signatures, directions, null placement and catalog types), and the count of leading items.
/// </summary>
public sealed record KeysetKeyInfo(
    ImmutableArray<string> Columns,
    ImmutableArray<bool> Descending,
    ImmutableArray<int> OutputOrdinals,
    string ShapeHash,
    int LeadingCount = 0,
    ImmutableArray<KeysetCaseSwitch?> LeadingSwitches = default);

/// <summary>A server-issued continuation: the shape hash the values were issued for and the last row's key values (leading non-key values may be null).</summary>
public sealed record KeysetSeek(string ShapeHash, ImmutableArray<object?> Values);

/// <summary>The seek continuation does not fit the statement. Fail closed; the message carries no value and no column name.</summary>
public sealed class KeysetSeekRejectedException : SecurityException
{
    public KeysetSeekRejectedException()
        : base("The keyset continuation does not match the statement.")
    {
    }
}

/// <summary>Why a statement is not eligible for keyset continuation (the offset rules apply).</summary>
public static class KeysetUnavailableReasons
{
    public const string Shape = "shape";
    public const string NotPrimaryKey = "not_primary_key";
    public const string AliasShadow = "alias_shadow";
    public const string Window = "window";
    public const string KeyNotProjected = "key_not_projected";
    public const string KeyMasked = "key_masked";
    public const string KeyTooWide = "key_too_wide";
}

public static class KeysetLimits
{
    public const int MaxKeyColumns = 8;
}

internal static class KeysetShapeHash
{
    /// <summary>Lowercase hex of the first 8 bytes of SHA-256 over <c>column:a|d:f|l:catalogtype</c> joined with <c>|</c>.</summary>
    public static string Compute(
        ImmutableArray<string> columns,
        ImmutableArray<bool> descending,
        ImmutableArray<bool> nullsFirst,
        ImmutableArray<string> catalogTypes)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < columns.Length; i++)
        {
            if (i > 0) sb.Append('|');
            sb.Append(columns[i].ToLowerInvariant())
              .Append(':').Append(descending[i] ? 'd' : 'a')
              .Append(':').Append(nullsFirst[i] ? 'f' : 'l')
              .Append(':').Append(catalogTypes[i].Trim().ToLowerInvariant());
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(hash.AsSpan(0, 8)).ToLower(CultureInfo.InvariantCulture);
    }
}

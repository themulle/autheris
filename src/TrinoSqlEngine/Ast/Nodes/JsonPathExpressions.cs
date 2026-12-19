namespace TrinoSqlEngine.Ast.Nodes;

using System;
using System.Collections.Frozen;
using System.Globalization;
using System.Text.RegularExpressions;

/// <summary>
/// #1966: <c>JSON_VALUE(input, 'path' [RETURNING type])</c> in lax mode with the default <c>NULL ON EMPTY NULL ON ERROR</c>. The path is the
/// canonical form of the closed subset (<see cref="SqlJsonPath"/>) and the returning type one of <see cref="JsonValueReturningTypes"/>; both are
/// validated again here, so no node can carry unvalidated text. <see cref="ReturningType"/> null means the default <c>varchar</c>.
/// </summary>
public sealed record JsonValueExpression : Expression
{
    public JsonValueExpression(Expression input, string path, string? returningType = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        _ = SqlJsonPath.Parse(path);
        if (returningType is not null && !JsonValueReturningTypes.IsCanonical(returningType))
        {
            throw new ArgumentException("The JSON_VALUE returning type is not supported.", nameof(returningType));
        }

        Input = input;
        Path = path;
        ReturningType = returningType;
    }

    /// <summary>The JSON text the path is evaluated on.</summary>
    public Expression Input { get; init; }

    /// <summary>The canonical path (no <c>init</c>: a rewriter can only replace the input, never the validated path).</summary>
    public string Path { get; }

    /// <summary>The canonical returning type, or null for the default <c>varchar</c>.</summary>
    public string? ReturningType { get; }
}

/// <summary>#1966: <c>JSON_EXISTS(input, 'path')</c> in lax mode with the default <c>FALSE ON ERROR</c>; the path as in <see cref="JsonValueExpression"/>.</summary>
public sealed record JsonExistsExpression : Expression
{
    public JsonExistsExpression(Expression input, string path)
    {
        ArgumentNullException.ThrowIfNull(input);
        _ = SqlJsonPath.Parse(path);
        Input = input;
        Path = path;
    }

    public Expression Input { get; init; }

    public string Path { get; }
}

/// <summary>The closed set of <c>RETURNING</c> types of <see cref="JsonValueExpression"/> in their canonical spelling.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Naming", "CA1720:Identifiers should not contain type names", Justification = "The constants are the SQL type names.")]
public static partial class JsonValueReturningTypes
{
    public const string Varchar = "varchar";
    public const string Bigint = "bigint";
    public const string Integer = "integer";
    public const string Double = "double";
    public const string Boolean = "boolean";
    public const string Date = "date";

    public const int MaxDecimalPrecision = 38;

    private static readonly FrozenDictionary<string, string> Aliases = new System.Collections.Generic.Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["varchar"] = Varchar,
        ["bigint"] = Bigint,
        ["integer"] = Integer,
        ["int"] = Integer,
        ["double"] = Double,
        ["boolean"] = Boolean,
        ["date"] = Date,
    }.ToFrozenDictionary(StringComparer.Ordinal);

    [GeneratedRegex(@"\Adecimal\((?<p>[0-9]{1,2}),(?<s>[0-9]{1,2})\)\z", RegexOptions.CultureInvariant)]
    private static partial Regex DecimalType();

    /// <summary>
    /// The canonical spelling of a type written by the client (tokens joined by single spaces, any case), or null when it is not supported.
    /// <c>decimal</c> needs an explicit precision and scale (1 &lt;= p &lt;= 38, 0 &lt;= s &lt;= p).
    /// </summary>
    public static string? Canonicalize(string? written)
    {
        if (string.IsNullOrEmpty(written) || written.Length > 32) return null;
        string compact = written.Replace(" ", string.Empty, StringComparison.Ordinal).ToLowerInvariant();
        if (Aliases.TryGetValue(compact, out var canonical)) return canonical;
        var match = DecimalType().Match(compact);
        if (!match.Success) return null;
        int precision = int.Parse(match.Groups["p"].Value, CultureInfo.InvariantCulture);
        int scale = int.Parse(match.Groups["s"].Value, CultureInfo.InvariantCulture);
        if (precision < 1 || precision > MaxDecimalPrecision || scale > precision) return null;
        return string.Create(CultureInfo.InvariantCulture, $"decimal({precision},{scale})");
    }

    /// <summary>True for a canonical spelling produced by <see cref="Canonicalize"/>.</summary>
    public static bool IsCanonical(string type) => type is not null && string.Equals(Canonicalize(type), type, StringComparison.Ordinal);
}

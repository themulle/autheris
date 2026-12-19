namespace TrinoSqlEngine.Ast;

using System;
using System.Collections.Immutable;
using System.Globalization;
using System.Text;

/// <summary>One step of a validated SQL/JSON path: a member name or a non-negative array index.</summary>
public readonly record struct SqlJsonPathStep(string? Member, int Index)
{
    public bool IsMember => Member is not null;
}

/// <summary>
/// #1966: the closed SQL/JSON path subset of <c>JSON_VALUE</c> and <c>JSON_EXISTS</c>. A path is an optional <c>lax</c> mode followed by
/// <c>$</c> and any number of <c>.name</c>, <c>."quoted name"</c> and <c>[n]</c> steps. Filters, wildcards, recursive descent, <c>last</c>,
/// <c>strict</c>, item methods and variables are not part of the subset. Names are restricted to characters that are inert in every target
/// dialect's string literal and path syntax, so the canonical form re-serialized from the steps can be emitted as a constant without escaping.
/// The client text itself is never emitted: generators render the path from <see cref="Parse"/> of the canonical form.
/// </summary>
public static class SqlJsonPath
{
    public const int MaxLength = 256;
    public const int MaxSteps = 32;
    public const int MaxNameLength = 128;

    /// <summary>The largest array index (nine digits keep every target's integer parser in range).</summary>
    public const int MaxIndex = 999_999_999;

    private const string LaxPrefix = "lax ";

    /// <summary>
    /// Validates client path text and returns its canonical form (<c>$</c> followed by <c>."name"</c> and <c>[n]</c> steps), or null when the
    /// text is outside the subset. The reason is a fixed description that never contains the text.
    /// </summary>
    public static string? TryCanonicalize(string? text, out string reason)
    {
        reason = string.Empty;
        if (text is null || text.Length == 0 || text.Length > MaxLength)
        {
            reason = "path length";
            return null;
        }

        int position = 0;
        if (text.StartsWith(LaxPrefix, StringComparison.Ordinal))
        {
            position = LaxPrefix.Length;
            while (position < text.Length && text[position] == ' ') position++;
        }

        var steps = TryParseSteps(text.AsSpan(position), out reason);
        return steps.IsDefault ? null : Canonical(steps);
    }

    /// <summary>Parses a canonical path (as stored in the AST); anything else throws, so a node can never carry unvalidated path text.</summary>
    public static ImmutableArray<SqlJsonPathStep> Parse(string canonical)
    {
        ArgumentNullException.ThrowIfNull(canonical);
        if (canonical.Length > MaxLength * 2)
        {
            throw new ArgumentException("The JSON path is not a canonical path of the supported subset.", nameof(canonical));
        }

        var steps = TryParseSteps(canonical.AsSpan(), out _);
        if (steps.IsDefault || !string.Equals(Canonical(steps), canonical, StringComparison.Ordinal))
        {
            throw new ArgumentException("The JSON path is not a canonical path of the supported subset.", nameof(canonical));
        }

        return steps;
    }

    /// <summary>The canonical text: <c>$</c>, every member as <c>."name"</c>, every index as <c>[n]</c>.</summary>
    public static string Canonical(ImmutableArray<SqlJsonPathStep> steps)
    {
        var sb = new StringBuilder("$", 2 + (steps.Length * 8));
        foreach (var step in steps)
        {
            if (step.IsMember)
            {
                sb.Append(".\"").Append(step.Member).Append('"');
            }
            else
            {
                sb.Append('[').Append(step.Index.ToString(CultureInfo.InvariantCulture)).Append(']');
            }
        }

        return sb.ToString();
    }

    /// <summary>A character that may appear in a quoted member name: letters, digits, space, underscore and hyphen (BMP only).</summary>
    public static bool IsQuotedNameChar(char c) =>
        c == ' ' || c == '_' || c == '-' || (!char.IsSurrogate(c) && char.IsLetterOrDigit(c));

    private static bool IsPlainNameStart(char c) => c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or '_';

    private static bool IsPlainNameChar(char c) => IsPlainNameStart(c) || c is >= '0' and <= '9';

    private static ImmutableArray<SqlJsonPathStep> TryParseSteps(ReadOnlySpan<char> path, out string reason)
    {
        reason = string.Empty;
        if (path.Length == 0 || path[0] != '$')
        {
            reason = "path must start with $";
            return default;
        }

        var steps = ImmutableArray.CreateBuilder<SqlJsonPathStep>();
        int i = 1;
        while (i < path.Length)
        {
            if (steps.Count >= MaxSteps)
            {
                reason = "too many path steps";
                return default;
            }

            char c = path[i];
            if (c == '.')
            {
                i++;
                if (i < path.Length && path[i] == '"')
                {
                    int start = ++i;
                    while (i < path.Length && path[i] != '"')
                    {
                        if (!IsQuotedNameChar(path[i]))
                        {
                            reason = "character in a quoted member name";
                            return default;
                        }

                        i++;
                    }

                    if (i >= path.Length || i == start || i - start > MaxNameLength)
                    {
                        reason = "quoted member name";
                        return default;
                    }

                    steps.Add(new SqlJsonPathStep(path[start..i].ToString(), 0));
                    i++;   // closing quote
                }
                else
                {
                    int start = i;
                    if (i >= path.Length || !IsPlainNameStart(path[i]))
                    {
                        reason = "member name";
                        return default;
                    }

                    while (i < path.Length && IsPlainNameChar(path[i])) i++;
                    if (i - start > MaxNameLength)
                    {
                        reason = "member name";
                        return default;
                    }

                    steps.Add(new SqlJsonPathStep(path[start..i].ToString(), 0));
                }
            }
            else if (c == '[')
            {
                int start = ++i;
                while (i < path.Length && path[i] is >= '0' and <= '9') i++;
                int digits = i - start;
                if (digits == 0 || digits > 9 || (digits > 1 && path[start] == '0') || i >= path.Length || path[i] != ']')
                {
                    reason = "array index";
                    return default;
                }

                int index = int.Parse(path[start..i], NumberStyles.None, CultureInfo.InvariantCulture);
                steps.Add(new SqlJsonPathStep(null, index));
                i++;   // closing bracket
            }
            else
            {
                reason = "path step";
                return default;
            }
        }

        return steps.ToImmutable();
    }
}

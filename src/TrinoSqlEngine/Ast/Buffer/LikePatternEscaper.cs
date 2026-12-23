namespace TrinoSqlEngine.Ast.Buffer;

using System;
using System.Collections.Generic;
using System.Text;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// 18 / SQLE-10: escapes a gateway value that is used as (part of) a LIKE pattern, so the value never acts as a pattern
/// (%, _, [ and the escape character). Shared by the emitter (cache miss) and the template rebind (cache hit).
/// </summary>
internal static class LikePatternEscaper
{
    public static string Escape(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var sb = new StringBuilder(text.Length + 4);
        foreach (char c in text)
        {
            if (c is '\\' or '%' or '_' or '[') sb.Append('\\');
            sb.Append(c);
        }

        return sb.ToString();
    }

    /// <summary>
    /// True when every <paramref name="escape"/> character of the pattern precedes <c>%</c>, <c>_</c> or the escape character itself. Any other
    /// use (the escape character last, or before an ordinary character) is an error in some dialects, raised only when a row reaches the
    /// comparison.
    /// </summary>
    public static bool IsWellFormed(string pattern, char escape)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        for (int i = 0; i < pattern.Length; i++)
        {
            if (pattern[i] != escape) continue;
            if (i + 1 >= pattern.Length || pattern[i + 1] is not ('%' or '_') && pattern[i + 1] != escape) return false;
            i++;
        }

        return true;
    }

    /// <summary>True when a LIKE pattern tree (literal, parameter, || chain, parentheses) contains a policy parameter.</summary>
    public static bool ContainsPolicyParameter(Expression pattern) => pattern switch
    {
        PolicyParameterExpression => true,
        BinaryExpression { Operator: BinaryOperator.Concat } b => ContainsPolicyParameter(b.Left) || ContainsPolicyParameter(b.Right),
        ParenthesizedExpression p => ContainsPolicyParameter(p.Expression),
        _ => false
    };

    /// <summary>
    /// True when the pattern is made of policy bind markers only (a literal-free || chain). The policy predicate renderer swaps every
    /// policy parameter for such a marker before emitting, so the pattern keeps its admin-authored wildcards and is never user text.
    /// </summary>
    private static bool IsRenderedPolicyMarker(Expression pattern) => pattern switch
    {
        NamedBindMarkerExpression => true,
        BinaryExpression { Operator: BinaryOperator.Concat } b => IsRenderedPolicyMarker(b.Left) && IsRenderedPolicyMarker(b.Right),
        ParenthesizedExpression p => IsRenderedPolicyMarker(p.Expression),
        _ => false
    };

    /// <summary>
    /// Validates user LIKE escape clauses and normalizes dialect-sensitive user LIKE patterns in a single idempotent pass.
    /// Preserves SQL pattern wildcards (<c>%</c> and <c>_</c>) while neutralizing dialect-specific metacharacters.
    /// </summary>
    public static LikeExpression NormalizeUserLike(
        LikeExpression like,
        TargetSqlDialect? dialect,
        int? maxQueryLength,
        IReadOnlySet<string>? gatewayParameters = null,
        bool nameRefusal = false)
    {
        char? userEscape = ValidateUserEscape(like.Escape);
        if (like.IsPatternNormalized || ContainsPolicyParameter(like.Pattern) || IsRenderedPolicyMarker(like.Pattern))
        {
            return like;
        }

        if (dialect == TargetSqlDialect.SqlServer && like.Pattern is not LiteralExpression { Type: LiteralType.String })
        {
            // A gateway-owned parameter (tree filter value, escaped with the clause's explicit escape character, never pre-escaped for
            // '[') is admitted: the generator wraps it so '[' in the value is literal. Anything else stays rejected (fail closed).
            // Invariant: a value that already escaped '[' would be escaped twice and match the wrong rows, so a pattern source that
            // pre-escapes '[' must never be on this list (TreeFilterClauseBuilder is pinned to never escape '[' by a unit test).
            if (like.Pattern is ParameterReference { Name: var name } && gatewayParameters?.Contains(name) == true && userEscape is not (null or '['))
            {
                return like with { IsPatternNormalized = true, IsGatewayOwnedPattern = true };
            }

            // A caller value pattern (parameters and string literals, joined by || or CONCAT) is admitted without an ESCAPE clause: the
            // generator wraps it so every '[' is the one-character class "[[]" (literal); % and _ keep their meaning, '\' is literal.
            // A caller ESCAPE is refused here: a REPLACE over the value cannot keep the caller's escape sequences intact.
            if (userEscape is null && IsCallerValuePattern(like.Pattern))
            {
                return like with { IsPatternNormalized = true, IsCallerPatternExpression = true };
            }

            // Named only on the client tree (the security visitor); the generator also emits policy and mask trees, which stay unnamed.
            throw nameRefusal
                ? new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "SQL Server LIKE pattern expression", SqlConstructCatalog.LikePatternExpression)
                : new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "SQL Server LIKE pattern expression");
        }

        if (like.Pattern is not LiteralExpression { Type: LiteralType.String, Value: string patternText } patternLiteral)
        {
            return like with { IsPatternNormalized = true };
        }

        string? rewritten = RewriteUserLiteralPattern(patternText, dialect, userEscape);
        if (rewritten == null)
        {
            return like with { IsPatternNormalized = true };
        }

        if (maxQueryLength is int ceiling && rewritten.Length > ceiling)
        {
            throw new SqlLimitExceededException(
                SqlLimitKind.QueryLength,
                dialect ?? TargetSqlDialect.Ansi,
                rewritten.Length,
                ceiling);
        }

        return like with
        {
            Pattern = patternLiteral with { Value = rewritten },
            IsPatternNormalized = true
        };
    }

    /// <summary>
    /// True when a SQL Server LIKE pattern is built from caller values only: scalar parameters and string literals, joined by <c>||</c> or
    /// <c>CONCAT</c>, in parentheses. Any column, other function or operator makes it an expression (refused on SQL Server).
    /// </summary>
    internal static bool IsCallerValuePattern(Expression pattern) => pattern switch
    {
        ParameterReference { ListIndex: null, ListCount: null } => true,
        LiteralExpression { Type: LiteralType.String } => true,
        ParenthesizedExpression p => IsCallerValuePattern(p.Expression),
        BinaryExpression { Operator: BinaryOperator.Concat } b => IsCallerValuePattern(b.Left) && IsCallerValuePattern(b.Right),
        FunctionCallExpression { Name.IsSimple: true, Distinct: false, Window: null, IsStar: false, Filter: null, OrderWithin: null, Arguments.Count: > 0 } call
            when call.Name.SimpleName.Equals("concat", StringComparison.OrdinalIgnoreCase) => AllCallerValues(call.Arguments),
        _ => false
    };

    private static bool AllCallerValues(IReadOnlyList<Expression> arguments)
    {
        foreach (var argument in arguments)
        {
            if (!IsCallerValuePattern(argument)) return false;
        }

        return true;
    }

    private static char? ValidateUserEscape(Expression? escape)
    {
        if (escape == null)
        {
            return null;
        }

        if (escape is not LiteralExpression { Type: LiteralType.String, Value: string text } ||
            text.Length != 1 ||
            text[0] is < ' ' or > '~' ||
            text[0] is '%' or '_')
        {
            throw new SqlCompileNotSupportedException(
                SqlCompileNotSupportedReason.Construct,
                "LIKE ESCAPE requires a single printable ASCII character literal excluding % and _");
        }

        return text[0];
    }

    private static string? RewriteUserLiteralPattern(string pattern, TargetSqlDialect? dialect, char? userEscape)
    {
        if (dialect == TargetSqlDialect.SqlServer)
        {
            return userEscape is char esc
                ? EscapeSqlServerBracketsWithUserEscape(pattern, esc)
                : EscapeLiteralDefault(pattern, escapeBracket: true);
        }

        if (dialect is TargetSqlDialect.PostgreSql or TargetSqlDialect.Databricks && userEscape == null)
        {
            return EscapeLiteralDefault(pattern, escapeBracket: false);
        }

        return null;
    }

    private static string EscapeLiteralDefault(string pattern, bool escapeBracket)
    {
        var sb = new StringBuilder(pattern.Length + 4);
        foreach (char c in pattern)
        {
            if (c == '\\' || (escapeBracket && c == '['))
            {
                sb.Append('\\');
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    private static string EscapeSqlServerBracketsWithUserEscape(string pattern, char esc)
    {
        var sb = new StringBuilder(pattern.Length + 4);
        for (int i = 0; i < pattern.Length; i++)
        {
            char c = pattern[i];
            if (c == esc)
            {
                sb.Append(c);
                if (i + 1 < pattern.Length)
                {
                    sb.Append(pattern[++i]);
                }

                continue;
            }

            if (c == '[')
            {
                sb.Append(esc);
            }

            sb.Append(c);
        }

        return sb.ToString();
    }
}

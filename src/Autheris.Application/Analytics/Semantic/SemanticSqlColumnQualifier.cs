namespace Autheris.Application.Analytics.Semantic;

using System;
using System.Collections.Generic;
using System.Text;

/// <summary>
/// Literal-safe, single-pass SQL lexical scanner for qualifying or rewriting column/dimension references
/// in semantic WHERE predicates and dimension expressions.
/// Never rewrites content inside single-quoted string literals (<c>'...'</c> with <c>''</c> escapes),
/// backtick identifiers, parameter tokens (<c>@p</c>, <c>:p</c>), already-qualified references (<c>a.col</c>),
/// or function names (<c>fn(...)</c>).
/// </summary>
public static class SemanticSqlColumnQualifier
{
    public readonly record struct ColumnTarget(string? TableAlias, string PhysicalExpr);

    private static readonly HashSet<string> SqlKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "AND", "OR", "NOT", "IN", "IS", "NULL", "TRUE", "FALSE", "BETWEEN", "LIKE", "ILIKE",
        "CASE", "WHEN", "THEN", "ELSE", "END", "AS", "CAST", "ESCAPE", "EXISTS"
    };

    /// <summary>
    /// Rewrites unqualified identifiers matching <paramref name="mappings"/> while preserving string literals,
    /// parameters, function calls, and already-qualified identifiers untouched.
    /// </summary>
    public static string Rewrite(
        string sql,
        IReadOnlyDictionary<string, ColumnTarget> mappings,
        bool quotePlainIdentifiers = true)
    {
        if (string.IsNullOrEmpty(sql) || mappings.Count == 0)
        {
            return sql;
        }

        var sb = new StringBuilder(sql.Length + 32);
        int i = 0;
        char lastNonWs = '\0';

        while (i < sql.Length)
        {
            char c = sql[i];

            // Single-quoted string literal: copy verbatim, handling '' escapes.
            if (c == '\'')
            {
                sb.Append(sql[i++]);
                while (i < sql.Length)
                {
                    char sc = sql[i++];
                    sb.Append(sc);
                    if (sc == '\'')
                    {
                        if (i < sql.Length && sql[i] == '\'')
                        {
                            sb.Append(sql[i++]);
                            continue;
                        }

                        break;
                    }
                }

                lastNonWs = '\'';
                continue;
            }

            // Backtick-quoted identifier: copy verbatim.
            if (c == '`')
            {
                sb.Append(sql[i++]);
                while (i < sql.Length)
                {
                    char bc = sql[i++];
                    sb.Append(bc);
                    if (bc == '`')
                    {
                        if (i < sql.Length && sql[i] == '`')
                        {
                            sb.Append(sql[i++]);
                            continue;
                        }

                        break;
                    }
                }

                lastNonWs = '`';
                continue;
            }

            // Double-quoted identifier: check mapping if not preceded by '.' and not followed by '('.
            if (c == '"')
            {
                int start = i++;
                var unquoted = new StringBuilder();
                while (i < sql.Length)
                {
                    char qc = sql[i++];
                    if (qc == '"')
                    {
                        if (i < sql.Length && sql[i] == '"')
                        {
                            unquoted.Append('"');
                            i++;
                            continue;
                        }

                        break;
                    }

                    unquoted.Append(qc);
                }

                var rawQuoted = sql[start..i];
                var name = unquoted.ToString();
                bool precededByDot = lastNonWs == '.';
                bool followedByParen = PeekNextNonWhitespace(sql, i) == '(';

                if (!precededByDot && !followedByParen && TryResolveTarget(name, mappings, out var target))
                {
                    sb.Append(FormatTarget(target, quotePlainIdentifiers));
                }
                else
                {
                    sb.Append(rawQuoted);
                }

                lastNonWs = '"';
                continue;
            }

            // Parameter placeholder (@name or :name): copy verbatim.
            if ((c == '@' || c == ':') && i + 1 < sql.Length && (char.IsLetter(sql[i + 1]) || sql[i + 1] == '_'))
            {
                sb.Append(sql[i++]);
                while (i < sql.Length && (char.IsLetterOrDigit(sql[i]) || sql[i] == '_'))
                {
                    sb.Append(sql[i++]);
                }

                lastNonWs = 'p';
                continue;
            }

            // Unquoted identifier.
            if (char.IsLetter(c) || c == '_')
            {
                int start = i;
                while (i < sql.Length && (char.IsLetterOrDigit(sql[i]) || sql[i] == '_'))
                {
                    i++;
                }

                var ident = sql[start..i];
                bool precededByDot = lastNonWs == '.';
                bool followedByParen = PeekNextNonWhitespace(sql, i) == '(';

                if (!precededByDot && !followedByParen && !SqlKeywords.Contains(ident) &&
                    TryResolveTarget(ident, mappings, out var target))
                {
                    sb.Append(FormatTarget(target, quotePlainIdentifiers));
                }
                else
                {
                    sb.Append(ident);
                }

                lastNonWs = 'a';
                continue;
            }

            sb.Append(c);
            if (!char.IsWhiteSpace(c))
            {
                lastNonWs = c;
            }

            i++;
        }

        return sb.ToString();
    }

    public static bool IsPlainIdentifier(string expr)
    {
        if (string.IsNullOrWhiteSpace(expr))
        {
            return false;
        }

        var trimmed = expr.Trim();
        if (!(char.IsLetter(trimmed[0]) || trimmed[0] == '_'))
        {
            return false;
        }

        for (int i = 1; i < trimmed.Length; i++)
        {
            if (!(char.IsLetterOrDigit(trimmed[i]) || trimmed[i] == '_'))
            {
                return false;
            }
        }

        return true;
    }

    public static string QuoteIdentifier(string name) =>
        "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    public static string FormatColumnExpression(string? tableAlias, string physicalExpr, bool quotePlainIdentifiers = true)
    {
        var trimmed = physicalExpr.Trim();
        if (IsPlainIdentifier(trimmed))
        {
            var col = quotePlainIdentifiers ? QuoteIdentifier(trimmed) : trimmed;
            return string.IsNullOrWhiteSpace(tableAlias) ? col : $"{tableAlias}.{col}";
        }

        if (string.IsNullOrWhiteSpace(tableAlias))
        {
            return $"({trimmed})";
        }

        // Qualify unqualified column references inside a SQL expression with the owning table alias.
        return $"({QualifyAllIdentifiers(trimmed, tableAlias)})";
    }

    private static string QualifyAllIdentifiers(string expr, string tableAlias)
    {
        var sb = new StringBuilder(expr.Length + 16);
        int i = 0;
        char lastNonWs = '\0';

        while (i < expr.Length)
        {
            char c = expr[i];
            if (c == '\'')
            {
                sb.Append(expr[i++]);
                while (i < expr.Length)
                {
                    char sc = expr[i++];
                    sb.Append(sc);
                    if (sc == '\'')
                    {
                        if (i < expr.Length && expr[i] == '\'') { sb.Append(expr[i++]); continue; }
                        break;
                    }
                }

                lastNonWs = '\'';
                continue;
            }

            if (char.IsLetter(c) || c == '_')
            {
                int start = i;
                while (i < expr.Length && (char.IsLetterOrDigit(expr[i]) || expr[i] == '_')) i++;
                var ident = expr[start..i];
                bool precededByDot = lastNonWs == '.';
                bool followedByParen = PeekNextNonWhitespace(expr, i) == '(';
                if (!precededByDot && !followedByParen && !SqlKeywords.Contains(ident))
                {
                    sb.Append(tableAlias).Append('.').Append(QuoteIdentifier(ident));
                }
                else
                {
                    sb.Append(ident);
                }

                lastNonWs = 'a';
                continue;
            }

            sb.Append(c);
            if (!char.IsWhiteSpace(c)) lastNonWs = c;
            i++;
        }

        return sb.ToString();
    }

    private static bool TryResolveTarget(
        string name,
        IReadOnlyDictionary<string, ColumnTarget> mappings,
        out ColumnTarget target)
    {
        if (mappings.TryGetValue(name, out target))
        {
            return true;
        }

        var stripped = SemanticEntityJoinPlanner.StripEntityPrefix(name);
        if (!string.Equals(stripped, name, StringComparison.OrdinalIgnoreCase) &&
            mappings.TryGetValue(stripped, out target))
        {
            return true;
        }

        target = default;
        return false;
    }

    private static string FormatTarget(ColumnTarget target, bool quotePlainIdentifiers) =>
        FormatColumnExpression(target.TableAlias, target.PhysicalExpr, quotePlainIdentifiers);

    private static char PeekNextNonWhitespace(string text, int start)
    {
        for (int j = start; j < text.Length; j++)
        {
            if (!char.IsWhiteSpace(text[j]))
            {
                return text[j];
            }
        }

        return '\0';
    }
}

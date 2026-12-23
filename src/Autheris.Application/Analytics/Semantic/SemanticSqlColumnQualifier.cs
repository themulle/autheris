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

    private static readonly HashSet<string> CoreSqlKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "AND", "OR", "NOT", "IN", "IS", "NULL", "TRUE", "FALSE", "UNKNOWN",
        "BETWEEN", "LIKE", "ILIKE", "SIMILAR", "TO", "ESCAPE", "EXISTS", "DISTINCT", "FROM",
        "ANY", "ALL", "SOME", "CASE", "WHEN", "THEN", "ELSE", "END", "CAST", "TRY_CAST", "AS",
        "ASC", "DESC", "NULLS", "FIRST", "LAST", "OVER", "PARTITION", "BY", "ORDER", "GROUP",
        "HAVING", "WHERE", "SELECT", "WITH", "FILTER", "AT", "ZONE", "EXTRACT", "FOR",
        "BOTH", "LEADING", "TRAILING", "TRIM", "OVERLAY", "PLACING", "POSITION", "SUBSTRING",
        "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP", "CURRENT_USER", "SESSION_USER",
        "LOCALTIME", "LOCALTIMESTAMP", "SYSDATE"
    };

    private static readonly HashSet<string> SqlTypesAndUnits = new(StringComparer.OrdinalIgnoreCase)
    {
        "DATE", "TIME", "TIMESTAMP", "TIMESTAMPTZ", "DATETIME", "DATETIME2", "DATETIMEOFFSET", "SMALLDATETIME", "INTERVAL",
        "INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "INT2", "INT4", "INT8",
        "FLOAT", "FLOAT4", "FLOAT8", "DOUBLE", "PRECISION", "REAL", "DECIMAL", "NUMERIC", "NUMBER", "MONEY",
        "VARCHAR", "NVARCHAR", "CHAR", "NCHAR", "CHARACTER", "VARYING", "TEXT", "STRING", "CLOB",
        "BOOL", "BOOLEAN", "BIT", "BINARY", "VARBINARY", "BYTEA", "BLOB", "BYTES",
        "JSON", "JSONB", "UUID", "GUID", "XML", "ARRAY", "MAP", "STRUCT", "ROW", "OBJECT", "VARIANT",
        "YEAR", "QUARTER", "MONTH", "WEEK", "DAY", "HOUR", "MINUTE", "SECOND",
        "MILLISECOND", "MICROSECOND", "NANOSECOND", "EPOCH", "DOW", "DOY", "TIMEZONE",
        "TIMEZONE_HOUR", "TIMEZONE_MINUTE", "YEARS", "QUARTERS", "MONTHS", "WEEKS", "DAYS", "HOURS", "MINUTES", "SECONDS",
        "WITHOUT"
    };

    /// <summary>
    /// Rewrites unqualified identifiers matching <paramref name="mappings"/> while preserving string literals,
    /// backtick identifiers, numeric literals, parameters, function calls, and already-qualified identifiers untouched.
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

        return ScanAndTransform(
            sql,
            qualifyAllMode: false,
            mappings,
            tableAlias: null,
            quotePlainIdentifiers,
            extractedIdentifiers: null);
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

    /// <summary>Whether the text is exactly one double-quoted identifier (inner quotes doubled), never an expression.</summary>
    public static bool IsQuotedIdentifier(string text)
    {
        if (text.Length < 3 || text[0] != '"' || text[^1] != '"')
        {
            return false;
        }

        for (int i = 1; i < text.Length - 1; i++)
        {
            if (text[i] == '"')
            {
                if (text[i + 1] != '"' || i + 1 == text.Length - 1)
                {
                    return false;
                }

                i++;
            }
        }

        return true;
    }

    /// <summary>A column name that came from a request or the catalog as SQL: a plain identifier unchanged, anything else as one quoted identifier.</summary>
    public static string AsColumnReference(string name) =>
        IsPlainIdentifier(name) ? name : QuoteIdentifier(name);

    public static string QuoteIdentifier(string name) =>
        "\"" + name.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";

    public static string FormatColumnExpression(string? tableAlias, string physicalExpr, bool quotePlainIdentifiers = true)
    {
        var trimmed = physicalExpr.Trim();
        if (IsQuotedIdentifier(trimmed))
        {
            return string.IsNullOrWhiteSpace(tableAlias) ? trimmed : $"{tableAlias}.{trimmed}";
        }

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

    internal static IReadOnlyList<string> ExtractColumnIdentifiers(string expr)
    {
        if (string.IsNullOrWhiteSpace(expr))
        {
            return [];
        }

        var extracted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ScanAndTransform(
            expr,
            qualifyAllMode: true,
            mappings: null,
            tableAlias: null,
            quotePlainIdentifiers: false,
            extracted);
        return [.. extracted];
    }

    private static string QualifyAllIdentifiers(string expr, string tableAlias) =>
        ScanAndTransform(
            expr,
            qualifyAllMode: true,
            mappings: null,
            tableAlias,
            quotePlainIdentifiers: true,
            extractedIdentifiers: null);

    private static string ScanAndTransform(
        string sql,
        bool qualifyAllMode,
        IReadOnlyDictionary<string, ColumnTarget>? mappings,
        string? tableAlias,
        bool quotePlainIdentifiers,
        HashSet<string>? extractedIdentifiers)
    {
        var sb = extractedIdentifiers is null ? new StringBuilder(sql.Length + 32) : null;
        int i = 0;
        char lastNonWs = '\0';
        string? lastKeyword = null;

        while (i < sql.Length)
        {
            char c = sql[i];

            // Single-quoted string literal: copy verbatim, handling '' escapes.
            if (c == '\'')
            {
                int start = i++;
                while (i < sql.Length)
                {
                    if (sql[i++] == '\'')
                    {
                        if (i < sql.Length && sql[i] == '\'')
                        {
                            i++;
                            continue;
                        }

                        break;
                    }
                }

                sb?.Append(sql, start, i - start);
                lastNonWs = '\'';
                lastKeyword = null;
                continue;
            }

            // Backtick-quoted identifier: copy verbatim (and extract if requested).
            if (c == '`')
            {
                int start = i++;
                var unquoted = extractedIdentifiers is not null ? new StringBuilder() : null;
                while (i < sql.Length)
                {
                    char bc = sql[i++];
                    if (bc == '`')
                    {
                        if (i < sql.Length && sql[i] == '`')
                        {
                            unquoted?.Append('`');
                            i++;
                            continue;
                        }

                        break;
                    }

                    unquoted?.Append(bc);
                }

                if (extractedIdentifiers is not null &&
                    lastNonWs != '.' &&
                    PeekNextNonWhitespace(sql, i) != '(' &&
                    unquoted is { Length: > 0 })
                {
                    extractedIdentifiers.Add(unquoted.ToString());
                }

                sb?.Append(sql, start, i - start);
                lastNonWs = '`';
                lastKeyword = null;
                continue;
            }

            // Double-quoted identifier: resolve via mappings in Rewrite mode; preserve verbatim in QualifyAllIdentifiers.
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

                if (extractedIdentifiers is not null)
                {
                    if (!precededByDot && !followedByParen && !string.IsNullOrWhiteSpace(name))
                    {
                        extractedIdentifiers.Add(name);
                    }
                }
                else if (!qualifyAllMode &&
                         mappings is not null &&
                         !precededByDot &&
                         !followedByParen &&
                         TryResolveTarget(name, mappings, out var target))
                {
                    sb!.Append(FormatTarget(target, quotePlainIdentifiers));
                }
                else
                {
                    sb!.Append(rawQuoted);
                }

                lastNonWs = '"';
                lastKeyword = null;
                continue;
            }

            // Parameter placeholder (@name or :name, excluding ::cast): copy verbatim.
            if ((c == '@' || (c == ':' && lastNonWs != ':')) &&
                i + 1 < sql.Length &&
                (char.IsLetter(sql[i + 1]) || sql[i + 1] == '_'))
            {
                int start = i++;
                while (i < sql.Length && (char.IsLetterOrDigit(sql[i]) || sql[i] == '_'))
                {
                    i++;
                }

                sb?.Append(sql, start, i - start);
                lastNonWs = 'p';
                lastKeyword = null;
                continue;
            }

            // Numeric literal (decimal, scientific notation like 1e5 / 1.5e-3, hex 0x1F, binary 0b101): copy verbatim.
            if (char.IsAsciiDigit(c) || (c == '.' && i + 1 < sql.Length && char.IsAsciiDigit(sql[i + 1])))
            {
                int start = i;
                if (c == '0' && i + 1 < sql.Length && sql[i + 1] is 'x' or 'X')
                {
                    i += 2;
                    while (i < sql.Length && char.IsAsciiHexDigit(sql[i]))
                    {
                        i++;
                    }
                }
                else if (c == '0' && i + 1 < sql.Length && sql[i + 1] is 'b' or 'B')
                {
                    i += 2;
                    while (i < sql.Length && sql[i] is '0' or '1')
                    {
                        i++;
                    }
                }
                else
                {
                    bool sawDot = false;
                    while (i < sql.Length)
                    {
                        char nc = sql[i];
                        if (char.IsAsciiDigit(nc))
                        {
                            i++;
                        }
                        else if (!sawDot && nc == '.')
                        {
                            sawDot = true;
                            i++;
                        }
                        else
                        {
                            break;
                        }
                    }

                    if (i < sql.Length && sql[i] is 'e' or 'E')
                    {
                        int expNext = i + 1;
                        if (expNext < sql.Length && sql[expNext] is '+' or '-')
                        {
                            expNext++;
                        }

                        if (expNext < sql.Length && char.IsAsciiDigit(sql[expNext]))
                        {
                            i = expNext;
                            while (i < sql.Length && char.IsAsciiDigit(sql[i]))
                            {
                                i++;
                            }
                        }
                    }
                }

                sb?.Append(sql, start, i - start);
                lastNonWs = '0';
                lastKeyword = null;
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
                bool isKeyword = CoreSqlKeywords.Contains(ident);

                if (qualifyAllMode)
                {
                    bool isSqlTypeOrUnit = SqlTypesAndUnits.Contains(ident);
                    if (!precededByDot && !followedByParen && !isKeyword && !isSqlTypeOrUnit)
                    {
                        if (extractedIdentifiers is not null)
                        {
                            extractedIdentifiers.Add(ident);
                        }
                        else
                        {
                            sb!.Append(tableAlias).Append('.').Append(QuoteIdentifier(ident));
                        }
                    }
                    else
                    {
                        sb?.Append(ident);
                    }
                }
                else
                {
                    bool inTypeContext = SqlTypesAndUnits.Contains(ident) &&
                        (string.Equals(lastKeyword, "AS", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(lastKeyword, "FROM", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(lastKeyword, "INTERVAL", StringComparison.OrdinalIgnoreCase) ||
                         lastNonWs == '\'' ||
                         PeekNextNonWhitespace(sql, i) == '\'');

                    if (!precededByDot &&
                        !followedByParen &&
                        !isKeyword &&
                        !inTypeContext &&
                        mappings is not null &&
                        TryResolveTarget(ident, mappings, out var target))
                    {
                        sb!.Append(FormatTarget(target, quotePlainIdentifiers));
                    }
                    else
                    {
                        sb!.Append(ident);
                    }
                }

                lastNonWs = 'a';
                lastKeyword = ident;
                continue;
            }

            sb?.Append(c);
            if (!char.IsWhiteSpace(c))
            {
                lastNonWs = c;
                if (c != ':')
                {
                    lastKeyword = null;
                }
            }

            i++;
        }

        return sb?.ToString() ?? string.Empty;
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

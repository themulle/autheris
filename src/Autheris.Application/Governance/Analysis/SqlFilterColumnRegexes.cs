namespace Autheris.Application.Governance.Analysis;

using System;
using System.Text.RegularExpressions;

internal static class SqlFilterColumnRegexes
{
    private static readonly TimeSpan SqlRegexTimeout = TimeSpan.FromMilliseconds(200);

    public static readonly Regex JoinOnColumn = new(
        @"\bJOIN\b[\s\S]*?\bON\b\s+([\s\S]+?)(?=\b(?:WHERE|GROUP\s+BY|ORDER\s+BY|LIMIT|HAVING|JOIN|INNER|LEFT|RIGHT|FULL)\b|;|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        SqlRegexTimeout);

    public static readonly Regex WhereClause = new(
        @"\bWHERE\b\s+([\s\S]+?)(?=\b(?:GROUP\s+BY|ORDER\s+BY|LIMIT|HAVING)\b|;|$)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        SqlRegexTimeout);

    public static readonly Regex IdentifierToken = new(
        @"\b([a-zA-Z_][a-zA-Z0-9_]*)(?:\.([a-zA-Z_][a-zA-Z0-9_]*))?\b",
        RegexOptions.Compiled,
        SqlRegexTimeout);

    public static readonly Regex StringLiteral = new(
        @"'[^']*'",
        RegexOptions.Compiled,
        SqlRegexTimeout);

    public static readonly Regex EqualityFilter = new(
        @"([a-zA-Z_][a-zA-Z0-9_.]*)\s*=\s*('[^']*'|:[a-zA-Z_][a-zA-Z0-9_]*|@[a-zA-Z_][a-zA-Z0-9_]*|[0-9]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled,
        SqlRegexTimeout);
}

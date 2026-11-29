namespace Autheris.Application.Sql.Materialization;

using System;
using System.Text.RegularExpressions;

/// <summary>
/// Detects and rewrites explicit references to <c>materialized."&lt;handle&gt;"</c> in WebSQL follow-up queries
/// to the internal sandboxed DuckDB staging table name (<see cref="InternalTableName"/>).
/// </summary>
public static class WebSqlMaterializationSqlRewriter
{
    public const string InternalTableName = "_mat_data";

    private static readonly Regex MaterializedRefPattern = new(
        @"(?<![\w""])materialized\s*\.\s*(?:""(?<qhandle>[A-Za-z0-9_\-\.]+)""|(?<uhandle>[A-Za-z0-9_\-\.]+))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(200));

    /// <summary>
    /// Returns <c>true</c> when <paramref name="sql"/> references <c>materialized."&lt;handle&gt;"</c>.
    /// Throws <see cref="WebSqlPolicyException"/> when more than one distinct materialization handle is referenced.
    /// </summary>
    public static bool TryExtractMaterializationReference(string sql, out string handle, out string rewrittenSql)
    {
        handle = string.Empty;
        rewrittenSql = sql;
        if (string.IsNullOrWhiteSpace(sql))
        {
            return false;
        }

        var matches = MaterializedRefPattern.Matches(sql);
        if (matches.Count == 0)
        {
            return false;
        }

        string? firstHandle = null;
        foreach (Match match in matches)
        {
            var candidate = match.Groups["qhandle"].Success
                ? match.Groups["qhandle"].Value
                : match.Groups["uhandle"].Value;
            if (string.IsNullOrWhiteSpace(candidate))
            {
                return false;
            }

            if (firstHandle is null)
            {
                firstHandle = candidate;
            }
            else if (!string.Equals(firstHandle, candidate, StringComparison.Ordinal))
            {
                throw new WebSqlPolicyException("A follow-up query may reference only one materialized handle.");
            }
        }

        handle = firstHandle!;
        rewrittenSql = MaterializedRefPattern.Replace(sql, InternalTableName);
        return true;
    }
}

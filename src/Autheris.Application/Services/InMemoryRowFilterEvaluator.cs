namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Lint;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Streaming.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;

/// <summary>
/// Applies row-level security filters in memory for non-SQL or mock data sources. A decision that carries a typed
/// <see cref="IRowPolicy"/> is evaluated from its typed predicate (<see cref="PolicyPredicateRowEvaluator"/>); no SQL text is parsed for
/// it. A string-only decision or text filter is parsed into a typed predicate (<see cref="PolicyExpressionParser"/>) or evaluated by
/// <see cref="StreamingRowFilterAstEvaluator"/>. Everything is fail closed.
/// </summary>
public static partial class InMemoryRowFilterEvaluator
{
    private static readonly IPolicyExpressionParser PolicyParser = PolicyParserSetup.CreateParser();

    [GeneratedRegex(@"\(\s*([a-zA-Z0-9_, \[\]""]+)\s*\)\s+IN\s*\(\s*(\(.*?\))\s*\)", RegexOptions.IgnoreCase | RegexOptions.Singleline, matchTimeoutMilliseconds: 1000)]
    private static partial Regex TupleInRegex();

    /// <summary>
    /// Virtual filters: an in-memory row filter cannot evaluate their subqueries (it would return nothing and look like
    /// "no data"). Sources that filter in memory refuse the request instead (403 with reason).
    /// </summary>
    public static void EnsureInMemoryFilterIsEnforceable(TableAccessDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (decision.MandatoryRowPredicateSql != null)
        {
            throw new GatewayForbiddenException(
                $"Virtual filters ({string.Join(", ", decision.AppliedVirtualFilters ?? [])}) cannot be enforced on this data source; it does not filter in the database.");
        }
    }

    /// <summary>
    /// Filters <paramref name="rows"/> by the row filter of <paramref name="decision"/>. Typed policy first; a typed policy whose text
    /// projection no longer equals the decision's filter text (drift, see <see cref="TableAccessDecision.RequireTypedRowPolicy"/>) and
    /// a policy this evaluator does not know deny every row. String-only decisions are evaluated through the typed predicate parser or AST
    /// evaluator.
    /// </summary>
    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        TableAccessDecision decision,
        TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);

        if (decision.RowPolicy is { } policy)
        {
            if (!string.Equals(decision.CombinedRowFilterSql, policy.Project().Sql, StringComparison.Ordinal))
            {
                return [];
            }

            return FilterRows(rows, policy, metadata);
        }

        if (string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
        {
            return rows;
        }

        return FilterRowsViaAstOrTyped(rows, decision.CombinedRowFilterSql, metadata, decision.RowFilterParameters);
    }

    private static List<IReadOnlyDictionary<string, object?>> FilterRowsViaAstOrTyped(
        List<IReadOnlyDictionary<string, object?>> rows,
        string rowFilterSql,
        TableMetadata metadata,
        IReadOnlyDictionary<string, object?>? parameters)
    {
        if (rows.Count == 0 || string.IsNullOrWhiteSpace(rowFilterSql))
        {
            return rows;
        }

        string inlined;
        try
        {
            inlined = PolicyMarkerInliner.Inline(rowFilterSql, parameters);
        }
        catch (System.Security.SecurityException)
        {
            return [];
        }

        var normalized = NormalizeBracketedIdentifiersOutsideStrings(inlined);
        if (ExpandTupleIn(normalized) is not { } expanded)
        {
            // a tuple whose arity differs from the column list cannot be evaluated; every row is denied (a replacement term could be negated).
            return [];
        }

        if (TryParseTypedPredicate(expanded, metadata, out var predicate))
        {
            return PolicyPredicateRowEvaluator.Filter(rows, predicate, metadata);
        }

        var result = new List<IReadOnlyDictionary<string, object?>>(rows.Count);
        foreach (var row in rows)
        {
            if (StreamingRowFilterAstEvaluator.Matches(row, expanded, metadata.Dialect))
            {
                result.Add(row);
            }
        }

        return result;
    }

    /// <summary>
    /// Converts SQL Server bracketed identifiers (e.g. <c>[region]</c>) outside quoted literals to standard double-quoted identifiers
    /// (e.g. <c>"region"</c>) and strips SQL Server Unicode string prefixes (<c>N'...'</c> to <c>'...'</c>) outside quotes so both the
    /// typed predicate parser and the AST evaluator handle them uniformly without touching patterns inside string literals such as
    /// <c>'a[b]%'</c>.
    /// </summary>
    private static string NormalizeBracketedIdentifiersOutsideStrings(string sql)
    {
        if (!sql.Contains('[', StringComparison.Ordinal) &&
            !sql.Contains("N'", StringComparison.OrdinalIgnoreCase))
        {
            return sql;
        }

        var sb = new StringBuilder(sql.Length);
        bool inSingleQuote = false;
        bool inDoubleQuote = false;

        for (int i = 0; i < sql.Length; i++)
        {
            char c = sql[i];
            if (!inSingleQuote && !inDoubleQuote &&
                (c == 'N' || c == 'n') &&
                i + 1 < sql.Length && sql[i + 1] == '\'' &&
                (i == 0 || (!char.IsLetterOrDigit(sql[i - 1]) && sql[i - 1] != '_')))
            {
                // Skip SQL Server Unicode literal prefix N'...' so the parser sees a plain string literal '...'.
                continue;
            }

            if (c == '\'' && !inDoubleQuote)
            {
                sb.Append(c);
                if (inSingleQuote && i + 1 < sql.Length && sql[i + 1] == '\'')
                {
                    sb.Append('\'');
                    i++;
                }
                else
                {
                    inSingleQuote = !inSingleQuote;
                }
            }
            else if (c == '"' && !inSingleQuote)
            {
                sb.Append(c);
                if (inDoubleQuote && i + 1 < sql.Length && sql[i + 1] == '"')
                {
                    sb.Append('"');
                    i++;
                }
                else
                {
                    inDoubleQuote = !inDoubleQuote;
                }
            }
            else if (c == '[' && !inSingleQuote && !inDoubleQuote)
            {
                int close = sql.IndexOf(']', i + 1, StringComparison.Ordinal);
                if (close > i + 1)
                {
                    sb.Append('"');
                    for (int j = i + 1; j < close; j++)
                    {
                        if (sql[j] == '"')
                        {
                            sb.Append("\"\"");
                        }
                        else
                        {
                            sb.Append(sql[j]);
                        }
                    }

                    sb.Append('"');
                    i = close;
                }
                else
                {
                    sb.Append(c);
                }
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    private static bool TryParseTypedPredicate(
        string filterSql,
        TableMetadata metadata,
        [NotNullWhen(true)] out PolicyPredicate? predicate)
    {
        predicate = null;
        try
        {
            var target = PolicyParameterNamer.ToTargetDialect(metadata.Dialect);
            var columns = new string[metadata.Columns.Count];
            for (int i = 0; i < metadata.Columns.Count; i++)
            {
                columns[i] = metadata.Columns[i].ColumnName;
            }

            var context = new PolicyParseContext(
                new TableIdentity(metadata.Table.SchemaName, metadata.Table.TableName),
                columns,
                SqlFunctionAllowlists.BuildForPolicy(target, null),
                new Dictionary<string, PolicyValue>(),
                CatalogVersion: 0)
            {
                TargetDialect = target
            };
            predicate = PolicyParser.Parse(filterSql, context);
            return true;
        }
        catch (Exception ex) when (ex is PolicyParseException or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>Filters <paramref name="rows"/> by a typed row policy. An unknown policy kind or an unimplemented predicate node denies every row.</summary>
    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        IRowPolicy policy,
        TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(metadata);

        return policy is PolicyPredicateRowPolicy typed
            ? PolicyPredicateRowEvaluator.Filter(rows, typed.Predicate, metadata)
            : [];
    }

    /// <summary>
    /// One row against the row filters of <paramref name="decision"/>(change detection, relation resolution): typed first (129 A-8: a
    /// typed policy carries bound caller attributes, its text projection only markers a text evaluator cannot read), text only for a decision
    /// without a typed policy. A typed policy that this evaluator cannot evaluate, or whose text drifted, denies the row.
    /// </summary>
    public static bool RowPassesDecision(IReadOnlyDictionary<string, object?> row, TableAccessDecision decision, TableMetadata metadata)
    {
        ArgumentNullException.ThrowIfNull(row);
        ArgumentNullException.ThrowIfNull(decision);
        ArgumentNullException.ThrowIfNull(metadata);

        if (decision.RowPolicy is { } policy)
        {
            return string.Equals(decision.CombinedRowFilterSql, policy.Project().Sql, StringComparison.Ordinal) &&
                   policy is PolicyPredicateRowPolicy typed &&
                   PolicyPredicateRowEvaluator.Matches(row, typed.Predicate, metadata);
        }

        return (string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql) || StreamingRowFilterAstEvaluator.Matches(row, decision.CombinedRowFilterSql)) &&
               (string.IsNullOrWhiteSpace(decision.MandatoryRowPredicateSql) || StreamingRowFilterAstEvaluator.Matches(row, decision.MandatoryRowPredicateSql));
    }

    /// <summary>
    /// Filters <paramref name="rows"/> by a SQL row-filter string through the typed predicate parser or AST evaluator (never fails open).
    /// </summary>
    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        string rowFilterSql,
        TableMetadata metadata,
        IReadOnlyDictionary<string, object?>? parameters = null)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(metadata);

        return FilterRowsViaAstOrTyped(rows, rowFilterSql, metadata, parameters);
    }

    private static List<List<string>> ParseTuples(string tupleString)
    {
        var tuples = new List<List<string>>();
        var currentTuple = new List<string>();
        var currentVal = new StringBuilder();
        bool inQuote = false;
        bool inTuple = false;

        for (int i = 0; i < tupleString.Length; i++)
        {
            char c = tupleString[i];

            if (c == '\'' && (i == 0 || tupleString[i - 1] != '\\'))
            {
                inQuote = !inQuote;
                currentVal.Append(c);
            }
            else if (!inQuote && c == '(')
            {
                inTuple = true;
                currentTuple = new List<string>();
                currentVal.Clear();
            }
            else if (!inQuote && c == ')')
            {
                if (inTuple)
                {
                    var trimmed = currentVal.ToString().Trim();
                    if (trimmed.Length > 0)
                    {
                        currentTuple.Add(trimmed);
                    }

                    tuples.Add(currentTuple);
                    inTuple = false;
                    currentVal.Clear();
                }
            }
            else if (!inQuote && c == ',' && inTuple)
            {
                var trimmed = currentVal.ToString().Trim();
                currentTuple.Add(trimmed);
                currentVal.Clear();
            }
            else if (inTuple)
            {
                currentVal.Append(c);
            }
        }

        return tuples;
    }

    /// <summary>Expands <c>(a, b) IN ((1, 2), ...)</c> into comparisons; null when any tuple does not match the column list in arity (unsupported).</summary>
    private static string? ExpandTupleIn(string sql)
    {
        var normalized = sql;
        var tupleInRegex = TupleInRegex();
        while (true)
        {
            var match = tupleInRegex.Match(normalized);
            if (!match.Success)
            {
                break;
            }

            var colNames = match.Groups[1].Value
                .Split(',')
                .Select(c => c.Trim().Trim('[', ']', '"'))
                .ToArray();

            var tuples = ParseTuples(match.Groups[2].Value);
            string replacement;

            if (colNames.Length == 0 || colNames.Any(static c => c.Length == 0) || tuples.Any(t => t.Count != colNames.Length))
            {
                return null;
            }

            if (tuples.Count == 0)
            {
                replacement = "(1 = 0)";
            }
            else
            {
                var orClauses = new List<string>();
                foreach (var tuple in tuples)
                {
                    var andClauses = new List<string>();
                    for (int i = 0; i < colNames.Length; i++)
                    {
                        andClauses.Add($"({colNames[i]} = {tuple[i]})");
                    }

                    orClauses.Add($"({string.Join(" AND ", andClauses)})");
                }

                replacement = $"({string.Join(" OR ", orClauses)})";
            }

            normalized = normalized.Remove(match.Index, match.Length).Insert(match.Index, replacement);
        }

        return normalized;
    }
}

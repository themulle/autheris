namespace Autheris.Application.Services;

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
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
/// it. A string-only decision is parsed into a typed predicate (<see cref="PolicyExpressionParser"/>) or evaluated by
/// <see cref="StreamingRowFilterAstEvaluator"/> without touching <see cref="System.Data.DataTable"/>. Only the direct text entry point
/// retains <see cref="LegacyTextRowFilterEvaluator"/> for pinned text-consumer compatibility. Everything is fail closed.
/// </summary>
public static class InMemoryRowFilterEvaluator
{
    private static readonly IPolicyExpressionParser PolicyParser = PolicyParserSetup.CreateParser();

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
    /// evaluator (never <see cref="System.Data.DataTable"/>).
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
        if (rows.Count == 0)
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

        var expanded = LegacyTextRowFilterEvaluator.ExpandTupleIn(inlined, bracketIdentifiers: false);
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

    /// <summary>Text entry point for the listed text consumers and legacy string-only decisions; see <see cref="LegacyTextRowFilterEvaluator"/>.</summary>
    public static List<IReadOnlyDictionary<string, object?>> FilterRows(
        List<IReadOnlyDictionary<string, object?>> rows,
        string rowFilterSql,
        TableMetadata metadata,
        IReadOnlyDictionary<string, object?>? parameters = null) =>
        LegacyTextRowFilterEvaluator.FilterRows(rows, rowFilterSql, metadata, parameters);

    internal static bool IsTypeStrictRowFilter(string normalizedSql, System.Data.DataTable table) =>
        LegacyTextRowFilterEvaluator.IsTypeStrictRowFilter(normalizedSql, table);
}

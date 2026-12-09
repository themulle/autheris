namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.DataSources;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class SemanticMetricQueryService
{
    private Task<(TableAccessDecision Decision, bool HasMetricConsent)> ResolveMetricAndTableDecisionAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        TenantId tenantId,
        TableMetadata tableMetadata,
        IReadOnlyList<DbtMetric> metrics,
        CancellationToken ct) =>
        ResolveMetricAndTableDecisionCoreAsync(principal, userSid, tenantId, tableMetadata, metrics, inputMetrics: [], semanticModelName: null, ct);

    private Task<(TableAccessDecision Decision, bool HasMetricConsent)> ResolveMetricAndTableDecisionCoreAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        TenantId tenantId,
        TableMetadata tableMetadata,
        IReadOnlyList<DbtMetric> metrics,
        IReadOnlyList<DbtMetric> inputMetrics,
        string? semanticModelName,
        CancellationToken ct) =>
        AccessDecider.DecideAsync(principal, userSid, tenantId, tableMetadata, metrics, inputMetrics, semanticModelName, ct);

    private SemanticModelAccessDecider AccessDecider =>
        _accessDecider ??= new SemanticModelAccessDecider(_pdp, _consentRepository, _grantLimits, _timeProvider, _logger);

    private static bool MatchesMetricIdentifier(TableIdentifier id, string metricName) =>
        SemanticModelAccessDecider.MatchesMetricIdentifier(id, metricName);

    private static IEnumerable<TableIdentifier> CandidateMetricIdentifiers(TableIdentifier baseTable, string metricName) =>
        SemanticModelAccessDecider.CandidateMetricIdentifiers(baseTable, metricName);

    private static bool MatchesSemanticObjectIdentifier(TableIdentifier id, TenantId tenantId, string modelName) =>
        SemanticModelAccessDecider.MatchesSemanticObjectIdentifier(id, tenantId, modelName);

    private static IEnumerable<TableIdentifier> CandidateSemanticObjectIdentifiers(TenantId tenantId, string modelName) =>
        SemanticModelAccessDecider.CandidateSemanticObjectIdentifiers(tenantId, modelName);

    private static AggregateFunction ParseAggregateFunction(string? agg) =>
        (agg ?? "sum").Trim().ToLowerInvariant() switch
        {
            "sum" => AggregateFunction.Sum,
            "count" => AggregateFunction.Count,
            "avg" or "average" => AggregateFunction.Avg,
            "min" => AggregateFunction.Min,
            "max" => AggregateFunction.Max,
            "count_distinct" or "countdistinct" => AggregateFunction.CountDistinct,
            _ => throw new ArgumentException($"Unsupported measure aggregation function '{agg}'.", nameof(agg))
        };

    private static string? ResolveMeasureColumn(DbtMeasure measure, AggregateFunction aggFunc, TableMetadata metadata)
    {
        if (!string.IsNullOrWhiteSpace(measure.Expr))
        {
            var expr = measure.Expr.Trim();
            if (expr is "1" or "*")
            {
                return aggFunc == AggregateFunction.Count ? null : expr;
            }

            return expr;
        }

        if (metadata.HasColumn(measure.Name))
        {
            return measure.Name;
        }

        return aggFunc == AggregateFunction.Count ? null : measure.Name;
    }

    internal static TableFilterClause? CombineMetricFiltersWithWhere(
        IEnumerable<DbtMetric> metrics,
        TableFilterClause? requestWhere,
        TableMetadata metadata)
    {
        // Each source contributes a (Trino text, SqlPredicate text) pair so that a request clause whose Trino text differs from its
        // SqlPredicate (a typed clause with bound parameters) is never replaced by the simplified text.
        var trinoParts = new List<Func<Func<string, string>, string>>();
        var sqlParts = new List<string>();
        var referencedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        HashSet<string>? constrainedCols = null;
        var knownColumns = metadata.Columns.Select(c => c.ColumnName).ToList();
        var parameters = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

        if (requestWhere != null && !string.IsNullOrWhiteSpace(requestWhere.SqlPredicate))
        {
            if (HasUnbalancedOrBreakoutParentheses(requestWhere.SqlPredicate))
            {
                throw new ArgumentException("The request filter predicate contains unbalanced parentheses or a breakout sequence.", nameof(requestWhere));
            }

            sqlParts.Add(requestWhere.SqlPredicate);
            var requestClause = requestWhere;
            // The Trino text is always composed through GetTrinoPredicate (which fails closed without a Trino factory), never from SqlPredicate.
            trinoParts.Add(resolve => requestClause.GetTrinoPredicate(resolve));

            foreach (var c in requestWhere.ReferencedColumns)
            {
                referencedCols.Add(c);
            }

            if (requestWhere.ConstrainedColumns is not null)
            {
                constrainedCols ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                constrainedCols.UnionWith(requestWhere.ConstrainedColumns);
            }
            else if (requestWhere.ReferencedColumns.Count == 0 && requestWhere.Parameters.Count == 0)
            {
                // Free-text request clauses without column sets rely on AST extraction from the Trino predicate, keeping any populated ReferencedColumns without ConstrainedColumns fail-closed.
                constrainedCols ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                constrainedCols.UnionWith(TrinoSqlEngine.Ast.Visitors.AstSecurityVisitor.ExtractSingleTableConstrainedColumns(requestWhere.SqlPredicate, knownColumns));
            }

            // the column set of the combined clause is a union. A free-text request clause has an empty set, so its
            // columns are extracted from its text; otherwise they would be missing next to the metric filter columns and never be checked.
            if (requestWhere.ReferencedColumns.Count == 0)
            {
                foreach (var c in Autheris.Application.DataSources.Services.DataApiFilterTranslator.ExtractReferencedColumns(requestWhere.SqlPredicate, metadata))
                {
                    referencedCols.Add(c);
                }
            }

            foreach (var (k, v) in requestWhere.Parameters)
            {
                if (!parameters.TryAdd(k, v))
                {
                    throw new ArgumentException("Filter parameter names collide.", nameof(requestWhere));
                }
            }
        }

        foreach (var metric in metrics)
        {
            if (!string.IsNullOrWhiteSpace(metric.Filter))
            {
                var cleaned = CleanDbtFilterTemplate(metric.Filter);
                if (!string.IsNullOrWhiteSpace(cleaned))
                {
                    sqlParts.Add(cleaned);
                    trinoParts.Add(_ => cleaned);
                    foreach (var col in Autheris.Application.DataSources.Services.DataApiFilterTranslator.ExtractReferencedColumns(cleaned, metadata))
                    {
                        referencedCols.Add(col);
                    }
                    constrainedCols ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    constrainedCols.UnionWith(TrinoSqlEngine.Ast.Visitors.AstSecurityVisitor.ExtractSingleTableConstrainedColumns(cleaned, knownColumns));
                }
            }
        }

        if (sqlParts.Count == 0)
        {
            return null;
        }

        // The request clause is returned as is only when it is the sole contributor; a lone metric filter must never be dropped.
        bool requestContributed = requestWhere != null && !string.IsNullOrWhiteSpace(requestWhere.SqlPredicate);
        if (sqlParts.Count == 1 && requestContributed)
        {
            return requestWhere!.ConstrainedColumns is null && constrainedCols is not null
                ? requestWhere with { ConstrainedColumns = constrainedCols.ToList() }
                : requestWhere;
        }

        string combinedSql = sqlParts.Count == 1
            ? sqlParts[0]
            : string.Join(" AND ", sqlParts.Select(p => $"({p})"));

        return new TableFilterClause(combinedSql, parameters, referencedCols.ToList())
        {
            ConstrainedColumns = constrainedCols?.ToList(),
            TrinoSqlFactory = resolve => trinoParts.Count == 1
                ? trinoParts[0](resolve)
                : string.Join(" AND ", trinoParts.Select(p => $"({p(resolve)})"))
        };
    }

    internal static string CleanDbtFilterTemplate(string rawFilter) =>
        Autheris.Application.Analytics.Semantic.SemanticDbtFilterTemplate.CleanSimple(rawFilter);

    internal static bool HasUnbalancedOrBreakoutParentheses(string predicate)
    {
        if (string.IsNullOrWhiteSpace(predicate)) return false;
        int depth = 0;
        bool inQuotes = false;
        for (int i = 0; i < predicate.Length; i++)
        {
            char c = predicate[i];
            if (c == '\'')
            {
                inQuotes = !inQuotes;
                continue;
            }
            if (inQuotes) continue;
            if (c == '(') depth++;
            else if (c == ')')
            {
                depth--;
                if (depth < 0) return true;
            }
        }
        return depth != 0;
    }

    private static bool IsSimpleOrCumulative(string? type) =>
        string.IsNullOrWhiteSpace(type) ||
        string.Equals(type, "simple", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, "cumulative", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(type, "conversion", StringComparison.OrdinalIgnoreCase);

    private static bool ContainsIdentifier(string expr, string identifier) =>
        System.Text.RegularExpressions.Regex.IsMatch(
            expr,
            $@"\b{System.Text.RegularExpressions.Regex.Escape(identifier)}\b",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    private Task RecordMetricAuditAsync(
        TenantId tenantId,
        Sid userSid,
        TableIdentifier table,
        bool allowed,
        IReadOnlyList<string> metrics,
        string manifestVersion,
        object details,
        CancellationToken ct)
    {
        if (_auditWriter == null)
        {
            return Task.CompletedTask;
        }

        var target = metrics.Count == 1
            ? $"metric:{metrics[0]} ({table})"
            : $"metrics:{string.Join(",", metrics)} ({table})";

        var entry = GovernedQueryStages.BuildEntry(
            AuditEventTypes.MetricQuery,
            tenantId,
            userSid,
            target,
            allowed,
            details);

        return GovernedQueryStages.WriteAsync(_auditWriter, entry, AuditTier.Required, ct);
    }
}

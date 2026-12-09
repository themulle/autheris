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

    private async Task<(TableAccessDecision Decision, bool HasMetricConsent)> ResolveMetricAndTableDecisionCoreAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        TenantId tenantId,
        TableMetadata tableMetadata,
        IReadOnlyList<DbtMetric> metrics,
        IReadOnlyList<DbtMetric> inputMetrics,
        string? semanticModelName,
        CancellationToken ct)
    {
        var table = tableMetadata.Identifier;
        var allSids = principal.GetAllUserSids();
        var groupSids = principal.GetGroupSids();
        var roles = principal.GetUserRoles();
        var subjects = (allSids.Count > 0 ? allSids : (IEnumerable<Sid>)[userSid])
            .Concat(groupSids)
            .Distinct()
            .ToList();

        // 1. Check standard table-level decision first
        var secCtx = SecurityPrincipalContext.FromPrincipal(principal, tenantId);
        var tableDecision = await _pdp.DecideReadAsync(tableMetadata, secCtx, AccessTransport.Analytics, requestedColumns: null, _logger, ct).ConfigureAwait(false);

        // Any non-ConsentMissing denial on the backing table (DENY consent, contract, virtual filter, plugin, profile source)
        // is final; the kind is typed, never matched on reason text.
        if (!tableDecision.IsAllowed && tableDecision is not { DenialKind: TableAccessDenialKind.ConsentMissing })
        {
            return (tableDecision, false);
        }

        // 2. Check metric-scoped consents ("metric:<metricName>") and semantic-object consents ("semantic.<tenant>.<model>").
        // Explicit Deny on any involved semantic object or metric always overrides a permissive table-level Allow (fail closed).
        if (_consentRepository != null)
        {
            var now = _timeProvider.GetUtcNow();
            var allSubjectConsents = (await _consentRepository.GetAllActiveConsentsForSubjectsAsync(subjects, roles, now, tenantId, ct).ConfigureAwait(false))
                .Where(c => c.TenantId == tenantId && c.IsActive(now, _grantLimits))
                .ToList();

            var matchedMetricConsents = new List<Consent>();

            // Check semantic-object-level consents if a model name is known.
            var semanticObjectConsents = new List<Consent>();
            if (!string.IsNullOrWhiteSpace(semanticModelName))
            {
                foreach (var c in allSubjectConsents)
                {
                    if (MatchesSemanticObjectIdentifier(c.TableIdentifier, tenantId, semanticModelName))
                    {
                        semanticObjectConsents.Add(c);
                    }
                }

                foreach (var candidateId in CandidateSemanticObjectIdentifiers(tenantId, semanticModelName))
                {
                    var specific = await _consentRepository.GetActiveConsentsForSubjectsAsync(subjects, candidateId, now, tenantId, ct).ConfigureAwait(false);
                    foreach (var c in specific.Where(c => c.TenantId == tenantId && c.IsActive(now, _grantLimits)))
                    {
                        if (semanticObjectConsents.All(existing => existing.Id != c.Id))
                        {
                            semanticObjectConsents.Add(c);
                        }
                    }
                }

                if (semanticObjectConsents.Any(c => c.Effect == ConsentEffect.Deny))
                {
                    return (TableAccessDecision.Denied(table, $"Explicit Deny consent for semantic object '{semanticModelName}'.") with { DenialKind = TableAccessDenialKind.ConsentDeny }, false);
                }
            }

            // A ratio or derived metric computes its input metrics: an explicit Deny on an input denies the requested metric too, so a
            // denied metric is never reachable through a metric that is built on it. An Allow on the requested metric covers its inputs.
            foreach (var input in inputMetrics)
            {
                if (await HasExplicitMetricDenyAsync(allSubjectConsents, subjects, table, input.Name, now, tenantId, ct).ConfigureAwait(false))
                {
                    return (TableAccessDecision.Denied(table, $"Explicit Deny consent for input metric '{input.Name}'.") with { DenialKind = TableAccessDenialKind.ConsentDeny }, false);
                }
            }

            bool hasSemanticObjectAllow = semanticObjectConsents.Any(c => c.Effect == ConsentEffect.Allow);
            bool allMetricsPermitted = true;

            foreach (var metric in metrics)
            {
                var metricConsents = new List<Consent>();
                foreach (var c in allSubjectConsents)
                {
                    if (MatchesMetricIdentifier(c.TableIdentifier, metric.Name))
                    {
                        metricConsents.Add(c);
                    }
                }

                // Also probe GetActiveConsentsForSubjectsAsync for standard metric table identifiers
                foreach (var candidateId in CandidateMetricIdentifiers(table, metric.Name))
                {
                    var specific = await _consentRepository.GetActiveConsentsForSubjectsAsync(subjects, candidateId, now, tenantId, ct).ConfigureAwait(false);
                    foreach (var c in specific.Where(c => c.TenantId == tenantId && c.IsActive(now, _grantLimits)))
                    {
                        if (metricConsents.All(existing => existing.Id != c.Id))
                        {
                            metricConsents.Add(c);
                        }
                    }
                }

                if (metricConsents.Any(c => c.Effect == ConsentEffect.Deny))
                {
                    return (TableAccessDecision.Denied(table, $"Explicit Deny consent for metric '{metric.Name}'.") with { DenialKind = TableAccessDenialKind.ConsentDeny }, false);
                }

                if (tableDecision.IsAllowed)
                {
                    continue;
                }

                if (!metricConsents.Any(c => c.Effect == ConsentEffect.Allow) && !hasSemanticObjectAllow)
                {
                    allMetricsPermitted = false;
                    // Continue scanning remaining metrics so an explicit ConsentEffect.Deny is never skipped.
                    continue;
                }

                matchedMetricConsents.AddRange(metricConsents);
            }

            if (tableDecision.IsAllowed)
            {
                return (tableDecision, false);
            }

            if (hasSemanticObjectAllow)
            {
                foreach (var sc in semanticObjectConsents)
                {
                    if (matchedMetricConsents.All(existing => existing.Id != sc.Id))
                    {
                        matchedMetricConsents.Add(sc);
                    }
                }
            }

            if (allMetricsPermitted && matchedMetricConsents.Count > 0)
            {
                // Project metric consents onto the base table so ConsentResolutionService computes their RLS row filters and column rules!
                var projectedConsents = matchedMetricConsents
                    .Select(c => new Consent
                    {
                        Id = c.Id,
                        TableId = tableMetadata.Table.Id,
                        TableIdentifier = table,
                        ConsentRequestId = c.ConsentRequestId,
                        Effect = c.Effect,
                        TenantId = c.TenantId,
                        GranteeType = c.GranteeType,
                        GranteeSid = c.GranteeSid,
                        ValidFrom = c.ValidFrom,
                        ValidTo = c.ValidTo,
                        IsRevoked = c.IsRevoked,
                        ColumnRules = c.ColumnRules,
                        RowFilters = c.RowFilters
                    })
                    .ToList();

                // MISC-06: the projected metric consents join the repository consents inside the full PDP pipeline (contract,
                // hooks, virtual filters, profiles), so virtual-filter predicates and row filters still apply.
                var metricDecision = await _pdp.DecideReadAsync(tableMetadata, secCtx, AccessTransport.Analytics, requestedColumns: null, _logger, ct, supplementalConsents: projectedConsents).ConfigureAwait(false);

                if (metricDecision is { IsAllowed: true })
                {
                    return (metricDecision, true);
                }
            }
        }

        return (tableDecision, false);
    }

    private async Task<bool> HasExplicitMetricDenyAsync(
        IReadOnlyList<Consent> allSubjectConsents,
        IReadOnlyList<Sid> subjects,
        TableIdentifier baseTable,
        string metricName,
        DateTimeOffset now,
        TenantId tenantId,
        CancellationToken ct)
    {
        if (allSubjectConsents.Any(c => c.Effect == ConsentEffect.Deny && MatchesMetricIdentifier(c.TableIdentifier, metricName)))
        {
            return true;
        }

        foreach (var candidateId in CandidateMetricIdentifiers(baseTable, metricName))
        {
            var specific = await _consentRepository!.GetActiveConsentsForSubjectsAsync(subjects, candidateId, now, tenantId, ct).ConfigureAwait(false);
            if (specific.Any(c => c.TenantId == tenantId && c.IsActive(now, _grantLimits) && c.Effect == ConsentEffect.Deny))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesMetricIdentifier(TableIdentifier id, string metricName)
    {
        var metricToken = $"metric:{metricName}";
        if (string.Equals(id.TableName, metricToken, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(id.TableName, metricName, StringComparison.OrdinalIgnoreCase) && string.Equals(id.Domain, "metric", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(id.TableName, metricName, StringComparison.OrdinalIgnoreCase) && string.Equals(id.Schema, "metric", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(id.ToString(), metricToken, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(id.ToQualifiedName(), $"metric.{metricName}", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static IEnumerable<TableIdentifier> CandidateMetricIdentifiers(TableIdentifier baseTable, string metricName)
    {
        yield return new TableIdentifier(baseTable.Domain, baseTable.Schema, $"metric:{metricName}");
        yield return new TableIdentifier("metric", "default", $"metric:{metricName}");
        yield return new TableIdentifier("metric", "default", metricName);
        yield return new TableIdentifier("default", "metric", metricName);
        yield return new TableIdentifier("default", "default", $"metric:{metricName}");
    }

    private static bool MatchesSemanticObjectIdentifier(TableIdentifier id, TenantId tenantId, string modelName)
    {
        var normalizedModel = modelName.Trim();
        if (tenantId.Value is not null &&
            string.Equals(id.Domain, Autheris.Application.Products.ProductSource.Name, StringComparison.OrdinalIgnoreCase) &&
            Autheris.Application.Products.ProductSource.TryParse(id, tenantId, out var productSchema, out var productName) &&
            string.Equals(productSchema, Autheris.Application.Catalog.Semantic.SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(productName, normalizedModel, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.Equals(id.Domain, Autheris.Application.Catalog.Semantic.SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.Equals(id.TableName, normalizedModel, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (tenantId.Value is not null &&
            string.Equals(id.Schema, Autheris.Application.Catalog.Semantic.SemanticVirtualTables.TenantSchema(tenantId), StringComparison.Ordinal))
        {
            return true;
        }

        return string.Equals(id.Schema, "default", StringComparison.OrdinalIgnoreCase);
    }

    private static IEnumerable<TableIdentifier> CandidateSemanticObjectIdentifiers(TenantId tenantId, string modelName)
    {
        var normalizedModel = modelName.Trim();
        if (tenantId.Value is not null)
        {
            yield return Autheris.Application.Catalog.Semantic.SemanticVirtualTables.IdentifierFor(tenantId, normalizedModel);
            yield return Autheris.Application.Products.ProductSource.ObjectOf(
                tenantId,
                Autheris.Application.Catalog.Semantic.SemanticVirtualTables.Domain,
                normalizedModel.ToLowerInvariant());
        }

        yield return new TableIdentifier(Autheris.Application.Catalog.Semantic.SemanticVirtualTables.Domain, "default", normalizedModel);
    }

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

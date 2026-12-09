namespace Autheris.Application.Analytics;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

/// <summary>
/// The read decision of the semantic query path (#38, #1761): the PDP read decision on the backing table, then semantic-object
/// (<c>semantic.&lt;tenant&gt;.&lt;model&gt;</c>, <c>products.&lt;tenant&gt;.semantic__&lt;model&gt;</c>) and metric (<c>metric:&lt;name&gt;</c>)
/// consents. An explicit Deny on an involved semantic object or metric always wins; an Allow is projected onto the backing table and decided
/// again through the full PDP. <see cref="SemanticMetricQueryService"/> executes with this decision, and discovery reports a model's access
/// state from <see cref="DecideModelReadAsync"/>, so a model is never shown as granted when a query would be denied.
/// </summary>
public sealed class SemanticModelAccessDecider
{
    private readonly IAccessDecisionPoint _pdp;
    private readonly IConsentRepository? _consentRepository;
    private readonly IIndividualGrantLimits _grantLimits;
    private readonly TimeProvider _timeProvider;
    private readonly ILogger? _logger;

    public SemanticModelAccessDecider(
        IAccessDecisionPoint pdp,
        IConsentRepository? consentRepository,
        IIndividualGrantLimits? grantLimits = null,
        TimeProvider? timeProvider = null,
        ILogger? logger = null)
    {
        _pdp = pdp ?? throw new ArgumentNullException(nameof(pdp));
        _consentRepository = consentRepository;
        _grantLimits = grantLimits ?? IndividualGrantLimits.Unbounded;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger;
    }

    /// <summary>
    /// The model-level read decision of <paramref name="model"/> for <paramref name="principal"/>: the decision a query of the model's own
    /// metrics starts from (backing table, semantic-object consents, explicit Deny wins). Null when the caller has no user SID or the backing
    /// table cannot be resolved (never granted).
    /// </summary>
    public async Task<TableAccessDecision?> DecideModelReadAsync(
        ClaimsPrincipal principal,
        TenantId tenantId,
        DbtSemanticModel model,
        ITableMetadataRepository metadataRepository,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(metadataRepository);
        if (principal.GetUserSid() is not { } userSid || string.IsNullOrWhiteSpace(model.Name))
        {
            return null;
        }

        // The same backing table the query path resolves (SemanticMetricQueryService.ResolveTableMetadataAsync).
        var baseTable = await new SemanticBaseTableResolver(metadataRepository).TryResolveAsync(model, isVisible: null, ct).ConfigureAwait(false);
        if (baseTable is null)
        {
            return null;
        }

        var (decision, _) = await DecideAsync(principal, userSid, tenantId, baseTable, [], [], model.Name, ct).ConfigureAwait(false);
        return decision;
    }

    public async Task<(TableAccessDecision Decision, bool HasMetricConsent)> DecideAsync(
        ClaimsPrincipal principal,
        Sid userSid,
        TenantId tenantId,
        TableMetadata tableMetadata,
        IReadOnlyList<DbtMetric> metrics,
        IReadOnlyList<DbtMetric> inputMetrics,
        string? semanticModelName,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(inputMetrics);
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

    internal static bool MatchesMetricIdentifier(TableIdentifier id, string metricName)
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

    internal static IEnumerable<TableIdentifier> CandidateMetricIdentifiers(TableIdentifier baseTable, string metricName)
    {
        yield return new TableIdentifier(baseTable.Domain, baseTable.Schema, $"metric:{metricName}");
        yield return new TableIdentifier("metric", "default", $"metric:{metricName}");
        yield return new TableIdentifier("metric", "default", metricName);
        yield return new TableIdentifier("default", "metric", metricName);
        yield return new TableIdentifier("default", "default", $"metric:{metricName}");
    }

    internal static bool MatchesSemanticObjectIdentifier(TableIdentifier id, TenantId tenantId, string modelName)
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

    internal static IEnumerable<TableIdentifier> CandidateSemanticObjectIdentifiers(TenantId tenantId, string modelName)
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
}

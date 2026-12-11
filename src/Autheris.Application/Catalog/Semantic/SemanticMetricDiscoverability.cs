namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The one discoverability decision of the semantic metric catalog, shared by every channel that lists or describes metrics
/// (REST <c>GET /api/v1/analytics/metrics</c>, MCP <c>list_metrics</c> and <c>describe_metric</c>): a metric is shown only when every
/// semantic model it is computed from is discoverable for the caller (the decision <c>describe_dataset</c> and the catalog search make).
/// </summary>
public static class SemanticMetricDiscoverability
{
    /// <summary>
    /// The discovery decision on catalog objects for the caller (<c>IDiscoveryService.FilterDiscoverableAsync</c>): the subset of the candidates
    /// the caller may discover.
    /// </summary>
    public delegate ValueTask<IReadOnlySet<TableIdentifier>> DiscoverableFilter(IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct);

    /// <summary>The discovery decision for <paramref name="principal"/> on <paramref name="channel"/>; null (nothing) without discovery or caller.</summary>
    public static DiscoverableFilter? For(IDiscoveryService? discovery, ClaimsPrincipal? principal, CatalogChannel channel)
    {
        if (discovery is null || principal is null)
        {
            return null;
        }

        var caller = new CatalogCaller(principal, SafeTenantId(principal), channel);
        return (candidates, token) => discovery.FilterDiscoverableAsync(candidates, caller, token);
    }

    /// <summary>
    /// The metrics of <paramref name="metrics"/> the caller may see: a manifest administrator sees every metric of the tenant; any other caller
    /// only a metric every semantic model of which (the models the query path computes it from, ratio and derived inputs included) is
    /// discoverable for the caller. No filter, a metric that cannot be planned, and any failure yield nothing (fail closed).
    /// </summary>
    public static async Task<IReadOnlyList<DbtMetric>> FilterAsync(
        IReadOnlyList<DbtMetric> metrics,
        ISemanticCatalogService catalog,
        TenantId catalogTenant,
        ClaimsPrincipal? principal,
        DiscoverableFilter? discoverable,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(metrics);
        ArgumentNullException.ThrowIfNull(catalog);
        if (metrics.Count == 0 || SemanticMetricCatalogProjection.SeesDefinitionDetails(principal))
        {
            return metrics;
        }

        var callerTenant = principal is null ? default : SafeTenantId(principal);
        if (discoverable is null || string.IsNullOrWhiteSpace(callerTenant.Value))
        {
            return [];
        }

        try
        {
            var models = await catalog.ListSemanticModelsAsync(catalogTenant, ct).ConfigureAwait(false);
            if (models.Count == 0)
            {
                return [];
            }

            var catalogMetrics = new Dictionary<string, DbtMetric>(StringComparer.OrdinalIgnoreCase);
            foreach (var m in await catalog.ListMetricsAsync(null, catalogTenant, ct).ConfigureAwait(false))
            {
                catalogMetrics.TryAdd(m.Name, m);
            }

            var modelsByMetric = new List<(DbtMetric Metric, TableIdentifier[] Models)>(metrics.Count);
            var candidates = new HashSet<TableIdentifier>();
            foreach (var metric in metrics)
            {
                if (ModelObjectsOf(metric, models, catalogMetrics, callerTenant) is { Length: > 0 } ids)
                {
                    modelsByMetric.Add((metric, ids));
                    candidates.UnionWith(ids);
                }
            }

            if (candidates.Count == 0)
            {
                return [];
            }

            var visible = await discoverable(candidates, ct).ConfigureAwait(false);
            var result = new List<DbtMetric>(modelsByMetric.Count);
            foreach (var (metric, ids) in modelsByMetric)
            {
                if (Array.TrueForAll(ids, visible.Contains))
                {
                    result.Add(metric);
                }
            }

            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    /// <summary>The catalog objects of the semantic models <paramref name="metric"/> is computed from; empty when it cannot be planned.</summary>
    private static TableIdentifier[] ModelObjectsOf(
        DbtMetric metric,
        IReadOnlyList<DbtSemanticModel> models,
        IReadOnlyDictionary<string, DbtMetric> catalogMetrics,
        TenantId callerTenant)
    {
        try
        {
            var plan = SemanticMetricUnitPlanner.Plan([metric], models, catalogMetrics);
            var ids = new HashSet<TableIdentifier>();
            foreach (var measure in plan.AllRequiredMeasures.Values)
            {
                ids.Add(SemanticVirtualTables.IdentifierFor(callerTenant, measure.Model.Name));
            }

            return [.. ids];
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or KeyNotFoundException)
        {
            return [];
        }
    }

    // An invalid tenant claim resolves to the reserved platform tenant, which owns no semantic model (fail closed).
    private static TenantId SafeTenantId(ClaimsPrincipal principal)
    {
        try
        {
            return principal.GetTenantId();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or Autheris.Domain.Exceptions.GatewaySecurityException)
        {
            return TenantId.Platform;
        }
    }
}

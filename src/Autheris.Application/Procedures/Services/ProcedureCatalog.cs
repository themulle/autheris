namespace Autheris.Application.Procedures.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Visible Active procedures; an evaluation failure omits that procedure and never reaches the caller.</summary>
public sealed class ProcedureCatalog(IProcedureRegistry registry, IProcedureExecutionService execution) : IProcedureCatalog
{
    internal const int MaxParallelVisibilityChecks = 8;

    public Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
        ListVisibleAsync(user, tenantId, query: null, ct);

    public async Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        ProcedureVisibilityQuery? query,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var domainFilter = NormalizeFilter(query?.Domain);
        var nameFilter = NormalizeFilter(query?.Name);
        var modeFilter = query?.Mode;
        var knownTables = query?.KnownTables;
        var restrictToKnownTables = query?.RestrictToKnownTables ?? false;
        var excludeProjectedProductProcedures = query?.ExcludeProjectedProductProcedures ?? false;

        IReadOnlyList<RegisteredProcedure> source = nameFilter is not null
            ? (registry.TryGet(tenantId, nameFilter, out var single) && single is not null ? [single] : [])
            : registry.GetForTenant(tenantId);

        if (source.Count == 0)
        {
            return [];
        }

        var candidates = new List<RegisteredProcedure>(source.Count);
        foreach (var registered in source)
        {
            if (MatchesPreFilter(registered, tenantId, domainFilter, nameFilter, modeFilter, knownTables, restrictToKnownTables, excludeProjectedProductProcedures))
            {
                candidates.Add(registered);
            }
        }

        if (candidates.Count == 0)
        {
            return [];
        }

        if (candidates.Count == 1)
        {
            return await EvaluateVisibilityAsync(candidates[0], user, tenantId, knownTables, ct).ConfigureAwait(false)
                ? [candidates[0]]
                : [];
        }

        var isVisible = new bool[candidates.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, candidates.Count),
            new ParallelOptions { MaxDegreeOfParallelism = MaxParallelVisibilityChecks, CancellationToken = ct },
            async (index, token) =>
            {
                isVisible[index] = await EvaluateVisibilityAsync(candidates[index], user, tenantId, knownTables, token).ConfigureAwait(false);
            }).ConfigureAwait(false);

        var visible = new List<RegisteredProcedure>(candidates.Count);
        for (var i = 0; i < candidates.Count; i++)
        {
            if (isVisible[i])
            {
                visible.Add(candidates[i]);
            }
        }

        return visible;
    }

    public Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
        FindVisibleAsync(name, user, tenantId, query: null, ct);

    public async Task<RegisteredProcedure?> FindVisibleAsync(
        string name,
        ClaimsPrincipal user,
        TenantId tenantId,
        ProcedureVisibilityQuery? query,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var trimmedName = name.Trim();
        var nameFilter = NormalizeFilter(query?.Name);
        if (nameFilter is not null && !string.Equals(trimmedName, nameFilter, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!registry.TryGet(tenantId, trimmedName, out var registered) || registered is null)
        {
            return null;
        }

        var domainFilter = NormalizeFilter(query?.Domain);
        var knownTables = query?.KnownTables;
        var restrictToKnownTables = query?.RestrictToKnownTables ?? false;
        var excludeProjectedProductProcedures = query?.ExcludeProjectedProductProcedures ?? false;

        if (!MatchesPreFilter(registered, tenantId, domainFilter, nameFilter: null, query?.Mode, knownTables, restrictToKnownTables, excludeProjectedProductProcedures))
        {
            return null;
        }

        return await EvaluateVisibilityAsync(registered, user, tenantId, knownTables, ct).ConfigureAwait(false)
            ? registered
            : null;
    }

    /// <summary>
    /// Returns all active read-only registered procedures in stable ordinal name order for global schema generation
    /// (such as GraphQL). Caller visibility and consent remain enforced per request at execution time.
    /// </summary>
    public static IReadOnlyList<RegisteredProcedure> ListActiveReadOnly(IProcedureRegistry? registry)
    {
        if (registry is null)
        {
            return [];
        }

        var result = new List<RegisteredProcedure>();
        foreach (var registered in registry.GetAll())
        {
            if (registered.State == ProcedureState.Active && registered.Definition.Mode == ProcedureMode.Read)
            {
                result.Add(registered);
            }
        }

        result.Sort(static (a, b) => StringComparer.Ordinal.Compare(a.Definition.Name, b.Definition.Name));
        return result;
    }

    private static string? NormalizeFilter(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool MatchesPreFilter(
        RegisteredProcedure registered,
        TenantId tenantId,
        string? domainFilter,
        string? nameFilter,
        ProcedureMode? modeFilter,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables,
        bool restrictToKnownTables,
        bool excludeProjectedProductProcedures)
    {
        if (registered.State != ProcedureState.Active)
        {
            return false;
        }

        if (registered.Definition.TenantId is { } procTenant &&
            !string.Equals(procTenant, tenantId.Value, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (modeFilter is { } mode && registered.Definition.Mode != mode)
        {
            return false;
        }

        if (domainFilter is not null &&
            !string.Equals(registered.Definition.CatalogDomain, domainFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (nameFilter is not null &&
            !string.Equals(registered.Definition.Name, nameFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (knownTables is not null &&
            (restrictToKnownTables || excludeProjectedProductProcedures) &&
            !MatchesKnownTables(registered, tenantId, knownTables, restrictToKnownTables, excludeProjectedProductProcedures))
        {
            return false;
        }

        return true;
    }

    private static bool MatchesKnownTables(
        RegisteredProcedure registered,
        TenantId tenantId,
        IReadOnlyDictionary<TableIdentifier, TableMetadata> knownTables,
        bool restrictToKnownTables,
        bool excludeProjectedProductProcedures)
    {
        var def = registered.Definition;
        if (!string.IsNullOrWhiteSpace(def.ProductSchema))
        {
            if (string.IsNullOrWhiteSpace(tenantId.Value))
            {
                return !restrictToKnownTables;
            }

            var productObjectId = ProductSource.ObjectOf(
                tenantId,
                def.ProductSchema.Trim().ToLowerInvariant(),
                def.Name.ToLowerInvariant());

            if (knownTables.TryGetValue(productObjectId, out var productMeta))
            {
                return !(excludeProjectedProductProcedures && productMeta.Table.ObjectKind == DiscoveryObjectKind.Procedure);
            }

            return !restrictToKnownTables;
        }

        if (!restrictToKnownTables)
        {
            return true;
        }

        var governed = registered.GovernedTables();
        if (governed is null || governed.Count == 0)
        {
            return false;
        }

        foreach (var id in governed)
        {
            if (!knownTables.ContainsKey(id))
            {
                return false;
            }
        }

        return true;
    }

    private async Task<bool> EvaluateVisibilityAsync(
        RegisteredProcedure registered,
        ClaimsPrincipal user,
        TenantId tenantId,
        IReadOnlyDictionary<TableIdentifier, TableMetadata>? knownTables,
        CancellationToken ct)
    {
        try
        {
            return knownTables is { Count: > 0 } && execution is ISnapshotAwareProcedureExecutionService snapshotAware
                ? await snapshotAware.IsVisibleAsync(registered, user, tenantId, knownTables, ct).ConfigureAwait(false)
                : await execution.IsVisibleAsync(registered, user, tenantId, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }
}

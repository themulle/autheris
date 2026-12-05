namespace Autheris.Application.Catalog.External;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class ExternalCatalogReader
{
    private async Task<(IReadOnlyList<TableMetadata> Visible, Dictionary<TableIdentifier, EffectiveProtection> Protections)>
        FilterAppScopeAndContainersAsync(
            ClaimsPrincipal user,
            TenantId tenantId,
            IReadOnlyList<TableMetadata> allTables,
            CancellationToken ct)
    {
        var virtualFiltered = DiscoveryTenantScope.DropForeignVirtualTables(allTables, tenantId);
        var inScope = await FilterInScopeTablesAsync(virtualFiltered, tenantId, ct).ConfigureAwait(false);

        if (_containerVisibility is null)
        {
            return (inScope, new Dictionary<TableIdentifier, EffectiveProtection>());
        }

        if (_protectionProvider is null)
        {
            return ([], new Dictionary<TableIdentifier, EffectiveProtection>());
        }

        var candidateSet = new Dictionary<TableIdentifier, TableMetadata>();
        foreach (var t in inScope)
        {
            candidateSet[t.Identifier] = t;
        }

        // Own-container tables (such as Open DataProducts / SemanticModels owned by tenant) participate cleanly in container visibility.
        foreach (var t in virtualFiltered)
        {
            if (t.Table.IsActive &&
                !candidateSet.ContainsKey(t.Identifier) &&
                !CatalogTenantOwnership.IsOwnedByAnotherTenant(t, tenantId))
            {
                candidateSet[t.Identifier] = t;
            }
        }

        var combined = new List<TableMetadata>(candidateSet.Values);
        var protections = await ResolveProtectionsAsync(tenantId, combined, ct).ConfigureAwait(false);
        var visible = await FilterContainerVisibleTablesAsync(user, tenantId, combined, protections, ct).ConfigureAwait(false);
        return (visible, protections);
    }

    private async Task<bool> IsAppObjectReadableInTenantAsync(
        ClaimsPrincipal user,
        TenantId tenantId,
        TableMetadata table,
        CancellationToken ct)
    {
        if (SemanticVirtualTables.IsInSemanticDomain(table.Identifier) &&
            !SemanticVirtualTables.BelongsToTenant(table, tenantId))
        {
            return false;
        }

        if (CatalogTenantOwnership.IsOwnedByAnotherTenant(table, tenantId))
        {
            return false;
        }

        if (_containerVisibility is not null)
        {
            return await IsAppTableContainerVisibleAsync(user, tenantId, table.Identifier, ct).ConfigureAwait(false);
        }

        return await IsTableInTenantScopeAsync(table, tenantId, ct).ConfigureAwait(false);
    }

    private static ExternalCatalogOriginDto? ToOriginDto(IReadOnlyList<TableIdentifier>? origins) =>
        origins is { Count: > 0 }
            ? new ExternalCatalogOriginDto(origins[0].Domain, origins[0].Schema, origins[0].TableName)
            : null;

    private async Task<ExternalCatalogOriginDto?> ResolveSingleOriginAsync(
        TableMetadata table,
        TenantId tenantId,
        OriginVisibility originVisibility,
        CancellationToken ct)
    {
        var origins = await SemanticOriginResolver.ResolveSingleAsync(
            table, tenantId, originVisibility, _semanticCatalog, _metadataRepository, _productRepository, ct).ConfigureAwait(false);
        return ToOriginDto(origins);
    }

    private Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<TableIdentifier>>> ResolveBatchOriginsAsync(
        IReadOnlyList<TableMetadata> tables,
        TenantId tenantId,
        OriginVisibility originVisibility,
        CancellationToken ct) =>
        SemanticOriginResolver.ResolveBatchAsync(
            tables, tenantId, originVisibility, _semanticCatalog, _metadataRepository, _productRepository, ct);

    private async Task<DiscoverySemanticInfo?> ResolveAppSemanticAsync(
        TableMetadata table,
        TenantId tenantId,
        bool compact,
        CancellationToken ct)
    {
        if (!SemanticVirtualTables.IsVirtualTable(table) &&
            table.Table.ObjectKind is not (DiscoveryObjectKind.SemanticModel or DiscoveryObjectKind.MetricView))
        {
            return null;
        }

        var full = await SemanticDiscoveryEnricher.BuildForTableAsync(
            table, tenantId, _semanticCatalog, _metadataRepository, ct).ConfigureAwait(false);
        if (full is null)
        {
            return null;
        }

        return compact ? SemanticCubeBuilder.ToCompact(full) : full;
    }

    private async Task AttachAppOriginsAndCompactSemanticsAsync(
        List<ExternalCatalogObjectDto> dtos,
        IReadOnlyList<TableMetadata> pageTables,
        TenantId tenantId,
        OriginVisibility originVisibility,
        CancellationToken ct,
        IReadOnlyDictionary<TableIdentifier, IReadOnlyList<TableIdentifier>>? precomputedSemanticOrigins = null)
    {
        if (dtos.Count == 0)
        {
            return;
        }

        var originsByTable = precomputedSemanticOrigins ?? await ResolveBatchOriginsAsync(pageTables, tenantId, originVisibility, ct).ConfigureAwait(false);
        for (var i = 0; i < dtos.Count && i < pageTables.Count; i++)
        {
            var tbl = pageTables[i];
            var origin = originsByTable.TryGetValue(tbl.Identifier, out var list) ? ToOriginDto(list) : null;
            var compactSemantic = await ResolveAppSemanticAsync(tbl, tenantId, compact: true, ct).ConfigureAwait(false);
            if (origin is not null || compactSemantic is not null)
            {
                dtos[i] = dtos[i] with
                {
                    Origin = origin ?? dtos[i].Origin,
                    Semantic = compactSemantic ?? dtos[i].Semantic
                };
            }
        }
    }
}

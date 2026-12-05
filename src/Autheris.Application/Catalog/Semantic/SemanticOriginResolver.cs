namespace Autheris.Application.Catalog.Semantic;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Resolves physical base-table origins for semantic model virtual tables so facets and origin filters group semantic models
/// next to their backing tables while respecting tenant boundaries (fail closed for foreign tenants).
/// </summary>
public static class SemanticOriginResolver
{
    public static async Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<TableIdentifier>>> ResolveBatchAsync(
        IReadOnlyList<TableMetadata> tables,
        TenantId tenantId,
        OriginVisibility originVisibility,
        ISemanticCatalogService? semanticCatalog,
        ITableMetadataRepository? metadataRepository,
        IDataProductRepository? productRepository = null,
        CancellationToken ct = default)
    {
        var result = new Dictionary<TableIdentifier, IReadOnlyList<TableIdentifier>>();
        if (tables.Count == 0 || string.IsNullOrWhiteSpace(tenantId.Value))
        {
            return result;
        }

        List<TableMetadata>? semanticTables = null;
        foreach (var table in tables)
        {
            if ((table.Table.ObjectKind == DiscoveryObjectKind.SemanticModel || SemanticVirtualTables.IsVirtualTable(table)) &&
                SemanticVirtualTables.BelongsToTenant(table, tenantId))
            {
                semanticTables ??= [];
                semanticTables.Add(table);
            }
        }

        if (semanticTables is null)
        {
            return result;
        }

        IReadOnlyList<DbtSemanticModel>? models = semanticCatalog is not null
            ? await semanticCatalog.ListSemanticModelsAsync(tenantId, ct).ConfigureAwait(false)
            : null;
        var modelByName = models?.ToDictionary(static m => m.Name, StringComparer.OrdinalIgnoreCase);
        var resolver = metadataRepository is not null ? new SemanticBaseTableResolver(metadataRepository) : null;

        var raw = new List<(TableIdentifier Id, IReadOnlyList<TableIdentifier> Bases)>(semanticTables.Count);
        var candidates = new HashSet<TableIdentifier>();
        foreach (var table in semanticTables)
        {
            var resolved = await ResolveSingleAsync(
                table, tenantId, modelByName, resolver, productRepository, ct).ConfigureAwait(false);
            if (resolved.Count > 0)
            {
                raw.Add((table.Identifier, resolved));
                candidates.UnionWith(resolved);
            }
        }

        var visible = await originVisibility.FilterVisibleAsync(candidates, ct).ConfigureAwait(false);
        foreach (var (id, bases) in raw)
        {
            var kept = OriginRedaction.Redact(bases, visible);
            if (kept.Count > 0)
            {
                result[id] = kept;
            }
        }

        return result;
    }

    public static async Task<IReadOnlyList<TableIdentifier>> ResolveSingleAsync(
        TableMetadata table,
        TenantId tenantId,
        OriginVisibility originVisibility,
        ISemanticCatalogService? semanticCatalog,
        ITableMetadataRepository? metadataRepository,
        IDataProductRepository? productRepository = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(tenantId.Value) ||
            (table.Table.ObjectKind != DiscoveryObjectKind.SemanticModel && !SemanticVirtualTables.IsVirtualTable(table)) ||
            !SemanticVirtualTables.BelongsToTenant(table, tenantId))
        {
            return [];
        }

        Dictionary<string, DbtSemanticModel>? modelByName = null;
        if (semanticCatalog is not null)
        {
            var model = await semanticCatalog.GetSemanticModelAsync(table.Identifier.TableName, tenantId, ct).ConfigureAwait(false);
            if (model is not null)
            {
                modelByName = new Dictionary<string, DbtSemanticModel>(StringComparer.OrdinalIgnoreCase)
                {
                    [model.Name] = model
                };
            }
        }

        var resolver = metadataRepository is not null ? new SemanticBaseTableResolver(metadataRepository) : null;
        var bases = await ResolveSingleAsync(table, tenantId, modelByName, resolver, productRepository, ct).ConfigureAwait(false);
        var visible = await originVisibility.FilterVisibleAsync(new HashSet<TableIdentifier>(bases), ct).ConfigureAwait(false);
        return OriginRedaction.Redact(bases, visible);
    }

    private static async Task<IReadOnlyList<TableIdentifier>> ResolveSingleAsync(
        TableMetadata table,
        TenantId tenantId,
        IReadOnlyDictionary<string, DbtSemanticModel>? modelByName,
        SemanticBaseTableResolver? resolver,
        IDataProductRepository? productRepository,
        CancellationToken ct)
    {
        var ordered = new List<TableIdentifier>();
        var seen = new HashSet<TableIdentifier>();

        if (productRepository is not null)
        {
            var product = await SemanticModelProductLookup.ResolveAsync(productRepository, tenantId, table, ct).ConfigureAwait(false);
            if (product is not null)
            {
                foreach (var baseObj in product.BaseObjects)
                {
                    if (seen.Add(baseObj))
                    {
                        ordered.Add(baseObj);
                    }
                }
            }
        }

        if (ordered.Count == 0 &&
            modelByName is not null &&
            modelByName.TryGetValue(table.Identifier.TableName, out var model) &&
            resolver is not null)
        {
            var baseMeta = await resolver.TryResolveAsync(
                model,
                isVisible: meta => !CatalogTenantOwnership.IsOwnedByAnotherTenant(meta, tenantId),
                ct: ct).ConfigureAwait(false);
            if (baseMeta is not null && seen.Add(baseMeta.Identifier))
            {
                ordered.Add(baseMeta.Identifier);
            }
        }

        return ordered;
    }

    public static bool MatchesDomainAndSchema(
        TableMetadata table,
        IReadOnlyDictionary<TableIdentifier, IReadOnlyList<TableIdentifier>> originsByTable,
        string? domainFilter,
        string? schemaFilter)
    {
        if (MatchesPair(table.Identifier.Domain, table.Identifier.Schema, domainFilter, schemaFilter))
        {
            return true;
        }

        if (originsByTable.TryGetValue(table.Identifier, out var origins))
        {
            foreach (var origin in origins)
            {
                if (MatchesPair(origin.Domain, origin.Schema, domainFilter, schemaFilter))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool MatchesPair(string domain, string schema, string? domainFilter, string? schemaFilter)
    {
        if (domainFilter is not null && !string.Equals(domain, domainFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (schemaFilter is not null && !string.Equals(schema, schemaFilter, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }
}

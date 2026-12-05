namespace Autheris.Application.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

internal sealed record ResolvedProductOrigin(
    DiscoveryObjectOrigin? Origin,
    IReadOnlyList<DiscoveryObjectOrigin>? Origins,
    IReadOnlyList<string>? ReferencedTables,
    DataProduct? Product,
    (string Domain, string Schema) FacetBucket,
    ProcedureDefinition? Definition = null);

/// <summary>
/// Resolves physical origin metadata and facet buckets for procedure and view data products while
/// short-circuiting immediately when no product-domain objects exist in the input set.
/// </summary>
internal static class ProductOriginResolver
{
    private static readonly IReadOnlyDictionary<TableIdentifier, ResolvedProductOrigin> EmptyMap =
        new Dictionary<TableIdentifier, ResolvedProductOrigin>();

    public static async ValueTask<IReadOnlyDictionary<TableIdentifier, ResolvedProductOrigin>> ResolveBatchAsync(
        IReadOnlyList<TableMetadata> tables,
        TenantId tenant,
        IProcedureRegistry? registry,
        IDataProductRepository? productRepository,
        OriginVisibility originVisibility,
        CancellationToken ct)
    {
        if (tables.Count == 0 || (registry is null && productRepository is null))
        {
            return EmptyMap;
        }

        List<TableMetadata>? productTables = null;
        foreach (var table in tables)
        {
            if (ProductSource.IsProductSource(table.Identifier.Domain))
            {
                (productTables ??= []).Add(table);
            }
        }

        if (productTables is null || productTables.Count == 0)
        {
            return EmptyMap;
        }

        var defsByTable = new Dictionary<TableIdentifier, ProcedureDefinition?>(productTables.Count);
        List<TableMetadata>? tablesNeedingProducts = null;
        foreach (var table in productTables)
        {
            if (table.Table.ObjectKind == DiscoveryObjectKind.Procedure)
            {
                var def = ProcedureProductMetadataResolver.TryResolve(registry, table, tenant);
                defsByTable[table.Identifier] = def;
                if (productRepository is not null && (def is null || string.IsNullOrWhiteSpace(def.DataSource)))
                {
                    (tablesNeedingProducts ??= []).Add(table);
                }
            }
            else if (productRepository is not null)
            {
                (tablesNeedingProducts ??= []).Add(table);
            }
        }

        var productsByTable = await LoadProductsAsync(tablesNeedingProducts, tenant, productRepository, ct).ConfigureAwait(false);

        var resolved = new Dictionary<TableIdentifier, ResolvedProductOrigin>(productTables.Count);
        foreach (var table in productTables)
        {
            productsByTable.TryGetValue(table.Identifier, out var product);
            if (table.Table.ObjectKind == DiscoveryObjectKind.Procedure || product is { Kind: DataProductKind.Procedure })
            {
                defsByTable.TryGetValue(table.Identifier, out var def);
                if (def is null && registry is not null && product is { Kind: DataProductKind.Procedure } &&
                    registry.TryGet(tenant, product.Name, out var registered) && registered is not null &&
                    string.Equals(registered.Definition.ProductSchema, product.Schema, StringComparison.OrdinalIgnoreCase))
                {
                    def = registered.Definition;
                }

                var origin = ProcedureProductMetadataResolver.BuildProcedureOrigin(def, product);
                var bucket = origin is not null
                    ? (origin.Domain, origin.Schema)
                    : (table.Identifier.Domain, table.Identifier.Schema);
                resolved[table.Identifier] = new ResolvedProductOrigin(origin, Origins: null, ReferencedTables: null, product, bucket, def);
            }
            else
            {
                var origins = product is { Kind: DataProductKind.View, BaseObjects.Count: > 0 }
                    ? BuildViewOrigins(product)
                    : [];
                var singleOrigin = origins.Count == 1 ? origins[0] : null;
                var bucket = origins.Count > 0
                    ? (origins[0].Domain, origins[0].Schema)
                    : (table.Identifier.Domain, table.Identifier.Schema);
                resolved[table.Identifier] = new ResolvedProductOrigin(
                    singleOrigin,
                    origins.Count > 0 ? origins : null,
                    ReferencedTables: null,
                    product,
                    bucket);
            }
        }

        var candidates = new HashSet<TableIdentifier>();
        foreach (var r in resolved.Values)
        {
            OriginRedaction.CollectCandidates(r, candidates);
        }

        var visible = await originVisibility.FilterVisibleAsync(candidates, ct).ConfigureAwait(false);
        var redacted = new Dictionary<TableIdentifier, ResolvedProductOrigin>(resolved.Count);
        foreach (var (id, r) in resolved)
        {
            redacted[id] = OriginRedaction.Redact(id, r, visible);
        }

        return redacted;
    }

    public static async ValueTask<ResolvedProductOrigin?> ResolveSingleAsync(
        TableMetadata table,
        TenantId tenant,
        IProcedureRegistry? registry,
        IDataProductRepository? productRepository,
        OriginVisibility originVisibility,
        CancellationToken ct)
    {
        if (!ProductSource.IsProductSource(table.Identifier.Domain) || (registry is null && productRepository is null))
        {
            return null;
        }

        var map = await ResolveBatchAsync([table], tenant, registry, productRepository, originVisibility, ct).ConfigureAwait(false);
        return map.GetValueOrDefault(table.Identifier);
    }

    public static IReadOnlyList<DiscoveryObjectOrigin> BuildViewOrigins(DataProduct product)
    {
        if (product.BaseObjects.Count == 0)
        {
            return [];
        }

        var seen = new HashSet<(string Domain, string Schema, string Name)>(OriginKeyComparer.Instance);
        var origins = new List<DiscoveryObjectOrigin>(product.BaseObjects.Count);
        foreach (var b in product.BaseObjects)
        {
            if (seen.Add((b.Domain, b.Schema, b.TableName)))
            {
                origins.Add(new DiscoveryObjectOrigin(b.Domain, b.Schema, b.TableName));
            }
        }

        return origins;
    }

    public static bool MatchesDomainAndSchema(
        TableMetadata table,
        string? domainFilter,
        string? schemaFilter,
        IReadOnlyDictionary<TableIdentifier, ResolvedProductOrigin>? originsByTable)
    {
        var matchesCanonical =
            (domainFilter is null || string.Equals(table.Identifier.Domain, domainFilter, StringComparison.OrdinalIgnoreCase))
            && (schemaFilter is null || string.Equals(table.Identifier.Schema, schemaFilter, StringComparison.OrdinalIgnoreCase));
        if (matchesCanonical)
        {
            return true;
        }

        if (originsByTable is null || !originsByTable.TryGetValue(table.Identifier, out var resolved))
        {
            return false;
        }

        if (resolved.Origin is { } single && MatchesOrigin(single, domainFilter, schemaFilter))
        {
            return true;
        }

        if (resolved.Origins is { Count: > 0 } multi)
        {
            foreach (var origin in multi)
            {
                if (MatchesOrigin(origin, domainFilter, schemaFilter))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool MatchesOrigin(DiscoveryObjectOrigin origin, string? domainFilter, string? schemaFilter) =>
        (domainFilter is null || string.Equals(origin.Domain, domainFilter, StringComparison.OrdinalIgnoreCase))
        && (schemaFilter is null || string.Equals(origin.Schema, schemaFilter, StringComparison.OrdinalIgnoreCase));

    private static async Task<Dictionary<TableIdentifier, DataProduct>> LoadProductsAsync(
        List<TableMetadata>? tables,
        TenantId tenant,
        IDataProductRepository? productRepository,
        CancellationToken ct)
    {
        var result = new Dictionary<TableIdentifier, DataProduct>();
        if (tables is null || tables.Count == 0 || productRepository is null)
        {
            return result;
        }

        if (tables.Count == 1)
        {
            var single = await LoadSingleProductAsync(productRepository, tenant, tables[0], ct).ConfigureAwait(false);
            if (single is not null && single.Status != DataProductStatus.Retired)
            {
                result[tables[0].Identifier] = single;
            }

            return result;
        }

        var wantedById = new Dictionary<Guid, TableIdentifier>(tables.Count);
        var wantedByKey = new Dictionary<(string Schema, string Name), TableIdentifier>(SchemaNameComparer.Instance);
        foreach (var t in tables)
        {
            if (t.Table.Id != Guid.Empty)
            {
                wantedById[t.Table.Id] = t.Identifier;
            }

            if (ProductSource.TryParse(t.Identifier, tenant, out var schema, out var name))
            {
                wantedByKey[(schema, name)] = t.Identifier;
            }
        }

        string? afterKey = null;
        var anyListed = false;
        const int pageSize = 200;
        const int maxPages = 50;
        for (var pageIndex = 0; pageIndex < maxPages && result.Count < tables.Count; pageIndex++)
        {
            var page = await productRepository.ListProductsAsync(tenant, afterKey, pageSize, ct).ConfigureAwait(false);
            if (page.Count == 0)
            {
                break;
            }

            anyListed = true;
            foreach (var p in page)
            {
                if (p.Status == DataProductStatus.Retired)
                {
                    continue;
                }

                if (wantedById.TryGetValue(p.Id, out var idByGuid))
                {
                    result.TryAdd(idByGuid, p);
                }
                else if (wantedByKey.TryGetValue((p.Schema, p.Name), out var idByKey))
                {
                    result.TryAdd(idByKey, p);
                }
            }

            if (page.Count < pageSize)
            {
                break;
            }

            var last = page[^1];
            afterKey = $"{last.Schema}/{last.Name}";
        }

        if (!anyListed && tables.Count <= 8)
        {
            foreach (var t in tables)
            {
                if (result.ContainsKey(t.Identifier))
                {
                    continue;
                }

                var single = await LoadSingleProductAsync(productRepository, tenant, t, ct).ConfigureAwait(false);
                if (single is not null && single.Status != DataProductStatus.Retired)
                {
                    result[t.Identifier] = single;
                }
            }
        }

        return result;
    }

    private static async Task<DataProduct?> LoadSingleProductAsync(
        IDataProductRepository productRepository,
        TenantId tenant,
        TableMetadata table,
        CancellationToken ct)
    {
        if (table.Table.Id != Guid.Empty)
        {
            var byId = await productRepository.GetProductByIdAsync(tenant, table.Table.Id, ct).ConfigureAwait(false);
            if (byId is not null)
            {
                return byId;
            }
        }

        if (ProductSource.TryParse(table.Identifier, tenant, out var schema, out var name))
        {
            return await productRepository.GetProductAsync(tenant, schema, name, ct).ConfigureAwait(false);
        }

        return null;
    }

    private sealed class OriginKeyComparer : IEqualityComparer<(string Domain, string Schema, string Name)>
    {
        public static readonly OriginKeyComparer Instance = new();

        public bool Equals((string Domain, string Schema, string Name) x, (string Domain, string Schema, string Name) y) =>
            string.Equals(x.Domain, y.Domain, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Schema, y.Schema, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Domain, string Schema, string Name) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Domain),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Schema),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Name));
    }

    private sealed class SchemaNameComparer : IEqualityComparer<(string Schema, string Name)>
    {
        public static readonly SchemaNameComparer Instance = new();

        public bool Equals((string Schema, string Name) x, (string Schema, string Name) y) =>
            string.Equals(x.Schema, y.Schema, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Name, y.Name, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Schema, string Name) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Schema),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Name));
    }
}

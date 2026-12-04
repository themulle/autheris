namespace Autheris.Application.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Resolves the backing <see cref="DataProduct"/> for product catalog entries and tenant-owned semantic model virtual tables.
/// Never resolves a foreign tenant's semantic virtual table (fail closed).
/// </summary>
internal static class SemanticModelProductLookup
{
    public static bool IsProductBackedTable(TableMetadata meta) =>
        string.Equals(meta.Table.SourceName, ProductSource.Name, StringComparison.OrdinalIgnoreCase) ||
        meta.Table.ObjectKind == DiscoveryObjectKind.SemanticModel ||
        SemanticVirtualTables.IsVirtualTable(meta);

    public static async ValueTask<DataProduct?> ResolveAsync(
        IDataProductRepository? products,
        TenantId tenant,
        TableMetadata meta,
        CancellationToken ct = default)
    {
        if (products is null || string.IsNullOrWhiteSpace(tenant.Value) || TenantId.IsReserved(tenant))
        {
            return null;
        }

        if (string.Equals(meta.Table.SourceName, ProductSource.Name, StringComparison.OrdinalIgnoreCase))
        {
            var prod = meta.Table.Id != Guid.Empty
                ? await products.GetProductByIdAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false)
                : null;
            if (prod is not null)
            {
                return prod;
            }

            return ProductSource.TryParse(meta.Identifier, tenant, out var prodSchema, out var prodName)
                ? await products.GetProductAsync(tenant, prodSchema, prodName, ct).ConfigureAwait(false)
                : null;
        }

        if (meta.Table.ObjectKind != DiscoveryObjectKind.SemanticModel &&
            !SemanticVirtualTables.IsVirtualTable(meta))
        {
            return null;
        }

        if (SemanticVirtualTables.IsInSemanticDomain(meta.Identifier) &&
            !SemanticVirtualTables.BelongsToTenant(meta, tenant))
        {
            return null;
        }

        if (meta.Table.Id != Guid.Empty)
        {
            var byId = await products.GetProductByIdAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
            if (byId is { Kind: DataProductKind.SemanticModel })
            {
                return byId;
            }
        }

        var modelName = meta.Identifier.TableName.Trim().ToLowerInvariant();
        var byKey = await products.GetProductAsync(tenant, SemanticVirtualTables.Domain, modelName, ct).ConfigureAwait(false);
        return byKey is { Kind: DataProductKind.SemanticModel } ? byKey : null;
    }
}

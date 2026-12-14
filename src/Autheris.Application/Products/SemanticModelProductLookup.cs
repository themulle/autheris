namespace Autheris.Application.Products;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Resolves the backing <see cref="DataProduct"/> for product catalog entries and semantic model virtual tables
/// of the domain schema. Never resolves a semantic virtual table outside it (fail closed).
/// </summary>
internal static class SemanticModelProductLookup
{
    public static bool IsProductBackedTable(TableMetadata meta) =>
        string.Equals(meta.Table.SourceName, ProductSource.Name, StringComparison.OrdinalIgnoreCase) ||
        meta.Table.ObjectKind == DiscoveryObjectKind.SemanticModel ||
        SemanticVirtualTables.IsVirtualTable(meta);

    public static async ValueTask<DataProduct?> ResolveAsync(
        IDataProductRepository? products,
        TableMetadata meta,
        CancellationToken ct = default)
    {
        if (products is null)
        {
            return null;
        }

        if (string.Equals(meta.Table.SourceName, ProductSource.Name, StringComparison.OrdinalIgnoreCase))
        {
            var prod = meta.Table.Id != Guid.Empty
                ? await products.GetProductByIdAsync(meta.Table.Id, ct).ConfigureAwait(false)
                : null;
            if (prod is not null)
            {
                return prod;
            }

            return ProductSource.TryParse(meta.Identifier, out var prodSchema, out var prodName)
                ? await products.GetProductAsync(prodSchema, prodName, ct).ConfigureAwait(false)
                : null;
        }

        if (meta.Table.ObjectKind != DiscoveryObjectKind.SemanticModel &&
            !SemanticVirtualTables.IsVirtualTable(meta))
        {
            return null;
        }

        if (SemanticVirtualTables.IsInSemanticDomain(meta.Identifier) &&
            !SemanticVirtualTables.BelongsToDomain(meta))
        {
            return null;
        }

        if (meta.Table.Id != Guid.Empty)
        {
            var byId = await products.GetProductByIdAsync(meta.Table.Id, ct).ConfigureAwait(false);
            if (byId is { Kind: DataProductKind.SemanticModel })
            {
                return byId;
            }
        }

        var modelName = meta.Identifier.TableName.Trim().ToLowerInvariant();
        var byKey = await products.GetProductAsync(SemanticVirtualTables.Domain, modelName, ct).ConfigureAwait(false);
        return byKey is { Kind: DataProductKind.SemanticModel } ? byKey : null;
    }
}

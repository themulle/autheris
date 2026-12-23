namespace Autheris.Application.Products;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;

/// <summary>Columns of a catalog object with their PII state, read from the stored catalog only (never from the source).</summary>
public interface IProductCatalogColumns
{
    /// <summary>The columns of the object, or null when the object is unknown.</summary>
    Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default);
}

public sealed class ProductCatalogColumns(ITableMetadataRepository metadata, EffectiveColumnClassificationReader? classifications = null) : IProductCatalogColumns
{
    private readonly ITableMetadataRepository _metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));

    public async Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default)
    {
        var meta = await _metadata.GetTableMetadataAsync(table, ct).ConfigureAwait(false);
        if (meta is null || !meta.Table.IsActive)
        {
            return null;
        }

        // The global and the local classifications decide: a column carrying any classification other than PUBLIC, a hidden column and a
        // column whose classifications cannot be read count as PII. Unclassified columns fall back to the name heuristic.
        var effective = classifications is null
            ? EffectiveColumnClassifications.Merge(meta, null)
            : await classifications.ReadAsync(meta, ct).ConfigureAwait(false);
        var protectedColumns = EffectiveColumnClassifications.ProtectedColumns(
            meta, effective, static c => CatalogPiiDetector.IsPii(c.ColumnName, false));
        return meta.Columns
            .Select(c => new CatalogColumnInfo(c.ColumnName, c.DataType, protectedColumns.Contains(c.ColumnName)))
            .ToList();
    }
}

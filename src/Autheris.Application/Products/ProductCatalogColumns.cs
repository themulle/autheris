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

        // The column policy of the decision point decides: a column carrying any classification other than PUBLIC, a masking rule (also one of a
        // local override) and a hidden column count as PII. Unclassified columns fall back to the name heuristic.
        var policy = classifications is null ? EffectiveColumnPolicy.Of(meta) : await classifications.ReadPolicyAsync(meta, ct).ConfigureAwait(false);
        var catalog = classifications is not null && policy.Classifications.Count > 0
            ? await classifications.ReadCatalogAsync(ct).ConfigureAwait(false)
            : ClassificationAccessResolver.BuiltInCatalog();
        var protectedColumns = EffectiveColumnClassifications.ProtectedColumns(
            policy.ApplyTo(meta), policy.Classifications, static c => CatalogPiiDetector.IsPii(c.ColumnName, false));
        return meta.Columns
            .Select(c => new CatalogColumnInfo(c.ColumnName, c.DataType, protectedColumns.Contains(c.ColumnName)) { Protection = ColumnProtectionFingerprint.Of(policy, catalog, c.ColumnName) })
            .ToList();
    }
}

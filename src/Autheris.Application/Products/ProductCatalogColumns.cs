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
using Autheris.Domain.Model;

/// <summary>Columns of a catalog object with their PII state, read from the stored catalog only (never from the source).</summary>
public interface IProductCatalogColumns
{
    /// <summary>The columns of the object, or null when the object is unknown.</summary>
    Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default);

    /// <summary>The columns of several objects, null for an unknown one. The default reads object by object.</summary>
    async Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<CatalogColumnInfo>?>> GetColumnsBatchAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tables);
        var result = new Dictionary<TableIdentifier, IReadOnlyList<CatalogColumnInfo>?>();
        foreach (var table in tables)
        {
            result[table] = await GetColumnsAsync(table, ct).ConfigureAwait(false);
        }

        return result;
    }
}

public sealed class ProductCatalogColumns(ITableMetadataRepository metadata, EffectiveColumnClassificationReader? classifications = null) : IProductCatalogColumns
{
    private readonly ITableMetadataRepository _metadata = metadata ?? throw new ArgumentNullException(nameof(metadata));

    public async Task<IReadOnlyList<CatalogColumnInfo>?> GetColumnsAsync(TableIdentifier table, CancellationToken ct = default) =>
        (await GetColumnsBatchAsync([table], ct).ConfigureAwait(false))[table];

    /// <summary>One read of the metadata, of the classifications and of the mask overrides, however many objects a product is made of.</summary>
    public async Task<IReadOnlyDictionary<TableIdentifier, IReadOnlyList<CatalogColumnInfo>?>> GetColumnsBatchAsync(IReadOnlyList<TableIdentifier> tables, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tables);
        var found = await _metadata.GetTableMetadataBatchAsync(tables, ct).ConfigureAwait(false);
        var active = found.OfType<TableMetadata>().Where(static m => m.Table.IsActive).ToList();
        IReadOnlyList<EffectiveColumnPolicy> policies = classifications is null || active.Count == 0
            ? [.. active.Select(EffectiveColumnPolicy.Of)]
            : await classifications.ReadPoliciesAsync(active, ct).ConfigureAwait(false);
        var catalog = classifications is not null && policies.Any(static p => p.Classifications.Count > 0)
            ? await classifications.ReadCatalogAsync(ct).ConfigureAwait(false)
            : ClassificationAccessResolver.BuiltInCatalog();
        var result = new Dictionary<TableIdentifier, IReadOnlyList<CatalogColumnInfo>?>();
        for (var i = 0; i < tables.Count; i++)
        {
            result[tables[i]] = found[i] is { Table.IsActive: true } meta ? ColumnsOf(meta, policies[active.IndexOf(meta)], catalog) : null;
        }

        return result;
    }

    private static List<CatalogColumnInfo> ColumnsOf(TableMetadata meta, EffectiveColumnPolicy policy, ClassificationPolicyCatalog catalog)
    {
        // The column policy of the decision point decides: a column carrying any classification other than PUBLIC, a masking rule (also one of a
        // local override) and a hidden column count as PII. Unclassified columns fall back to the name heuristic.
        var protectedColumns = EffectiveColumnClassifications.ProtectedColumns(
            policy.ApplyTo(meta), policy.Classifications, static c => CatalogPiiDetector.IsPii(c.ColumnName, false));
        return meta.Columns
            .Select(c => new CatalogColumnInfo(c.ColumnName, c.DataType, protectedColumns.Contains(c.ColumnName)) { Protection = ColumnProtectionFingerprint.Of(policy, catalog, c.ColumnName) })
            .ToList();
    }
}

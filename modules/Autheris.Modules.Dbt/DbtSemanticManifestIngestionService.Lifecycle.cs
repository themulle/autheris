namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>Base-table resolution, dry-run report and removal of models that left the manifest.</summary>
public sealed partial class DbtSemanticManifestIngestionService
{
    internal const int MaxReportedRemovedModels = 1_000;

    /// <summary>
    /// The base table of every model, resolved with the importer's origin visibility and the dbt database mapping; <c>null</c> without a
    /// catalog. A model missing from the result did not resolve.
    /// </summary>
    private async Task<Dictionary<string, TableMetadata>?> ResolveModelBaseTablesAsync(
        DbtSemanticManifest manifest,
        TenantId tenantId,
        CancellationToken ct)
    {
        if (_tableRepository is null)
        {
            return null;
        }

        var result = new Dictionary<string, TableMetadata>(StringComparer.OrdinalIgnoreCase);
        var isVisible = await BuildOriginVisibilityAsync(tenantId, ct).ConfigureAwait(false);
        var resolver = new SemanticBaseTableResolver(_tableRepository, _databaseMappings);
        foreach (var model in manifest.SemanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name) || result.ContainsKey(model.Name))
            {
                continue;
            }

            if (await resolver.TryResolveAsync(model, isVisible, ct).ConfigureAwait(false) is { } table)
            {
                result[model.Name] = table;
            }
        }

        return result;
    }

    /// <summary>
    /// A model that resolved only through the database mapping stores the resolved catalog identifier as its relation, so every later
    /// resolution (the query paths have no mapping) binds the same table as the import.
    /// </summary>
    private static DbtSemanticManifest PinMappedRelations(DbtSemanticManifest manifest, IReadOnlyDictionary<string, TableMetadata>? resolved)
    {
        if (resolved is not { Count: > 0 })
        {
            return manifest;
        }

        List<DbtSemanticModel>? pinned = null;
        for (int i = 0; i < manifest.SemanticModels.Count; i++)
        {
            var model = manifest.SemanticModels[i];
            if (string.IsNullOrWhiteSpace(model.Name) ||
                !resolved.TryGetValue(model.Name, out var table) ||
                SemanticBaseTableResolver.Candidates(model).Contains(table.Identifier))
            {
                continue;
            }

            pinned ??= [.. manifest.SemanticModels];
            pinned[i] = model with { NodeRelation = table.Identifier.ToString() };
        }

        return pinned is null ? manifest : manifest with { SemanticModels = pinned };
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<TableIdentifier>> ResolveAllModelBaseObjects(
        IReadOnlyDictionary<string, TableMetadata>? resolved)
    {
        var result = new Dictionary<string, IReadOnlyList<TableIdentifier>>(StringComparer.OrdinalIgnoreCase);
        if (resolved is null)
        {
            return result;
        }

        foreach (var (model, table) in resolved)
        {
            result[model] = [table.Identifier];
        }

        return result;
    }

    private static IReadOnlyList<SemanticModelBaseTable> BuildBaseTableReport(
        DbtSemanticManifest manifest,
        IReadOnlyDictionary<string, TableMetadata>? resolved)
    {
        if (resolved is null)
        {
            return [];
        }

        var report = new List<SemanticModelBaseTable>(manifest.SemanticModels.Count);
        foreach (var model in manifest.SemanticModels)
        {
            if (!string.IsNullOrWhiteSpace(model.Name))
            {
                report.Add(new SemanticModelBaseTable(
                    model.Name,
                    resolved.TryGetValue(model.Name, out var table) ? table.Identifier.ToString() : null));
            }
        }

        return report;
    }

    /// <summary>
    /// The importing tenant's active virtual tables whose model is not in <paramref name="manifest"/>, ordered by name. Only the tenant's
    /// own semantic schema is read; another tenant's virtual tables are never candidates.
    /// </summary>
    private async Task<IReadOnlyList<TableMetadata>> FindRemovedModelsAsync(DbtSemanticManifest manifest, TenantId tenantId, CancellationToken ct)
    {
        if (_tableRepository is null)
        {
            return [];
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var model in manifest.SemanticModels)
        {
            if (!string.IsNullOrWhiteSpace(model.Name))
            {
                names.Add(model.Name.Trim());
            }
        }

        // Same paging as the metric-view check of this import: a repository without catalog pages has no virtual tables to remove.
        var removed = new List<TableMetadata>();
        var schema = SemanticVirtualTables.SchemaFor(tenantId);
        string? after = null;
        for (int page = 0; page < CatalogTablePageReader.DefaultMaxPages; page++)
        {
            var catalogPage = await _tableRepository.QueryTablesAsync(
                new CatalogTableQuery(DataSource: SemanticVirtualTables.Domain, Schema: schema, After: after, Limit: CatalogTableQuery.MaxLimit),
                ct).ConfigureAwait(false);
            if (catalogPage?.Items is { Count: > 0 } items)
            {
                foreach (var table in items)
                {
                    if (IsRemovedModelTable(table, tenantId, names))
                    {
                        removed.Add(table);
                    }
                }
            }

            if (catalogPage is null ||
                !catalogPage.HasMore ||
                string.IsNullOrEmpty(catalogPage.NextAfter) ||
                string.Equals(after, catalogPage.NextAfter, StringComparison.Ordinal))
            {
                break;
            }

            after = catalogPage.NextAfter;
        }

        return [.. removed.DistinctBy(static t => t.Identifier).OrderBy(static t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)];
    }

    private static bool IsRemovedModelTable(TableMetadata table, TenantId tenantId, IReadOnlySet<string> manifestModels) =>
        table.Table.IsActive &&
        SemanticVirtualTables.BelongsToTenant(table, tenantId) &&
        !manifestModels.Contains(table.Identifier.TableName);

    /// <summary>
    /// Deactivates the virtual tables of removed models and invalidates their products. Only <c>IsActive</c> and the product status change,
    /// so grants and tags stay and a later import that contains the model again restores it. The catalog upsert bumps the catalog version,
    /// which drops the entries from search and caches.
    /// </summary>
    private async Task DeactivateRemovedModelsAsync(IReadOnlyList<TableMetadata> removed, TenantId tenantId, CancellationToken ct)
    {
        if (_tableRepository is null || removed.Count == 0)
        {
            return;
        }

        var deactivated = new List<TableMetadata>(removed.Count);
        foreach (var candidate in removed)
        {
            var current = await _tableRepository.GetTableMetadataAsync(candidate.Identifier, ct).ConfigureAwait(false);
            if (current is { Table.IsActive: true } && SemanticVirtualTables.BelongsToTenant(current, tenantId))
            {
                deactivated.Add(current with { Table = current.Table with { IsActive = false } });
            }
        }

        if (deactivated.Count > 0)
        {
            await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "dbt-semantic-manifest");
            await _tableRepository.UpsertBatchWithFallbackAsync(deactivated, ct).ConfigureAwait(false);
        }

        var anyProductChanged = false;
        if (_productRepository is not null)
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var table in deactivated)
            {
                var product = await _productRepository.GetProductAsync(
                    tenantId, SemanticVirtualTables.Domain, table.Identifier.TableName.Trim().ToLowerInvariant(), ct).ConfigureAwait(false);
                if (product is { Kind: DataProductKind.SemanticModel, Status: DataProductStatus.Active or DataProductStatus.Stale } && product.Tenant == tenantId)
                {
                    await _productRepository.ReplaceProductAsync(
                        product with { Status = DataProductStatus.Invalid, Version = product.Version + 1, UpdatedAt = now },
                        product.Version,
                        null,
                        ct).ConfigureAwait(false);
                    anyProductChanged = true;
                }
            }
        }

        if (anyProductChanged && _writeInvalidator is not null)
        {
            await _writeInvalidator.InvalidateWideAsync(tenantId, ct: ct).ConfigureAwait(false);
        }

        _logger.LogInformation(
            "Semantic manifest import of tenant {TenantId} deactivated {Count} semantic models that left the manifest.",
            tenantId.Value,
            deactivated.Count);
    }
}

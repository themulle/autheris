namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class DbtSemanticManifestIngestionService
{
    private async Task<IReadOnlyDictionary<string, IReadOnlyList<TableIdentifier>>> ResolveAllModelBaseObjectsAsync(
        DbtSemanticManifest manifest,
        TenantId tenantId,
        CancellationToken ct)
    {
        var result = new Dictionary<string, IReadOnlyList<TableIdentifier>>(StringComparer.OrdinalIgnoreCase);
        if (_tableRepository is null || _productRepository is null)
        {
            return result;
        }

        var isVisible = await BuildOriginVisibilityAsync(tenantId, ct).ConfigureAwait(false);
        var resolver = new SemanticBaseTableResolver(_tableRepository);
        var primaryByModel = new Dictionary<string, TableIdentifier>(StringComparer.OrdinalIgnoreCase);

        foreach (var model in manifest.SemanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name))
            {
                continue;
            }

            if (await resolver.TryResolveAsync(model, isVisible, ct).ConfigureAwait(false) is { } table)
            {
                primaryByModel[model.Name] = table.Identifier;
            }
        }

        foreach (var model in manifest.SemanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name))
            {
                continue;
            }

            var list = new List<TableIdentifier>();
            var seen = new HashSet<TableIdentifier>();
            if (primaryByModel.TryGetValue(model.Name, out var ownBase) && seen.Add(ownBase))
            {
                list.Add(ownBase);
            }

            if (list.Count > 0)
            {
                result[model.Name] = list;
            }
        }

        return result;
    }

    private async Task<Func<TableMetadata, bool>> BuildOriginVisibilityAsync(TenantId tenantId, CancellationToken ct)
    {
        var baseFilter = await BuildVisibilityAsync(tenantId, ct).ConfigureAwait(false);
        return meta =>
        {
            if (CatalogTenantOwnership.IsOwnedByAnotherTenant(meta, tenantId))
            {
                return false;
            }

            if (baseFilter is null || baseFilter(meta))
            {
                return true;
            }

            return !string.IsNullOrWhiteSpace(meta.OwnerTenantId) &&
                   string.Equals(meta.OwnerTenantId, tenantId.Value, StringComparison.OrdinalIgnoreCase);
        };
    }

    private async Task SyncProductsAndUpsertVirtualTablesAsync(
        DbtSemanticManifest manifest,
        TenantId tenantId,
        string? importedBy,
        IReadOnlyDictionary<string, IReadOnlyList<TableIdentifier>> modelBaseObjects,
        CancellationToken ct)
    {
        var syncedProducts = await SyncSemanticModelProductsAsync(
            manifest, tenantId, importedBy, modelBaseObjects, ct).ConfigureAwait(false);

        await UpsertVirtualTablesAsync(manifest.SemanticModels, tenantId, syncedProducts, ct).ConfigureAwait(false);
    }

    private sealed record ModelProductState(Guid? ProductId, bool DiscoveryHidden, bool NewlyOnboarded);

    private async Task<Dictionary<string, ModelProductState>> SyncSemanticModelProductsAsync(
        DbtSemanticManifest manifest,
        TenantId tenantId,
        string? importedBy,
        IReadOnlyDictionary<string, IReadOnlyList<TableIdentifier>> modelBaseObjects,
        CancellationToken ct)
    {
        var modelProductState = new Dictionary<string, ModelProductState>(StringComparer.OrdinalIgnoreCase);
        var now = _timeProvider.GetUtcNow();
        var actorSid = new Sid(string.IsNullOrWhiteSpace(importedBy) ? "dbt-semantic-manifest" : importedBy.Trim());
        bool anyProductChanged = false;

        foreach (var model in manifest.SemanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name))
            {
                continue;
            }

            var parsedMeta = ExtractProductMetadata(model);
            if (parsedMeta.ProductOwner is not { } ownerSid)
            {
                if (_productRepository is not null)
                {
                    var normalizedName = model.Name.Trim().ToLowerInvariant();
                    var existing = await _productRepository.GetProductAsync(
                        tenantId, SemanticVirtualTables.Domain, normalizedName, ct).ConfigureAwait(false);
                    if (existing is { Kind: DataProductKind.SemanticModel } && existing.Status != DataProductStatus.Retired)
                    {
                        var tightened = existing with
                        {
                            OwnerGroupSid = null,
                            Visibility = CatalogVisibilityMode.OnRequest,
                            Version = existing.Version + 1,
                            UpdatedAt = now
                        };
                        await _productRepository.ReplaceProductAsync(tightened, existing.Version, null, ct).ConfigureAwait(false);
                        await SyncOwnerGrantSafeAsync(tenantId, tightened, existing.OwnerGroupSid, null, actorSid, ct).ConfigureAwait(false);
                        anyProductChanged = true;
                    }
                }

                modelProductState[model.Name] = new ModelProductState(null, true, false);
                continue;
            }

            Guid? productId = null;
            bool newlyOnboarded = false;
            if (_productRepository is not null)
            {
                var normalizedName = model.Name.Trim().ToLowerInvariant();
                var virtualId = SemanticVirtualTables.IdentifierFor(tenantId, model.Name);
                var existingTable = _tableRepository is not null
                    ? await _tableRepository.GetTableMetadataAsync(virtualId, ct).ConfigureAwait(false)
                    : null;
                var existingProduct = await _productRepository.GetProductAsync(
                    tenantId, SemanticVirtualTables.Domain, normalizedName, ct).ConfigureAwait(false);

                if (existingProduct is not null && existingProduct.Kind != DataProductKind.SemanticModel)
                {
                    _logger.LogWarning(
                        "Cannot sync semantic model {Model} as data product because an incompatible product of kind {Kind} already exists.",
                        model.Name,
                        existingProduct.Kind);
                    modelProductState[model.Name] = new ModelProductState(null, true, false);
                    continue;
                }

                newlyOnboarded = existingProduct is null;

                productId = existingProduct?.Id
                    ?? (existingTable?.Table.Id is { } tid && tid != Guid.Empty ? tid : Guid.NewGuid());

                var baseObjects = modelBaseObjects.TryGetValue(model.Name, out var resolvedBases)
                    ? resolvedBases
                    : Array.Empty<TableIdentifier>();
                var modelDefinition = SerializeModelDefinition(model, manifest.Metrics);
                var defHash = ProductDefinitions.Hash(modelDefinition);

                var effectiveClass = (existingProduct?.DefaultClass, parsedMeta.DefaultClass) switch
                {
                    (ProtectionClass exCls, ProtectionClass inCls) => ProtectionClassExtensions.Max(exCls, inCls),
                    (ProtectionClass exCls, null) => exCls,
                    (null, ProtectionClass inCls) => inCls,
                    _ => (ProtectionClass?)null
                };

                if (existingProduct is null)
                {
                    var createdProduct = new DataProduct(
                        productId.Value,
                        tenantId,
                        SemanticVirtualTables.Domain,
                        normalizedName,
                        DataProductKind.SemanticModel,
                        modelDefinition,
                        defHash,
                        baseObjects,
                        [],
                        actorSid,
                        ProductCreatorAuthority.DataProductAdmin,
                        DataProductStatus.Active,
                        ManagedBy: null,
                        LoadSettings.Default,
                        ProductLimits.Default,
                        string.IsNullOrWhiteSpace(model.Description) ? null : model.Description,
                        ownerSid,
                        effectiveClass,
                        parsedMeta.Visibility,
                        Version: 1,
                        now,
                        now);

                    var revision = new DataProductVersion(
                        createdProduct.Id, createdProduct.Version, defHash, modelDefinition, actorSid,
                        ProductCreatorAuthority.DataProductAdmin, now);
                    var write = await _productRepository.CreateProductAsync(createdProduct, revision, ct).ConfigureAwait(false);
                    var stored = write.Product ?? createdProduct;
                    productId = stored.Id;
                    anyProductChanged = true;

                    await SyncOwnerGrantSafeAsync(tenantId, stored, null, ownerSid, actorSid, ct).ConfigureAwait(false);
                    await NotifyBaseOwnersAsync(stored, ProductEventTypes.Created, now, ct).ConfigureAwait(false);
                }
                else if (existingProduct.Status != DataProductStatus.Retired)
                {
                    bool defChanged = existingProduct.DefinitionHash != defHash || !SameObjects(existingProduct.BaseObjects, baseObjects);
                    bool metaChanged = existingProduct.OwnerGroupSid != ownerSid ||
                                       existingProduct.Visibility != parsedMeta.Visibility ||
                                       existingProduct.DefaultClass != effectiveClass ||
                                       !string.Equals(existingProduct.Description, string.IsNullOrWhiteSpace(model.Description) ? null : model.Description, StringComparison.Ordinal);

                    if (defChanged || metaChanged)
                    {
                        var updatedProduct = existingProduct with
                        {
                            Definition = modelDefinition,
                            DefinitionHash = defHash,
                            BaseObjects = baseObjects,
                            Description = string.IsNullOrWhiteSpace(model.Description) ? existingProduct.Description : model.Description,
                            OwnerGroupSid = ownerSid,
                            DefaultClass = effectiveClass,
                            Visibility = parsedMeta.Visibility,
                            Version = existingProduct.Version + 1,
                            UpdatedAt = now
                        };

                        var revision = defChanged
                            ? new DataProductVersion(
                                updatedProduct.Id, updatedProduct.Version, defHash, modelDefinition, actorSid,
                                ProductCreatorAuthority.DataProductAdmin, now)
                            : null;
                        var write = await _productRepository.ReplaceProductAsync(updatedProduct, existingProduct.Version, revision, ct).ConfigureAwait(false);
                        var stored = write.Product ?? updatedProduct;
                        productId = stored.Id;
                        anyProductChanged = true;

                        await SyncOwnerGrantSafeAsync(tenantId, stored, existingProduct.OwnerGroupSid, ownerSid, actorSid, ct).ConfigureAwait(false);
                        if (defChanged || existingProduct.OwnerGroupSid != ownerSid)
                        {
                            await NotifyBaseOwnersAsync(stored, ProductEventTypes.Changed, now, ct).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        productId = existingProduct.Id;
                        await SyncOwnerGrantSafeAsync(tenantId, existingProduct, null, ownerSid, actorSid, ct).ConfigureAwait(false);
                    }
                }
            }

            modelProductState[model.Name] = new ModelProductState(productId, parsedMeta.DiscoveryHidden, newlyOnboarded);
        }

        if (anyProductChanged && _writeInvalidator is not null)
        {
            await _writeInvalidator.InvalidateWideAsync(tenantId, ct: ct).ConfigureAwait(false);
        }

        return modelProductState;
    }

    private async Task SyncOwnerGrantSafeAsync(
        TenantId tenant,
        DataProduct product,
        Sid? previousOwner,
        Sid? newOwner,
        Sid actor,
        CancellationToken ct)
    {
        var sync = _ownerGrantSynchronizer ??
                   (_consentRepository is not null
                       ? new OwnerGrantSynchronizer(_consentRepository, _tableRepository, timeProvider: _timeProvider)
                       : null);
        if (sync is null)
        {
            return;
        }

        try
        {
            await sync.SyncProductOwnerChangeAsync(tenant, product, previousOwner, newOwner, actor, ct: ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Owner grant synchronization for semantic model product {Schema}.{Name} failed ({ErrorType}).",
                product.Schema, product.Name, ex.GetType().Name);
        }
    }

    private async Task NotifyBaseOwnersAsync(DataProduct product, string eventType, DateTimeOffset now, CancellationToken ct)
    {
        if (_ownershipRepository is null && _outbox is null)
        {
            return;
        }

        foreach (var baseObject in product.BaseObjects)
        {
            try
            {
                if (_ownershipRepository is not null)
                {
                    _ = await _ownershipRepository.GetAuthorizedApproverSidsForTableAsync(baseObject, now, ct).ConfigureAwait(false);
                }

                if (_outbox is not null)
                {
                    await _outbox.AppendAsync(
                        new ConsentEventWrite(
                            product.Tenant.Value,
                            Guid.NewGuid(),
                            eventType,
                            product.Id.ToString("D"),
                            ProductEventPayloads.Serialize(product, baseObject.ToString(), now),
                            now),
                        transaction: null,
                        ct: ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogWarning("Base owner notification for semantic model product {Schema}.{Name} failed ({ErrorType}).",
                    product.Schema, product.Name, ex.GetType().Name);
            }
        }
    }

    private async Task UpsertVirtualTablesAsync(
        IReadOnlyList<DbtSemanticModel> semanticModels,
        TenantId tenantId,
        IReadOnlyDictionary<string, ModelProductState> modelProductState,
        CancellationToken cancellationToken)
    {
        if (_tableRepository is null)
        {
            return;
        }

        await using var catalogWriteScope = Autheris.Application.Catalog.CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "dbt-semantic-manifest");
        var pendingTables = new List<TableMetadata>();
        foreach (var model in semanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name))
            {
                continue;
            }

            var columns = new List<TableColumn>();
            var primaryKeys = new List<string>();
            var seenCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var entity in model.Entities)
            {
                if (string.IsNullOrWhiteSpace(entity.Name) || !seenCols.Add(entity.Name))
                {
                    continue;
                }

                columns.Add(new TableColumn
                {
                    ColumnName = entity.Name,
                    DataType = "varchar",
                    Description = entity.Role ?? $"Entity ({entity.Type})",
                    DocumentationSource = "dbt"
                });

                if (string.Equals(entity.Type, "primary", StringComparison.OrdinalIgnoreCase))
                {
                    primaryKeys.Add(entity.Name);
                }
            }

            foreach (var dim in model.Dimensions)
            {
                if (string.IsNullOrWhiteSpace(dim.Name) || !seenCols.Add(dim.Name))
                {
                    continue;
                }

                columns.Add(new TableColumn
                {
                    ColumnName = dim.Name,
                    DataType = string.Equals(dim.Type, "time", StringComparison.OrdinalIgnoreCase) ? "timestamp" : "varchar",
                    Description = dim.Description,
                    DocumentationSource = "dbt"
                });
            }

            foreach (var measure in model.Measures)
            {
                if (string.IsNullOrWhiteSpace(measure.Name) || !seenCols.Add(measure.Name))
                {
                    continue;
                }

                columns.Add(new TableColumn
                {
                    ColumnName = measure.Name,
                    DataType = measure.Aggregation.Contains("count", StringComparison.OrdinalIgnoreCase) ? "bigint" : "decimal",
                    Description = measure.Description,
                    DocumentationSource = "dbt"
                });
            }

            if (primaryKeys.Count == 0 && columns.Count > 0)
            {
                primaryKeys.Add(columns[0].ColumnName);
            }

            var productState = modelProductState.TryGetValue(model.Name, out var state)
                ? state
                : new ModelProductState(null, true, false);

            var tableMeta = new TableMetadata
            {
                Identifier = SemanticVirtualTables.IdentifierFor(tenantId, model.Name),
                OwnerTenantId = tenantId.Value,
                Table = new Table
                {
                    Id = productState.ProductId ?? Guid.Empty,
                    SchemaName = SemanticVirtualTables.SchemaFor(tenantId),
                    TableName = model.Name,
                    DisplayName = !string.IsNullOrWhiteSpace(model.Label) ? model.Label : model.Name,
                    Description = model.Description,
                    DocumentationSource = SemanticVirtualTables.SourceMarker,
                    IsActive = true,
                    DiscoveryHidden = productState.DiscoveryHidden,
                    SamplesDisabled = true,
                    ObjectKind = DiscoveryObjectKind.SemanticModel
                },
                Columns = columns,
                PrimaryKeyColumns = primaryKeys
            };

            var existingMeta = await _tableRepository.GetTableMetadataAsync(tableMeta.Identifier, cancellationToken).ConfigureAwait(false);
            if (existingMeta is not null && productState.NewlyOnboarded && !productState.DiscoveryHidden)
            {
                existingMeta = existingMeta with { Table = existingMeta.Table with { DiscoveryHidden = false } };
            }

            pendingTables.Add(CatalogGovernanceRatchet.Merge(tableMeta, existingMeta));
        }

        if (pendingTables.Count > 0)
        {
            await _tableRepository.UpsertBatchWithFallbackAsync(pendingTables, cancellationToken).ConfigureAwait(false);
            if (_tagImport is not null)
            {
                foreach (var tableMeta in pendingTables)
                {
                    await _tagImport.ImportDbtTagsAsync(tableMeta.Identifier, SemanticModelTags, cancellationToken).ConfigureAwait(false);
                }
            }
        }
    }

    private static bool SameObjects(IReadOnlyList<TableIdentifier> a, IReadOnlyList<TableIdentifier> b) =>
        a.Count == b.Count && a.All(b.Contains);

    private static string SerializeModelDefinition(DbtSemanticModel model, IReadOnlyList<DbtMetric> allMetrics)
    {
        var modelMetrics = allMetrics
            .Where(m =>
                string.Equals(m.AggregationParams?.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase) ||
                m.Measures.Any(ms => model.Measures.Any(mm => string.Equals(mm.Name, ms, StringComparison.OrdinalIgnoreCase))))
            .Select(static m => m.Name)
            .OrderBy(static n => n, StringComparer.Ordinal)
            .ToArray();

        return JsonSerializer.Serialize(new
        {
            model = model.Name,
            nodeRelation = model.NodeRelation,
            metrics = modelMetrics
        });
    }
}

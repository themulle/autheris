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
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class DbtSemanticManifestIngestionService
{
    private enum SemanticProductSyncAction
    {
        None = 0,
        Create = 1,
        Replace = 2,
        SyncExistingGrant = 3,
        Tighten = 4,
        KeepExisting = 5,
        DenyKeepHidden = 6
    }

    private sealed record SemanticProductPlan(
        SemanticProductSyncAction Action,
        DataProduct? ExistingProduct,
        DataProduct? NextProduct,
        DataProductVersion? NewRevision,
        Sid? PreviousOwner,
        Sid? NewOwner,
        Sid ActorSid,
        bool NotifyCreated,
        bool NotifyChanged);

    private ProductAuthorityService? ResolveProductAuthority()
    {
        if (_productAuthority is not null)
        {
            return _productAuthority;
        }

        if (_productRepository is null || _ownershipRepository is null)
        {
            return null;
        }

        var capabilities = _capabilities ?? new GovernanceCapabilities(productRepository: _productRepository);
        return new ProductAuthorityService(
            _ownershipRepository,
            _productRepository,
            _timeProvider,
            capabilities,
            _domainRepository,
            _tableRepository);
    }

    private bool IsGovernanceCaller(ProductCaller caller, ProductAuthorityService? authority)
    {
        if (authority is not null)
        {
            return authority.IsGovernanceCaller(caller);
        }

        if (caller.PrincipalContext?.Principal is not { } principal)
        {
            return false;
        }

        var capabilities = _capabilities ?? new GovernanceCapabilities(productRepository: _productRepository);
        return capabilities.IsGovernance(principal);
    }

    private async Task<bool> AreAllBaseObjectsOwnedAsync(ProductCaller caller, IReadOnlyList<TableIdentifier> baseObjects, CancellationToken ct)
    {
        if (_ownershipRepository is null || baseObjects.Count == 0)
        {
            return false;
        }

        var distinct = baseObjects.Distinct().ToList();
        var owned = await _ownershipRepository.GetOwnedOrDelegatedTablesAsync(caller.Sid, distinct, _timeProvider.GetUtcNow(), ct).ConfigureAwait(false);
        return distinct.All(owned.Contains);
    }

    private async Task<bool> CanManageExistingProductAsync(
        ProductAuthorityService? authority,
        ProductCaller caller,
        DataProduct existingProduct,
        IReadOnlyList<TableIdentifier> baseObjects,
        CancellationToken ct)
    {
        if (caller.ViaSyncPath || caller.IsDataProductAdmin || IsGovernanceCaller(caller, authority))
        {
            return true;
        }

        if (authority is not null && await authority.IsProductOwnerAsync(caller, existingProduct, ct).ConfigureAwait(false))
        {
            return true;
        }

        if (authority is null && ProductAuthorityService.IsProductOwner(caller, existingProduct))
        {
            return true;
        }

        return await AreAllBaseObjectsOwnedAsync(caller, baseObjects, ct).ConfigureAwait(false);
    }

    private async Task<ProductAuthorityDecision> AuthorizeProductCreationAsync(
        ProductAuthorityService? authority,
        ProductCaller caller,
        IReadOnlyList<TableIdentifier> baseObjects,
        Sid ownerSid,
        CancellationToken ct)
    {
        // Intended: product creation is authorized through ProductAuthorityService. DbtAdmin alone may not set or change product_owner, so the model stays hidden (OWNER_NOT_AUTHORIZED);
        // a re-import still enforces that the owner differs from the caller (OWNER_MUST_DIFFER).
        if (authority is not null)
        {
            return await authority.AuthorizeCreationAsync(caller, DataProductKind.SemanticModel, baseObjects, ownerSid, ct: ct).ConfigureAwait(false);
        }

        if (baseObjects.Count == 0)
        {
            return ProductAuthorityDecision.Deny(ProductErrorCodes.CreationNotAuthorized);
        }

        if (string.IsNullOrWhiteSpace(ownerSid.Value) || SidEqualsIgnoreCase(ownerSid, caller.Sid))
        {
            return ProductAuthorityDecision.Deny(ProductErrorCodes.OwnerMustDiffer);
        }

        var normalized = ownerSid.Value.Trim();
        if (!SidFormat.IsGroupOrRealmGroupIdentifier(normalized))
        {
            return ProductAuthorityDecision.Deny(ProductErrorCodes.DefinitionInvalid);
        }

        if (caller.ViaSyncPath)
        {
            return ProductAuthorityDecision.Allow(ProductCreatorAuthority.GitSync, new Sid(normalized));
        }

        if (caller.IsDataProductAdmin || IsGovernanceCaller(caller, authority: null))
        {
            return ProductAuthorityDecision.Allow(ProductCreatorAuthority.DataProductAdmin, new Sid(normalized));
        }

        return ProductAuthorityDecision.Deny(ProductErrorCodes.CreationNotAuthorized);
    }

    private ProductAuthorityDecision AuthorizeOwnerAssignment(
        ProductAuthorityService? authority,
        ProductCaller caller,
        DataProduct existingProduct,
        Sid ownerSid)
    {
        if (caller.ViaSyncPath)
        {
            if (string.IsNullOrWhiteSpace(ownerSid.Value) || SidEqualsIgnoreCase(ownerSid, caller.Sid))
            {
                return ProductAuthorityDecision.Deny(ProductErrorCodes.OwnerMustDiffer);
            }

            var normalized = ownerSid.Value.Trim();
            return SidFormat.IsGroupOrRealmGroupIdentifier(normalized)
                ? ProductAuthorityDecision.Allow(ProductCreatorAuthority.GitSync, new Sid(normalized))
                : ProductAuthorityDecision.Deny(ProductErrorCodes.DefinitionInvalid);
        }

        if (authority is not null)
        {
            return authority.AuthorizeOwnerGroupChange(caller, existingProduct, ownerSid);
        }

        if (!caller.IsDataProductAdmin && !IsGovernanceCaller(caller, authority: null))
        {
            return ProductAuthorityDecision.Deny(ProductErrorCodes.CreationNotAuthorized);
        }

        if (string.IsNullOrWhiteSpace(ownerSid.Value) || SidEqualsIgnoreCase(ownerSid, caller.Sid))
        {
            return ProductAuthorityDecision.Deny(ProductErrorCodes.OwnerMustDiffer);
        }

        var trimmed = ownerSid.Value.Trim();
        return SidFormat.IsGroupOrRealmGroupIdentifier(trimmed)
            ? ProductAuthorityDecision.Allow(existingProduct.Authority, new Sid(trimmed))
            : ProductAuthorityDecision.Deny(ProductErrorCodes.DefinitionInvalid);
    }

    private static SemanticImportDiagnostic BuildAuthorityDiagnostic(string modelName, string? errorCode, string actionDescription)
    {
        var code = errorCode switch
        {
            ProductErrorCodes.OwnerMustDiffer => "OWNER_MUST_DIFFER",
            ProductErrorCodes.DefinitionInvalid => "OWNER_MALFORMED",
            _ => "OWNER_NOT_AUTHORIZED"
        };
        var message = code switch
        {
            "OWNER_MUST_DIFFER" => $"Semantic model '{modelName}' product_owner must differ from caller SID; {actionDescription}.",
            "OWNER_MALFORMED" => $"Semantic model '{modelName}' defines an invalid product_owner SID format; {actionDescription}.",
            _ => $"Caller is not authorized to {actionDescription} for semantic model '{modelName}'; kept fail-closed."
        };
        return new SemanticImportDiagnostic(code, message, ModelName: modelName);
    }

    private static bool SidEqualsIgnoreCase(Sid? a, Sid? b) =>
        a is { } left && b is { } right && string.Equals(left.Value.Trim(), right.Value.Trim(), StringComparison.OrdinalIgnoreCase);

    private async Task<(
        IReadOnlyList<SemanticProductPlan> Plans,
        Dictionary<string, ModelProductState> VirtualTableStates,
        List<SemanticImportDiagnostic> Diagnostics)> PlanSemanticModelProductsAsync(
        DbtSemanticManifest manifest,
        ProductCaller caller,
        IReadOnlyDictionary<string, IReadOnlyList<TableIdentifier>> modelBaseObjects,
        IReadOnlySet<string> unresolvedModels,
        CancellationToken ct)
    {
        var plans = new List<SemanticProductPlan>();
        var modelProductState = new Dictionary<string, ModelProductState>(StringComparer.OrdinalIgnoreCase);
        var diagnostics = new List<SemanticImportDiagnostic>();
        var now = _timeProvider.GetUtcNow();
        var actorSid = caller.Sid;
        var authority = ResolveProductAuthority();

        foreach (var model in manifest.SemanticModels)
        {
            if (string.IsNullOrWhiteSpace(model.Name))
            {
                continue;
            }

            var parsedMeta = ExtractProductMetadata(model);
            var unresolved = unresolvedModels.Contains(model.Name);
            if (_productRepository is null)
            {
                modelProductState[model.Name] = new ModelProductState(null, parsedMeta.DiscoveryHidden || unresolved, false);
                continue;
            }

            var normalizedName = model.Name.Trim().ToLowerInvariant();
            var virtualId = SemanticVirtualTables.IdentifierFor(model.Name);
            var existingTable = _tableRepository is not null
                ? await _tableRepository.GetTableMetadataAsync(virtualId, ct).ConfigureAwait(false)
                : null;
            var existingProduct = await _productRepository.GetProductAsync(
                SemanticVirtualTables.Domain, normalizedName, ct).ConfigureAwait(false);

            if (existingProduct is not null && existingProduct.Kind != DataProductKind.SemanticModel)
            {
                _logger.LogWarning(
                    "Cannot sync semantic model {Model} as data product because an incompatible product of kind {Kind} already exists.",
                    model.Name,
                    existingProduct.Kind);
                modelProductState[model.Name] = new ModelProductState(null, true, false);
                continue;
            }

            if (unresolved)
            {
                // Fail closed: a model without a resolved base table stays hidden and its product is left unchanged.
                modelProductState[model.Name] = new ModelProductState(existingProduct?.Id ?? existingTable?.Table.Id, DiscoveryHidden: true, NewlyOnboarded: false);
                continue;
            }

            var baseObjects = modelBaseObjects.TryGetValue(model.Name, out var resolvedBases)
                ? resolvedBases
                : Array.Empty<TableIdentifier>();

            if (parsedMeta.ProductOwner is not { } ownerSid)
            {
                if (existingProduct is not null && existingProduct.Status != DataProductStatus.Retired)
                {
                    if (!await CanManageExistingProductAsync(authority, caller, existingProduct, baseObjects, ct).ConfigureAwait(false))
                    {
                        diagnostics.Add(BuildAuthorityDiagnostic(model.Name, ProductErrorCodes.CreationNotAuthorized, "modify existing semantic model product"));
                        modelProductState[model.Name] = new ModelProductState(existingProduct.Id, existingTable?.Table.DiscoveryHidden ?? true, false);
                        continue;
                    }

                    var tightened = existingProduct with
                    {
                        OwnerGroupSid = null,
                        Visibility = CatalogVisibilityMode.OnRequest,
                        Version = existingProduct.Version + 1,
                        UpdatedAt = now
                    };
                    plans.Add(new SemanticProductPlan(
                        SemanticProductSyncAction.Tighten,
                        existingProduct,
                        tightened,
                        NewRevision: null,
                        PreviousOwner: existingProduct.OwnerGroupSid,
                        NewOwner: null,
                        ActorSid: actorSid,
                        NotifyCreated: false,
                        NotifyChanged: false));
                }

                modelProductState[model.Name] = new ModelProductState(null, true, false);
                continue;
            }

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
                var decision = await AuthorizeProductCreationAsync(authority, caller, baseObjects, ownerSid, ct: ct).ConfigureAwait(false);
                if (!decision.Allowed)
                {
                    diagnostics.Add(BuildAuthorityDiagnostic(model.Name, decision.ErrorCode, "create semantic model product or assign product_owner"));
                    modelProductState[model.Name] = new ModelProductState(existingTable?.Table.Id, DiscoveryHidden: true, NewlyOnboarded: false);
                    continue;
                }

                var productId = existingTable?.Table.Id is { } tid && tid != Guid.Empty ? tid : Guid.NewGuid();
                var effectiveOwnerSid = decision.OwnerGroupSid ?? ownerSid;
                var creatorAuthority = decision.Authority ?? ProductCreatorAuthority.DataProductAdmin;

                var createdProduct = new DataProduct(
                    productId,
                    SemanticVirtualTables.Domain,
                    normalizedName,
                    DataProductKind.SemanticModel,
                    modelDefinition,
                    defHash,
                    baseObjects,
                    [],
                    actorSid,
                    creatorAuthority,
                    DataProductStatus.Active,
                    ManagedBy: null,
                    LoadSettings.Default,
                    ProductLimits.Default,
                    string.IsNullOrWhiteSpace(model.Description) ? null : model.Description,
                    effectiveOwnerSid,
                    effectiveClass,
                    parsedMeta.Visibility,
                    Version: 1,
                    now,
                    now);

                var revision = new DataProductVersion(
                    createdProduct.Id, createdProduct.Version, defHash, modelDefinition, actorSid,
                    creatorAuthority, now);

                plans.Add(new SemanticProductPlan(
                    SemanticProductSyncAction.Create,
                    ExistingProduct: null,
                    NextProduct: createdProduct,
                    NewRevision: revision,
                    PreviousOwner: null,
                    NewOwner: effectiveOwnerSid,
                    ActorSid: actorSid,
                    NotifyCreated: true,
                    NotifyChanged: false));
                modelProductState[model.Name] = new ModelProductState(productId, parsedMeta.DiscoveryHidden, NewlyOnboarded: true);
                continue;
            }

            if (existingProduct.Status == DataProductStatus.Retired)
            {
                modelProductState[model.Name] = new ModelProductState(existingProduct.Id, parsedMeta.DiscoveryHidden, NewlyOnboarded: false);
                continue;
            }

            if (SidEqualsIgnoreCase(ownerSid, actorSid))
            {
                diagnostics.Add(BuildAuthorityDiagnostic(model.Name, ProductErrorCodes.OwnerMustDiffer, "re-import with caller SID as product_owner"));
                modelProductState[model.Name] = new ModelProductState(existingProduct.Id, existingTable?.Table.DiscoveryHidden ?? true, false);
                continue;
            }

            Sid approvedOwnerSid = ownerSid;
            var ownerChanged = !SidEqualsIgnoreCase(existingProduct.OwnerGroupSid, ownerSid);
            if (ownerChanged)
            {
                var ownerDecision = AuthorizeOwnerAssignment(authority, caller, existingProduct, ownerSid);
                if (!ownerDecision.Allowed)
                {
                    diagnostics.Add(BuildAuthorityDiagnostic(model.Name, ownerDecision.ErrorCode, "reassign product_owner on semantic model product"));
                    modelProductState[model.Name] = new ModelProductState(existingProduct.Id, existingTable?.Table.DiscoveryHidden ?? true, false);
                    continue;
                }

                approvedOwnerSid = ownerDecision.OwnerGroupSid ?? ownerSid;
            }
            else if (!await CanManageExistingProductAsync(authority, caller, existingProduct, baseObjects, ct).ConfigureAwait(false))
            {
                diagnostics.Add(BuildAuthorityDiagnostic(model.Name, ProductErrorCodes.CreationNotAuthorized, "update semantic model product"));
                modelProductState[model.Name] = new ModelProductState(existingProduct.Id, existingTable?.Table.DiscoveryHidden ?? true, false);
                continue;
            }

            bool defChanged = existingProduct.DefinitionHash != defHash || !SameObjects(existingProduct.BaseObjects, baseObjects);
            // A product the import invalidated when its model left the manifest becomes active again once the model is back.
            bool revived = existingProduct.Status == DataProductStatus.Invalid;
            bool metaChanged = ownerChanged || revived ||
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
                    OwnerGroupSid = approvedOwnerSid,
                    DefaultClass = effectiveClass,
                    Visibility = parsedMeta.Visibility,
                    Status = revived ? DataProductStatus.Active : existingProduct.Status,
                    Version = existingProduct.Version + 1,
                    UpdatedAt = now
                };

                var revisionAuthority = caller.ViaSyncPath ? ProductCreatorAuthority.GitSync : existingProduct.Authority;
                var revision = defChanged
                    ? new DataProductVersion(
                        updatedProduct.Id, updatedProduct.Version, defHash, modelDefinition, actorSid,
                        revisionAuthority, now)
                    : null;

                plans.Add(new SemanticProductPlan(
                    SemanticProductSyncAction.Replace,
                    existingProduct,
                    updatedProduct,
                    revision,
                    PreviousOwner: existingProduct.OwnerGroupSid,
                    NewOwner: approvedOwnerSid,
                    ActorSid: actorSid,
                    NotifyCreated: false,
                    NotifyChanged: defChanged || ownerChanged));
            }
            else
            {
                plans.Add(new SemanticProductPlan(
                    SemanticProductSyncAction.SyncExistingGrant,
                    existingProduct,
                    NextProduct: existingProduct,
                    NewRevision: null,
                    PreviousOwner: null,
                    NewOwner: approvedOwnerSid,
                    ActorSid: actorSid,
                    NotifyCreated: false,
                    NotifyChanged: false));
            }

            modelProductState[model.Name] = new ModelProductState(existingProduct.Id, parsedMeta.DiscoveryHidden, NewlyOnboarded: false, Reactivate: revived);
        }

        return (plans, modelProductState, diagnostics);
    }

    private async Task SyncProductsAndUpsertVirtualTablesAsync(
        DbtSemanticManifest manifest,
        IReadOnlyList<SemanticProductPlan> plans,
        Dictionary<string, ModelProductState> modelProductState,
        CancellationToken ct)
    {
        await ApplyProductPlansAsync(manifest, plans, modelProductState, ct).ConfigureAwait(false);
        await UpsertVirtualTablesAsync(manifest.SemanticModels, modelProductState, ct).ConfigureAwait(false);
    }

    /// <param name="Reactivate">The model is back after the import deactivated it (its product was invalidated by that import).</param>
    private sealed record ModelProductState(Guid? ProductId, bool DiscoveryHidden, bool NewlyOnboarded, bool Reactivate = false);

    private async Task ApplyProductPlansAsync(
        DbtSemanticManifest manifest,
        IReadOnlyList<SemanticProductPlan> plans,
        Dictionary<string, ModelProductState> modelProductState,
        CancellationToken ct)
    {
        if (_productRepository is null || plans.Count == 0)
        {
            return;
        }

        var now = _timeProvider.GetUtcNow();
        bool anyProductChanged = false;

        foreach (var plan in plans)
        {
            switch (plan.Action)
            {
                case SemanticProductSyncAction.Tighten when plan.ExistingProduct is not null && plan.NextProduct is not null:
                {
                    await _productRepository.ReplaceProductAsync(plan.NextProduct, plan.ExistingProduct.Version, null, ct).ConfigureAwait(false);
                    await SyncOwnerGrantSafeAsync(plan.NextProduct, plan.PreviousOwner, null, plan.ActorSid, ct).ConfigureAwait(false);
                    anyProductChanged = true;
                    break;
                }
                case SemanticProductSyncAction.Create when plan.NextProduct is not null && plan.NewRevision is not null:
                {
                    var write = await _productRepository.CreateProductAsync(plan.NextProduct, plan.NewRevision, ct).ConfigureAwait(false);
                    var stored = write.Product ?? plan.NextProduct;
                    anyProductChanged = true;

                    foreach (var model in manifest.SemanticModels)
                    {
                        if (!string.IsNullOrWhiteSpace(model.Name) &&
                            string.Equals(model.Name.Trim().ToLowerInvariant(), stored.Name, StringComparison.OrdinalIgnoreCase) &&
                            modelProductState.TryGetValue(model.Name, out var st))
                        {
                            modelProductState[model.Name] = st with { ProductId = stored.Id };
                        }
                    }

                    await SyncOwnerGrantSafeAsync(stored, null, plan.NewOwner, plan.ActorSid, ct).ConfigureAwait(false);
                    await NotifyBaseOwnersAsync(stored, ProductEventTypes.Created, now, ct).ConfigureAwait(false);
                    break;
                }
                case SemanticProductSyncAction.Replace when plan.ExistingProduct is not null && plan.NextProduct is not null:
                {
                    var write = await _productRepository.ReplaceProductAsync(plan.NextProduct, plan.ExistingProduct.Version, plan.NewRevision, ct).ConfigureAwait(false);
                    var stored = write.Product ?? plan.NextProduct;
                    anyProductChanged = true;

                    await SyncOwnerGrantSafeAsync(stored, plan.PreviousOwner, plan.NewOwner, plan.ActorSid, ct).ConfigureAwait(false);
                    if (plan.NotifyChanged)
                    {
                        await NotifyBaseOwnersAsync(stored, ProductEventTypes.Changed, now, ct).ConfigureAwait(false);
                    }

                    break;
                }
                case SemanticProductSyncAction.SyncExistingGrant when plan.ExistingProduct is not null:
                {
                    await SyncOwnerGrantSafeAsync(plan.ExistingProduct, null, plan.NewOwner, plan.ActorSid, ct).ConfigureAwait(false);
                    break;
                }
            }
        }

        if (anyProductChanged && _writeInvalidator is not null)
        {
            await _writeInvalidator.InvalidateWideAsync(ct: ct).ConfigureAwait(false);
        }
    }

    private async Task SyncOwnerGrantSafeAsync(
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
            await sync.SyncProductOwnerChangeAsync(product, previousOwner, newOwner, actor, ct: ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Owner grant synchronization for semantic model product {Schema}.{Name} failed ({ErrorType}).",
                product.Schema, product.Name, ex.GetType().Name);
        }
    }

    private async Task NotifyBaseOwnersAsync(DataProduct product, string eventType, DateTimeOffset now, CancellationToken ct)
    {
        if (_outbox is null)
        {
            return;
        }

        foreach (var baseObject in product.BaseObjects)
        {
            try
            {
                await _outbox.AppendAsync(
                    new ConsentEventWrite(
                        Guid.NewGuid(),
                        eventType,
                        product.Id.ToString("D"),
                        ProductEventPayloads.Serialize(product, baseObject.ToString(), now),
                        now),
                    transaction: null,
                    ct: ct).ConfigureAwait(false);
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
                Identifier = SemanticVirtualTables.IdentifierFor(model.Name),
                Table = new Table
                {
                    Id = productState.ProductId ?? Guid.Empty,
                    SchemaName = SemanticVirtualTables.SchemaFor(),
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

            // The upsert merges with the stored state in its transaction. Only a model that is back after this import deactivated it lifts
            // the deactivation (an entry deactivated by anyone else stays inactive), and a newly onboarded visible model becomes visible.
            var intent = productState.Reactivate ? DbtCatalogWriteIntents.SemanticImport : CatalogWriteIntent.Preserve;
            pendingTables.Add(tableMeta with
            {
                WriteIntent = productState.NewlyOnboarded && !productState.DiscoveryHidden ? intent with { IncomingOwnsDiscoveryVisibility = true } : intent
            });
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
            .Where(m => IsMetricOf(m, model))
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

    private static bool IsMetricOf(DbtMetric metric, DbtSemanticModel model) =>
        string.Equals(metric.AggregationParams?.SemanticModel, model.Name, StringComparison.OrdinalIgnoreCase) ||
        metric.Measures.Any(name => model.Measures.Any(measure => string.Equals(measure.Name, name, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// A model whose product change was refused keeps its stored definition and the stored metrics over its measures: the grants on the model
    /// and its metrics were given for the base table of that definition. A refused model that was never stored has no product and stays hidden.
    /// </summary>
    private async Task<DbtSemanticManifest> WithStoredDefinitionsAsync(
        DbtSemanticManifest manifest, IReadOnlyList<SemanticImportDiagnostic> refusals, CancellationToken ct)
    {
        if (refusals.Count == 0 || _metricImport is not ISemanticCatalogService catalog)
        {
            return manifest;
        }

        var refused = refusals.Select(static r => r.ModelName).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var kept = (await catalog.ListSemanticModelsAsync(ct).ConfigureAwait(false)).Where(m => refused.Contains(m.Name)).ToDictionary(static m => m.Name, StringComparer.OrdinalIgnoreCase);
        if (kept.Count == 0)
        {
            return manifest;
        }

        var replaced = manifest.SemanticModels.Where(m => kept.ContainsKey(m.Name)).Concat(kept.Values).ToList();
        var keptMetrics = (await catalog.ListMetricsAsync(modelOrDataset: null, ct).ConfigureAwait(false)).Where(metric => kept.Values.Any(model => IsMetricOf(metric, model))).ToList();
        var keptNames = keptMetrics.Select(static m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return manifest with
        {
            SemanticModels = [.. manifest.SemanticModels.Select(m => kept.GetValueOrDefault(m.Name, m))],
            Metrics = [.. manifest.Metrics.Where(metric => !keptNames.Contains(metric.Name) && !replaced.Any(model => IsMetricOf(metric, model))), .. keptMetrics],
        };
    }
}

namespace Autheris.Application.Products;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Sql;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>The definition hash that ties a load to one immutable revision.</summary>
/// <summary>A compensating rollback of a product write did not complete; the message never carries product data.</summary>
public sealed class ProductCompensationFailedException : Exception
{
    public ProductCompensationFailedException()
        : base("The compensating rollback of a data product did not complete.")
    {
    }
}

public static class ProductDefinitions
{
    public static string Hash(string definition)
    {
        ArgumentNullException.ThrowIfNull(definition);
        var normalized = definition.Trim().ReplaceLineEndings("\n");
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));
    }
}

public sealed partial class DataProductService
{
    private const int MaxDescriptionLength = 1000;
    private const int MaxDefinitionLength = 100_000;
    private const int MaxBaseObjects = 64;

    /// <summary>
    /// Persists the catalog object of the product; a failure fails the operation (no product the catalog cannot decide). The write is
    /// idempotent, so the same request repeated converges, and until then the decision point denies the product object (fail closed).
    /// </summary>
    private Task PersistCatalogAsync(DataProduct product, CancellationToken ct) =>
        PersistCatalogAsync(product, procedure: null, ct);

    private async Task PersistCatalogAsync(DataProduct product, ProcedureDefinition? procedure, CancellationToken ct)
    {
        if (_catalogStore is null)
        {
            return;
        }

        try
        {
            await _catalogStore.PersistAsync(product, loadedAt: null, procedure, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger?.LogError("The catalog object of a data product could not be persisted ({ExceptionType}).", ex.GetType().Name);
            throw new ProductException(ProductFailure.Conflict, ProductErrorCodes.CatalogPersistFailed);
        }
    }

    private async Task CompensatePutFailureAsync(
        DataProduct? existing,
        DataProduct stored,
        bool definitionChanged,
        bool catalogPersisted,
        ProcedureDefinition? procedure)
    {
        try
        {
            if (existing is null)
            {
                await _products.DeleteCreatedProductAsync(stored.Id, stored.Version, CancellationToken.None).ConfigureAwait(false);
                if (catalogPersisted && _catalogStore is not null)
                {
                    await _catalogStore.PersistAsync(stored with { Status = DataProductStatus.Retired }, null, procedure, CancellationToken.None).ConfigureAwait(false);
                }
            }
            else
            {
                await _products.RevertReplacedProductAsync(
                    existing,
                    stored.Version,
                    definitionChanged ? stored.Version : null,
                    CancellationToken.None).ConfigureAwait(false);
                if (catalogPersisted && _catalogStore is not null)
                {
                    await _catalogStore.PersistAsync(existing, null, procedure: null, CancellationToken.None).ConfigureAwait(false);
                }
            }
        }
        catch (Exception ex)
        {
            _logger?.LogWarning("Compensating rollback for a failed data product write did not complete ({ExceptionType}).", ex.GetType().Name);
        }

        await InvalidateAfterCompensationAsync().ConfigureAwait(false);
    }

    internal async Task RollbackCreatedAsync(DataProduct created, int currentVersion, Sid actorSid, ProcedureDefinition? procedure = null)
    {
        try
        {
            if (_ownerGrants is not null && created.OwnerGroupSid is { } initialOwner)
            {
                await _ownerGrants.SyncProductOwnerChangeAsync(
created, previousOwner: initialOwner, newOwner: null, actorSid, Autheris.Application.Governance.Grants.OwnerGrantSynchronizer.ProductRetiredReason, CancellationToken.None).ConfigureAwait(false);
            }

            await _products.DeleteCreatedProductAsync(created.Id, currentVersion, CancellationToken.None).ConfigureAwait(false);
            if (_catalogStore is not null)
            {
                await _catalogStore.PersistAsync(created with { Status = DataProductStatus.Retired }, null, procedure, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogWarning("Compensating rollback for a created data product did not complete ({ExceptionType}).", ex.GetType().Name);
        }

        await InvalidateAfterCompensationAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Reverts the product, then the catalog object, then the owner grants. When <paramref name="revokeOwnerGrantOf"/> is set the
    /// grant of that (new) owner is revoked and the previous owner's grant ensured. The cache invalidation always runs, also after a
    /// failed revert. Returns whether every step completed.
    /// </summary>
    internal async Task<bool> RollbackReplacedAsync(
        DataProduct previous,
        int currentVersion,
        int? removeVersion,
        Sid actorSid,
        ProcedureDefinition? previousProcedure = null,
        bool restoreOwnerGrant = false,
        Sid? revokeOwnerGrantOf = null)
    {
        var completed = false;
        try
        {
            await _products.RevertReplacedProductAsync(previous, currentVersion, removeVersion, CancellationToken.None).ConfigureAwait(false);
            if (_catalogStore is not null)
            {
                await _catalogStore.PersistAsync(previous, null, previousProcedure, CancellationToken.None).ConfigureAwait(false);
            }

            if (_ownerGrants is not null)
            {
                if (revokeOwnerGrantOf is { } staleOwner)
                {
                    await _ownerGrants.SyncProductOwnerChangeAsync(
previous, previousOwner: staleOwner, newOwner: previous.OwnerGroupSid, actorSid, ct: CancellationToken.None).ConfigureAwait(false);
                }
                else if (restoreOwnerGrant && previous.OwnerGroupSid is { } owner)
                {
                    await _ownerGrants.SyncProductOwnerChangeAsync(
previous, previousOwner: null, newOwner: owner, actorSid, ct: CancellationToken.None).ConfigureAwait(false);
                }
            }

            completed = true;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning("Compensating rollback for a replaced data product did not complete ({ExceptionType}).", ex.GetType().Name);
        }

        await InvalidateAfterCompensationAsync().ConfigureAwait(false);
        return completed;
    }

    /// <summary>
    /// Rollback entry point for compensation chains that count thrown failures: an incomplete rollback throws
    /// <see cref="ProductCompensationFailedException"/> and, when owner grants were involved, is reported like a failed owner change.
    /// </summary>
    internal async Task RollbackReplacedOrThrowAsync(
        DataProduct previous,
        int currentVersion,
        int? removeVersion,
        Sid actorSid,
        ProcedureDefinition? previousProcedure = null,
        bool restoreOwnerGrant = false,
        DataProduct? current = null)
    {
        if (await RollbackReplacedAsync(previous, currentVersion, removeVersion, actorSid, previousProcedure, restoreOwnerGrant).ConfigureAwait(false))
        {
            return;
        }

        var failure = new ProductCompensationFailedException();
        if (restoreOwnerGrant)
        {
            await ReportOwnerGrantReconciliationFailedAsync(previous, current ?? previous, actorSid, failure).ConfigureAwait(false);
        }

        throw failure;
    }

    /// <summary>
    /// Retry of a retire on an already retired product: authorized callers converge the owner grants to the stored state
    /// (revoke-only) and invalidate the decision caches when anything was revoked. Unauthorized callers cause no side effect.
    /// </summary>
    private async Task ReconcileRetiredProductGrantsAsync(ProductCaller caller, DataProduct product, CancellationToken ct)
    {
        if (_ownerGrants is null)
        {
            return;
        }

        var isOwner = await _authority.IsProductOwnerAsync(caller, product, ct).ConfigureAwait(false);
        if (product.ManagedBy is not null && !caller.ViaSyncPath && !isOwner)
        {
            return;
        }

        if (!isOwner && !await HasDefinitionAuthorityAsync(caller, product, ct).ConfigureAwait(false))
        {
            return;
        }

        var progress = new OwnerGrantReconcileProgress();
        try
        {
            await _ownerGrants.ReconcileProductOwnerGrantsAsync(product, caller.Sid, progress, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            await ReportOwnerGrantReconciliationFailedAsync(product, product, caller.Sid, ex).ConfigureAwait(false);
            throw;
        }
        finally
        {
            if (progress.Revoked > 0)
            {
                await _writeInvalidator.InvalidateWideAsync(ct: ct).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Compensation for a failed retire or owner change after the product was replaced; reports a retained grant when the rollback fails too.</summary>
    private async Task CompensateOwnerChangeAsync(
        DataProduct previous,
        DataProduct current,
        Sid actorSid,
        bool grantSyncAttempted,
        bool ownerChanged,
        Exception forwardFailure)
    {
        var restored = await RollbackReplacedAsync(
            previous,
            current.Version,
            removeVersion: null,
            actorSid,
            previousProcedure: null,
            restoreOwnerGrant: true,
            revokeOwnerGrantOf: ownerChanged ? current.OwnerGroupSid : null).ConfigureAwait(false);
        if (!restored && grantSyncAttempted)
        {
            await ReportOwnerGrantReconciliationFailedAsync(previous, current, actorSid, forwardFailure).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Forward grant sync and rollback both failed: a retired product or replaced owner may keep an active owner grant. Logged
    /// critically and audited; this method never throws.
    /// </summary>
    private async Task ReportOwnerGrantReconciliationFailedAsync(DataProduct previous, DataProduct current, Sid actorSid, Exception forwardFailure)
    {
        try
        {
            _logger?.LogCritical(
                "Owner grant reconciliation failed after a data product rollback failure (product {ProductId}, previous owner {PreviousOwner}, current owner {CurrentOwner}, status {Status}, {ExceptionType}).",
                previous.Id,
                previous.OwnerGroupSid?.Value,
                current.OwnerGroupSid?.Value,
                current.Status,
                forwardFailure.GetType().Name);
        }
        catch (Exception)
        {
            // Logging must never mask the original failure.
        }

        try
        {
            await _audit.RecordBestEffortAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.ProductOwnerGrantReconciliationFailed,
                ActorSid = actorSid,
                TargetTable = $"products.{previous.Schema}.{previous.Name}",
                Decision = "ERROR",
                DetailsJson = JsonSerializer.Serialize(new
                {
                    productId = previous.Id,
                    previousOwnerGroupSid = previous.OwnerGroupSid?.Value,
                    currentOwnerGroupSid = current.OwnerGroupSid?.Value,
                    status = current.Status.ToString(),
                    exceptionType = forwardFailure.GetType().Name
                }),
                OccurredAt = _time.GetUtcNow()
            }, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            try
            {
                _logger?.LogError("The owner grant reconciliation failure of a data product could not be audited ({ExceptionType}).", ex.GetType().Name);
            }
            catch (Exception)
            {
                // Nothing left to report; the critical log above already carries the identifiers.
            }
        }
    }

    private async Task InvalidateAfterCompensationAsync()
    {
        try
        {
            await _writeInvalidator.InvalidateWideAsync(ct: CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning("Cache invalidation after a data product compensation failed ({ExceptionType}).", ex.GetType().Name);
        }
    }

    [GeneratedRegex(@"\A[a-z][a-z0-9_]{0,62}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex NameRegex();

    private sealed record ProductAnalysis(
        IReadOnlyList<TableIdentifier> BaseObjects,
        IReadOnlyList<ProductOutputColumn> Columns,
        Func<ColumnLineage, bool> IsPii);

    internal static string Normalize(string value) => (value ?? string.Empty).Trim().ToLowerInvariant();

    private static bool ValidName(string value) => NameRegex().IsMatch(value);

    // The schema is the first part of the catalog identity (schema__name): it never holds the separator and never ends with an underscore.
    private static bool ValidSchema(string value) =>
        NameRegex().IsMatch(value) && !value.Contains(ProductSource.Separator, StringComparison.Ordinal) && !value.EndsWith('_', StringComparison.Ordinal);

    private static ProductException Invalid() => new(ProductFailure.Invalid, ProductErrorCodes.DefinitionInvalid);

    private static bool CanView(ProductCaller caller, DataProduct product) =>
        (caller.CanReadAll || ProductAuthorityService.IsProductOwner(caller, product) ||
         string.Equals(caller.Sid.Value, product.CreatedBy.Value, StringComparison.OrdinalIgnoreCase));

    private static bool SameObjects(IReadOnlyList<TableIdentifier> a, IReadOnlyList<TableIdentifier> b) =>
        a.Count == b.Count && a.All(b.Contains);

    private static LoadSettings ValidatedLoad(DataProductKind kind, LoadSettings? load)
    {
        if (load is null || kind is DataProductKind.Procedure or DataProductKind.SemanticModel)
        {
            return LoadSettings.Default;
        }

        var valid = load.Mode switch
        {
            LoadMode.Schedule => load.Interval is { } interval && interval >= LoadSettings.MinInterval && interval <= LoadSettings.MaxInterval,
            LoadMode.OnDemand => load.TtlMinutes is >= 1 and <= 1440 && load.IdleDropMinutes >= 0,
            LoadMode.Live => true,
            _ => false
        };
        return valid && load.MaxStalenessMinutes is null or > 0 ? load : throw Invalid();
    }

    private static ProductLimits ValidatedLimits(ProductLimits? limits) =>
        limits is null ? ProductLimits.Default
        : limits.MaxRows >= 0 && limits.MaxBytes >= 0 && limits.MaxRuntimeSeconds >= 0 ? limits : throw Invalid();

    private async Task<DataProduct> LoadAsync(ProductCaller caller, string schema, string name, CancellationToken ct) =>
        await _products.GetProductAsync(Normalize(schema), Normalize(name), ct).ConfigureAwait(false)
        ?? throw new ProductException(ProductFailure.NotFound, ProductErrorCodes.NotFound);

    private async Task<CatalogVisibilityMode> ResolveDefaultVisibilityAsync(CancellationToken ct) =>
        _policyProvider is null
            ? CatalogVisibilityMode.OnRequest
            : (await _policyProvider.GetEffectiveAsync(ct).ConfigureAwait(false)).DefaultContainerVisibility;

    private async Task<bool> HasDefinitionAuthorityAsync(ProductCaller caller, DataProduct product, CancellationToken ct)
    {
        var decision = await _authority.AuthorizeCreationAsync(caller, product.Kind, product.BaseObjects, product.OwnerGroupSid, ct).ConfigureAwait(false);
        return decision.Allowed;
    }

    private async Task<DataProduct> ReplaceAsync(DataProduct updated, int expectedVersion, CancellationToken ct)
    {
        var outcome = await _products.ReplaceProductAsync(updated, expectedVersion, null, ct).ConfigureAwait(false);
        return outcome.Status == ProductWriteStatus.Replaced
            ? outcome.Product ?? updated
            : throw new ProductException(outcome.Status == ProductWriteStatus.NotFound ? ProductFailure.NotFound : ProductFailure.Conflict, ProductErrorCodes.Conflict);
    }

    private async Task<ProductAnalysis> AnalyzeAsync(DataProductKind kind, string? definition, ProcedureDefinition? declaration, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(definition) || definition.Length > MaxDefinitionLength || kind == DataProductKind.SemanticModel)
        {
            throw Invalid();
        }

        if (kind == DataProductKind.Procedure)
        {
            var parts = definition.Trim().Split('.');
            if (parts.Length != 3 || !TableIdentifier.TryCreate(parts[0], parts[1], parts[2], out var procedure))
            {
                throw Invalid();
            }

            // The columns of a procedure result cannot be derived from the catalog: the result is classified when it is exposed.
            return new ProductAnalysis(ProcedureBaseObjects(procedure, declaration), [], static _ => true);
        }

        SqlStatement statement;
        try
        {
            var (tree, _) = await _sqlEngine.ParseAsync(definition.AsMemory(), null, ct).ConfigureAwait(false);
            statement = new SqlAstBuilder(new AstBuilderOptions
            {
                EnforceFunctionPolicy = true,
                AllowedFunctions = SqlDialectMapper.AllSafeDialectFunctions
            }).BuildStatement(tree);
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
        {
            // the engine may cancel its own work on a hostile definition; only a cancellation of the caller is propagated
            throw Invalid();
        }

        var baseObjects = ProductLineageExtractor.CollectBaseObjects(statement);
        if (baseObjects is not { Count: > 0 and <= MaxBaseObjects })
        {
            throw Invalid();
        }

        var catalog = new Dictionary<TableIdentifier, IReadOnlyList<CatalogColumnInfo>>();
        foreach (var table in baseObjects)
        {
            catalog[table] = await _catalog.GetColumnsAsync(table, ct).ConfigureAwait(false) ?? throw Invalid();
        }

        var columns = ProductLineageExtractor.Extract(statement, catalog) ?? throw Invalid();
        bool IsPii(ColumnLineage lineage) =>
            !catalog.TryGetValue(lineage.Table, out var infos) ||
            infos.FirstOrDefault(i => string.Equals(i.Name, lineage.Column, StringComparison.OrdinalIgnoreCase)) is not { IsPii: false };
        return new ProductAnalysis(baseObjects, columns, IsPii);
    }

    /// <summary>
    /// The base objects of a procedure product: the procedure first (its identity), then the result table and the referenced tables of
    /// its declaration. Only tables the declaration resolves into the procedure's own data source (or the mapped catalog source the contract
    /// validation found them under) are added; without a declaration (the
    /// REST path) the procedure is the only base object. The synchronisation has already refused a declaration naming an unregistered table.
    /// </summary>
    private static List<TableIdentifier> ProcedureBaseObjects(TableIdentifier procedure, ProcedureDefinition? declaration)
    {
        var baseObjects = new List<TableIdentifier> { procedure };
        if (declaration is null || !string.Equals(declaration.CatalogDomain, procedure.Domain, StringComparison.OrdinalIgnoreCase))
        {
            return baseObjects;
        }

        IEnumerable<string> keys = declaration.ResultTable is { } result ? declaration.ReferencedTables.Prepend(result) : declaration.ReferencedTables;
        foreach (var key in keys)
        {
            if (declaration.TryResolveTable(key, out var table) &&
                string.Equals(table.Domain, declaration.TableDomain, StringComparison.OrdinalIgnoreCase) &&
                !baseObjects.Contains(table))
            {
                baseObjects.Add(table);
            }
        }

        return baseObjects.Count <= MaxBaseObjects ? baseObjects : throw Invalid();
    }

    /// <summary>One event per base object for the owners of that object; no approval, no veto. Returns the number of notified owners.</summary>
    private async Task<int> NotifyBaseOwnersAsync(DataProduct product, string eventType, DateTimeOffset now, CancellationToken ct)
    {
        var notified = 0;
        foreach (var baseObject in product.BaseObjects)
        {
            try
            {
                var owners = await _ownership.GetAuthorizedApproverSidsForTableAsync(baseObject, now, ct).ConfigureAwait(false);
                notified += owners.Count;
                if (_outbox is not null)
                {
                    await _outbox.AppendAsync(
                        new ConsentEventWrite(
Guid.NewGuid(), eventType, product.Id.ToString("D"),
                            ProductEventPayloads.Serialize(product, baseObject.ToString(), now), now),
                        transaction: null, ct: ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger?.LogWarning("Base owner notification for a data product event failed ({ExceptionType}).", ex.GetType().Name);
            }
        }

        return notified;
    }

    private Task AuditAsync(string eventType, ProductCaller caller, DataProduct product, object details, DateTimeOffset now, CancellationToken ct) =>
        _audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = eventType,
            ActorSid = caller.Sid,
            TargetTable = $"products.{product.Schema}.{product.Name}",
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(new
            {
                productId = product.Id,
                kind = product.Kind.ToString(),
                definitionHash = product.DefinitionHash,
                version = product.Version,
                ownerGroupSid = product.OwnerGroupSid?.Value,
                viaSync = caller.ViaSyncPath,
                detail = details
            }),
            OccurredAt = now
        }, ct);

    private async Task<ProductException> DenyAsync(ProductCaller caller, string schema, string name, string code, ProductFailure failure, CancellationToken ct)
    {
        await _audit.RecordAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.ProductAccessDenied,
            ActorSid = caller.Sid,
            TargetTable = $"products.{schema}.{name}",
            Decision = "DENY",
            DetailsJson = JsonSerializer.Serialize(new { code }),
            OccurredAt = _time.GetUtcNow()
        }, ct).ConfigureAwait(false);
        return new ProductException(failure, code);
    }
}

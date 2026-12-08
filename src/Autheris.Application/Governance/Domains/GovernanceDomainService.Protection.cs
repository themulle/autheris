namespace Autheris.Application.Governance.Domains;

using System.Diagnostics;
using System.Text.Json;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Products;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class GovernanceDomainService
{
    public const string ProtectionWriteUnavailableCode = "PROTECTION_WRITE_UNAVAILABLE";

    /// <summary>A validated, authorized, not yet written table protection change (see <see cref="PlanTableProtectionAsync"/>).</summary>
    internal sealed record TableProtectionPlan(
        ColumnClassificationCaller Caller,
        TenantId Tenant,
        TableMetadata Meta,
        ContainerDefaults Container,
        EffectiveProtection BeforeEffective,
        IReadOnlyDictionary<string, ObjectProtection> BeforeColumns,
        IReadOnlyList<string> ColumnNames,
        ProtectionTableChange Change,
        TableProtectionWrite Write);

    /// <summary>
    /// Writes the table protection as the given writer. Manual and proposal writers need classify authority on the table container;
    /// ingestion skips authorization. The store applies the source precedence atomically: a lower-ranked writer never overwrites a
    /// higher-ranked row and clears only column overrides it outranks. A skipped write reports the unchanged effective protection.
    /// </summary>
    public async Task<DomainServiceResult<ProtectionWriteOutcome>> SetTableProtectionAsync(
        ColumnClassificationCaller caller,
        TenantId tenant,
        string datasetId,
        ProtectionClass? requestedClass,
        string? requestedMaskCategory,
        bool dryRun = false,
        CancellationToken ct = default)
    {
        var planned = await PlanTableProtectionAsync(caller, tenant, datasetId, requestedClass, requestedMaskCategory, dryRun, ct).ConfigureAwait(false);
        if (planned.Status != DomainServiceStatus.Ok)
        {
            return new DomainServiceResult<ProtectionWriteOutcome>(planned.Status, default, planned.ErrorCode, planned.ErrorMessage);
        }

        var plan = planned.Value!;
        var store = _columnStore!;
        TableProtectionWriteResult result = null!;
        async Task WriteAsync(CancellationToken innerCt)
        {
            result = await store.ApplyTableProtectionAsync(plan.Write, innerCt).ConfigureAwait(false);
            if (result.Outcome == ColumnWriteOutcome.Applied && !dryRun)
            {
                await AuditTableProtectionAppliedAsync(plan, result, innerCt).ConfigureAwait(false);
            }
        }

        if (dryRun)
        {
            await WriteAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await RunAtomicAsync(WriteAsync, ct).ConfigureAwait(false);
        }

        if (result.Outcome == ColumnWriteOutcome.ColumnNotFound)
        {
            return NotFound<ProtectionWriteOutcome>("RESOURCE_NOT_FOUND", "Dataset was not found.");
        }

        if (result.Outcome == ColumnWriteOutcome.Applied && !dryRun)
        {
            await _writeInvalidator.InvalidateWideAsync(tenant, ct: ct).ConfigureAwait(false);
        }

        return Ok(ToProtectionOutcome(plan, result));
    }

    internal ProtectionWriteOutcome ToProtectionOutcome(TableProtectionPlan plan, TableProtectionWriteResult result) => new(
        plan.Meta.Identifier.ToString(),
        plan.Meta.Table.Id,
        null,
        AfterEffective(plan, result),
        LooserThanContainer: plan.Change.IsLooserThanContainer,
        Outcome: result.Outcome,
        KeptColumns: result.KeptColumns);

    private static EffectiveProtection AfterEffective(TableProtectionPlan plan, TableProtectionWriteResult result) =>
        result.Outcome is ColumnWriteOutcome.Applied or ColumnWriteOutcome.NoChange
            ? EffectiveProtectionResolver.Resolve(
                plan.Container, plan.Change.NormalizedTableProtection, ApplyClearedColumns(plan.BeforeColumns, result.ClearedColumns), plan.ColumnNames)
            : plan.BeforeEffective;

    /// <summary>Writes the required audit entries of an applied table protection write (called inside the atomic scope of the write).</summary>
    internal Task AuditTableProtectionAppliedAsync(TableProtectionPlan plan, TableProtectionWriteResult result, CancellationToken ct) =>
        AuditTableProtectionChangeAsync(
            plan.Tenant, plan.Caller.Actor, plan.Meta, plan.Container, plan.BeforeEffective, AfterEffective(plan, result), plan.Change, plan.Caller.Source, result, ct);

    /// <summary>Drops the caches the protection change made stale (after the write committed).</summary>
    internal Task InvalidateAfterProtectionAsync(TenantId tenant, CancellationToken ct) => _writeInvalidator.InvalidateWideAsync(tenant, ct: ct);

    /// <summary>
    /// Resolves, authorizes and validates one table protection change without writing anything: the caller kind rules, classify authority,
    /// delegated-mode rules and the Secret-leave guard for ingestion. Every refusal is decided here, before the first store call.
    /// </summary>
    internal async Task<DomainServiceResult<TableProtectionPlan>> PlanTableProtectionAsync(
        ColumnClassificationCaller caller,
        TenantId tenant,
        string datasetId,
        ProtectionClass? requestedClass,
        string? requestedMaskCategory,
        bool dryRun,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(caller);
        if (caller.Kind == ColumnWriterKind.Product)
        {
            throw new ArgumentException("The product writer does not write table protection.", nameof(caller));
        }

        var meta = await ResolveTenantTableAsync(tenant, datasetId, ct).ConfigureAwait(false);
        if (meta is null)
        {
            return NotFound<TableProtectionPlan>("RESOURCE_NOT_FOUND", "Dataset was not found.");
        }

        var container = await ResolveContainerForTableAsync(tenant, meta, ct).ConfigureAwait(false);
        var containerRef = container.IsValid ? container.Container : ContainerDefaults.Unassigned.Container;
        if (caller.RequiresAuthorization &&
            (caller.Principal is not { } principal || !await _capabilities.CanClassifyAsync(principal, containerRef, tenant, ct).ConfigureAwait(false)))
        {
            return Forbidden<TableProtectionPlan>("Only Data Governance or owner members can update object protection.");
        }

        if (_columnStore is null)
        {
            return Invalid<TableProtectionPlan>(ProtectionWriteUnavailableCode, "Table protection writes are not available.");
        }

        var (beforeTable, beforeCols) = await _domains.GetProtectionAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
        var colNames = meta.Columns.Select(c => c.ColumnName).ToList();
        var beforeEffective = EffectiveProtectionResolver.Resolve(container, beforeTable, beforeCols, colNames);

        // Only a manual writer may clear a mask: an automated or proposal write that names no mask keeps the stored one.
        var maskCategory = caller.Kind != ColumnWriterKind.Manual && string.IsNullOrWhiteSpace(requestedMaskCategory)
            ? beforeTable?.MaskCategory
            : requestedMaskCategory;
        var tableChange = ProtectionWriteValidator.ApplyTableChange(container.DefaultClass, requestedClass, maskCategory, beforeCols);
        if (!tableChange.IsValid || tableChange.NormalizedTableProtection is null)
        {
            return Invalid<TableProtectionPlan>(tableChange.ErrorCode ?? ProtectionWriteValidator.InvalidMaskCategoryErrorCode, tableChange.ErrorMessage ?? "Invalid protection parameters.");
        }

        var candidateCols = ApplyClearedColumns(beforeCols, tableChange.ClearedRedundantColumns);
        var candidateEffective = EffectiveProtectionResolver.Resolve(container, tableChange.NormalizedTableProtection, candidateCols, colNames);
        if (ValidateDelegatedProtection(meta, candidateEffective) is { } delegatedError)
        {
            return new DomainServiceResult<TableProtectionPlan>(delegatedError.Status, default, delegatedError.ErrorCode, delegatedError.ErrorMessage);
        }

        // Runs before the store's source-precedence skip on purpose: an ingestion write that precedence would have skipped on a
        // manual Secret table is refused, not skipped (fail closed, same as the column path).
        if (caller.Kind == ColumnWriterKind.Ingestion && SecretLoweringGuard.LowersTableOrAnyColumn(beforeEffective, candidateEffective))
        {
            return Invalid<TableProtectionPlan>(SecretLoweringGuard.ErrorCode, SecretLoweringGuard.ErrorMessage);
        }

        var declared = (tableChange.NormalizedTableProtection.Class ?? container.DefaultClass ?? ProtectionClass.Confidential).NormalizeOrConfidential();
        var write = new TableProtectionWrite(
            tenant,
            meta.Table.Id,
            tableChange.NormalizedTableProtection,
            declared,
            caller.Source,
            caller.Actor.Value,
            caller.OwnSourceRemovalsOnly,
            dryRun,
            _time.GetUtcNow());
        return Ok(new TableProtectionPlan(caller, tenant, meta, container, beforeEffective, beforeCols, colNames, tableChange, write));
    }

    /// <summary>Validated, not yet written column protection change: the normalized value plus the effective protection before and after.</summary>
    internal sealed record ColumnProtectionPlan(
        ProtectionWriteResult Validation,
        EffectiveProtection Before,
        EffectiveProtection After,
        int CoveringGrants);

    /// <summary>
    /// Validates one column protection change without authorizing or writing it: never looser than the table, delegated-mode rules,
    /// and the number of covering table grants a table roll-up would affect. <paramref name="clear"/> removes the column override.
    /// </summary>
    internal async Task<DomainServiceResult<ColumnProtectionPlan>> PlanColumnProtectionAsync(
        TenantId tenant,
        TableMetadata meta,
        ContainerDefaults container,
        string canonicalColumn,
        ProtectionClass? requestedClass,
        string? requestedMaskCategory,
        bool clear,
        bool forbidSecretLowering,
        CancellationToken ct)
    {
        var (beforeTable, beforeCols) = await _domains.GetProtectionAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
        var colNames = meta.Columns.Select(c => c.ColumnName).ToList();
        var beforeEffective = EffectiveProtectionResolver.Resolve(container, beforeTable, beforeCols, colNames);

        var afterCols = new Dictionary<string, ObjectProtection>(beforeCols, StringComparer.OrdinalIgnoreCase);
        ProtectionWriteResult validation;
        if (clear)
        {
            validation = new ProtectionWriteResult(true, NormalizedProtection: new ObjectProtection(null, null));
            afterCols.Remove(canonicalColumn);
        }
        else
        {
            validation = ProtectionWriteValidator.ValidateColumn(beforeEffective.DeclaredTableClass, requestedClass, requestedMaskCategory);
            if (!validation.IsValid || validation.NormalizedProtection is null)
            {
                return Invalid<ColumnProtectionPlan>(validation.ErrorCode ?? ProtectionWriteValidator.ColumnLooserErrorCode, validation.ErrorMessage ?? "Invalid column protection.");
            }

            afterCols[canonicalColumn] = validation.NormalizedProtection;
        }

        var afterEffective = EffectiveProtectionResolver.Resolve(container, beforeTable, afterCols, colNames);
        if (DelegatedProtectionError(meta, afterEffective) is { } delegatedError)
        {
            return Invalid<ColumnProtectionPlan>(DelegatedProtectionValidator.ErrorCode, delegatedError);
        }

        if (forbidSecretLowering && SecretLoweringGuard.LowersColumn(beforeEffective, afterEffective, canonicalColumn))
        {
            return Invalid<ColumnProtectionPlan>(SecretLoweringGuard.ErrorCode, SecretLoweringGuard.ErrorMessage);
        }

        var coveringGrants = afterEffective.TableClass > beforeEffective.TableClass
            ? await CountCoveringTableGrantsAsync(tenant, meta.Identifier, canonicalColumn, ct).ConfigureAwait(false)
            : 0;
        return Ok(new ColumnProtectionPlan(validation, beforeEffective, afterEffective, coveringGrants));
    }

    internal async Task<ContainerDefaults> ResolveContainerForTableAsync(TenantId tenant, TableMetadata meta, CancellationToken ct)
    {
        if (_products is not null &&
            SemanticModelProductLookup.IsProductBackedTable(meta))
        {
            var product = await SemanticModelProductLookup.ResolveAsync(_products, tenant, meta, ct).ConfigureAwait(false);
            if (product is not null)
            {
                return new ContainerDefaults(
                    new ContainerRef(ContainerKind.DataProduct, product.Id),
                    product.OwnerGroupSid,
                    product.DefaultClass,
                    product.Visibility,
                    IsValid: true);
            }
        }

        return await _domains.GetContainerForTableAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
    }

    internal async Task<TableMetadata?> ResolveTenantTableAsync(TenantId tenant, string datasetId, CancellationToken ct)
    {
        // One strict parser: malformed input (padding, slash form, extra parts) never reaches a lookup.
        if (!DatasetId.TryParse(datasetId, out var tableIdentifier))
        {
            return null;
        }

        var meta = await _tables.GetTableMetadataAsync(tableIdentifier, ct).ConfigureAwait(false);
        return meta is not null && IsVisibleInTenant(meta, tenant) ? meta : null;
    }

    private static bool IsVisibleInTenant(TableMetadata meta, TenantId tenant) =>
        CatalogTenantOwnership.IsEligibleTargetInTenant(meta, tenant, allowDiscoveryHidden: true);

    private async Task<int> CountCoveringTableGrantsAsync(TenantId tenant, TableIdentifier table, string column, CancellationToken ct)
    {
        var now = _time.GetUtcNow();
        var count = 0;
        Guid? afterId = null;

        for (var pageIdx = 0; pageIdx < 20; pageIdx++)
        {
            var page = await _consents.GetConsentPageAsync(
                new ConsentPageQuery(tenant, Table: table, IncludeInactive: false, AfterId: afterId, PageSize: ConsentPageQuery.MaxPageSize),
                ct).ConfigureAwait(false);
            if (page is null)
            {
                break;
            }

            foreach (var c in page.Items)
            {
                if (c.Effect != ConsentEffect.Allow || !c.IsActive(now, _grantLimits))
                {
                    continue;
                }

                var explicitlyDenied = c.ColumnRules.Any(r =>
                    string.Equals(r.ColumnName, column, StringComparison.OrdinalIgnoreCase) &&
                    r.AccessLevel == ColumnAccessLevel.Deny);
                if (!explicitlyDenied)
                {
                    count++;
                }
            }

            if (page.NextAfterId is null || page.Items.Count == 0)
            {
                break;
            }

            afterId = page.NextAfterId;
        }

        return count;
    }

    private async Task AuditTableProtectionChangeAsync(
        TenantId tenant,
        Sid actor,
        TableMetadata meta,
        ContainerDefaults container,
        EffectiveProtection before,
        EffectiveProtection after,
        ProtectionTableChange change,
        string source,
        TableProtectionWriteResult written,
        CancellationToken ct)
    {
        var wroteClassAudit = false;
        var sourceChanged = !string.Equals(written.BeforeSource, source, StringComparison.Ordinal);
        if (before.DeclaredTableClass != after.DeclaredTableClass || before.TableClass != after.TableClass || change.IsLooserThanContainer || sourceChanged || written.ClearedColumns.Count > 0)
        {
            wroteClassAudit = true;
            await RecordAuditAsync(tenant, actor, AuditEventTypes.ProtectionClassChanged, meta.Identifier.ToString(), null, new
            {
                datasetId = meta.Identifier.ToString(),
                tableId = meta.Table.Id,
                containerId = container.Container.Id,
                containerDefaultClass = (container.DefaultClass ?? ProtectionClass.Confidential).ToCanonicalName(),
                beforeDeclaredClass = before.DeclaredTableClass.ToCanonicalName(),
                afterDeclaredClass = after.DeclaredTableClass.ToCanonicalName(),
                beforeClass = before.TableClass.ToCanonicalName(),
                afterClass = after.TableClass.ToCanonicalName(),
                looserThanContainer = change.IsLooserThanContainer,
                source,
                previousSource = written.BeforeSource,
                precedence = "applied",
                clearedRedundantColumns = written.ClearedColumns,
                keptHigherRankedColumns = written.KeptColumns
            }, ct).ConfigureAwait(false);
        }

        if (!string.Equals(before.TableMaskCategory, after.TableMaskCategory, StringComparison.Ordinal))
        {
            await RecordAuditAsync(tenant, actor, AuditEventTypes.MaskCategoryChanged, meta.Identifier.ToString(), null, new
            {
                datasetId = meta.Identifier.ToString(),
                tableId = meta.Table.Id,
                beforeMaskCategory = before.TableMaskCategory,
                afterMaskCategory = after.TableMaskCategory,
                source
            }, ct).ConfigureAwait(false);
        }
        else if (!wroteClassAudit)
        {
            await RecordAuditAsync(tenant, actor, AuditEventTypes.ProtectionClassChanged, meta.Identifier.ToString(), null, new
            {
                datasetId = meta.Identifier.ToString(),
                tableId = meta.Table.Id,
                beforeClass = before.TableClass.ToCanonicalName(),
                afterClass = after.TableClass.ToCanonicalName(),
                looserThanContainer = change.IsLooserThanContainer,
                source,
                previousSource = written.BeforeSource,
                precedence = "applied",
                clearedRedundantColumns = written.ClearedColumns,
                keptHigherRankedColumns = written.KeptColumns
            }, ct).ConfigureAwait(false);
        }
    }

    private static IReadOnlyDictionary<string, ObjectProtection> ApplyClearedColumns(
        IReadOnlyDictionary<string, ObjectProtection> existing,
        IReadOnlyList<string> cleared)
    {
        if (cleared.Count == 0)
        {
            return existing;
        }

        var copy = new Dictionary<string, ObjectProtection>(existing, StringComparer.OrdinalIgnoreCase);
        foreach (var col in cleared)
        {
            if (copy.TryGetValue(col, out var cur))
            {
                if (string.IsNullOrWhiteSpace(cur.MaskCategory))
                {
                    copy.Remove(col);
                }
                else
                {
                    copy[col] = new ObjectProtection(null, cur.MaskCategory);
                }
            }
        }

        return copy;
    }

    public async Task<DomainServiceResult<bool>> PurgeImportSamplesAsync(
        SecurityPrincipalContext caller,
        TenantId tenant,
        string datasetId,
        Autheris.Application.Catalog.Discovery.IDiscoveryArtifactStore artifactStore,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(artifactStore);

        if (!_capabilities.IsGovernance(caller.Principal, tenant))
        {
            return Forbidden<bool>("Only Data Governance administrators can purge imported samples.");
        }

        var meta = await ResolveTenantTableAsync(tenant, datasetId, ct).ConfigureAwait(false);
        if (meta is null)
        {
            return NotFound<bool>("RESOURCE_NOT_FOUND", "Dataset was not found.");
        }

        var before = await artifactStore.GetAsync(meta.Table.Id, ArtifactProvenance.Import, ct).ConfigureAwait(false);
        if (before is null)
        {
            return Ok(false);
        }

        await artifactStore.DeleteAsync(meta.Table.Id, ArtifactProvenance.Import, caller.UserSid, ct).ConfigureAwait(false);
        try
        {
            await RecordAuditAsync(tenant, caller.UserSid, AuditEventTypes.ImportSamplesPurged, meta.Identifier.ToString(), null, new
            {
                datasetId = meta.Identifier.ToString(),
                tableId = meta.Table.Id,
                provenance = ArtifactProvenance.Import.ToDbString(),
                beforeSha256 = before.ContentSha256
            }, ct).ConfigureAwait(false);
        }
        catch
        {
            try
            {
                await artifactStore.UpsertAsync(before, caller.UserSid, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Swallow secondary rollback exception so audit failure surfaces cleanly.
            }

            throw;
        }

        return Ok(true);
    }

    private Autheris.Domain.Options.EnforcementMode ResolveEffectiveEnforcementMode(TableMetadata meta)
    {
        if (meta.Table.EnforcementMode == Autheris.Domain.Options.EnforcementMode.Delegated)
        {
            return Autheris.Domain.Options.EnforcementMode.Delegated;
        }

        if (_gatewayOptions is null)
        {
            return meta.Table.EnforcementMode;
        }

        return Autheris.Application.Sql.Services.SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions, meta.Identifier.Domain)?.EnforcementMode
            ?? Autheris.Application.Sql.Services.SqlDataSourceResolver.ResolveConnectionOptions(_gatewayOptions, meta.Table.SourceName)?.EnforcementMode
            ?? meta.Table.EnforcementMode;
    }

    private DomainServiceResult<ProtectionWriteOutcome>? ValidateDelegatedProtection(TableMetadata meta, EffectiveProtection protection) =>
        DelegatedProtectionError(meta, protection) is { } message
            ? Invalid<ProtectionWriteOutcome>(DelegatedProtectionValidator.ErrorCode, message)
            : null;

    private string? DelegatedProtectionError(TableMetadata meta, EffectiveProtection protection)
    {
        var mode = ResolveEffectiveEnforcementMode(meta);
        try
        {
            DelegatedProtectionValidator.Validate(mode, meta.Identifier.Domain, protection);
            return null;
        }
        catch (System.ComponentModel.DataAnnotations.ValidationException ex)
        {
            return ex.Message;
        }
    }

    private async Task<DomainServiceResult<GovernanceDomain>?> ValidateDelegatedDomainUpdateAsync(
        TenantId tenant,
        GovernanceDomain updatedDomain,
        CancellationToken ct)
    {
        var delegatedTables = await CatalogTablePageReader.ReadAllAsync(
            _tables,
            new CatalogTableQuery(IncludeInactive: true),
            t => IsVisibleInTenant(t, tenant) && ResolveEffectiveEnforcementMode(t) == Autheris.Domain.Options.EnforcementMode.Delegated,
            ct: ct).ConfigureAwait(false);
        if (delegatedTables.Count == 0)
        {
            return null;
        }

        var containerAfter = new ContainerDefaults(
            new ContainerRef(ContainerKind.Domain, updatedDomain.Id),
            updatedDomain.OwnerGroupSid,
            updatedDomain.DefaultClass,
            updatedDomain.Visibility,
            IsValid: true);

        foreach (var meta in delegatedTables)
        {
            var currentContainer = await _domains.GetContainerForTableAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
            if (!currentContainer.IsValid ||
                currentContainer.Container.Kind != ContainerKind.Domain ||
                currentContainer.Container.Id != updatedDomain.Id)
            {
                continue;
            }

            var (beforeTable, beforeCols) = await _domains.GetProtectionAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
            var colNames = meta.Columns.Select(static c => c.ColumnName).ToList();
            var effective = EffectiveProtectionResolver.Resolve(containerAfter, beforeTable, beforeCols, colNames);
            try
            {
                DelegatedProtectionValidator.Validate(Autheris.Domain.Options.EnforcementMode.Delegated, meta.Identifier.Domain, effective);
            }
            catch (System.ComponentModel.DataAnnotations.ValidationException ex)
            {
                return Invalid<GovernanceDomain>(DelegatedProtectionValidator.ErrorCode, ex.Message);
            }
        }

        return null;
    }

    private async Task<DomainServiceResult<int>?> ValidateDelegatedTableAssignmentsAsync(
        TenantId tenant,
        GovernanceDomain domain,
        IReadOnlyList<TableMetadata> matchedTables,
        CancellationToken ct)
    {
        var containerAfter = new ContainerDefaults(
            new ContainerRef(ContainerKind.Domain, domain.Id),
            domain.OwnerGroupSid,
            domain.DefaultClass,
            domain.Visibility,
            IsValid: true);

        foreach (var meta in matchedTables)
        {
            if (ResolveEffectiveEnforcementMode(meta) != Autheris.Domain.Options.EnforcementMode.Delegated)
            {
                continue;
            }

            var (beforeTable, beforeCols) = await _domains.GetProtectionAsync(tenant, meta.Table.Id, ct).ConfigureAwait(false);
            var colNames = meta.Columns.Select(static c => c.ColumnName).ToList();
            var effective = EffectiveProtectionResolver.Resolve(containerAfter, beforeTable, beforeCols, colNames);
            try
            {
                DelegatedProtectionValidator.Validate(Autheris.Domain.Options.EnforcementMode.Delegated, meta.Identifier.Domain, effective);
            }
            catch (System.ComponentModel.DataAnnotations.ValidationException ex)
            {
                return Invalid<int>(DelegatedProtectionValidator.ErrorCode, ex.Message);
            }
        }

        return null;
    }
}

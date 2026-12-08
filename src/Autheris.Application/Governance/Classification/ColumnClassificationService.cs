namespace Autheris.Application.Governance.Classification;

using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Result of one column classification change.</summary>
/// <param name="ColumnId">The column id the change was written for.</param>
/// <param name="Dataset">The dataset (table identifier) of the column.</param>
/// <param name="Column">The column name.</param>
/// <param name="Outcome">Applied, NoChange or SkippedByPrecedence; a dry run reports the outcome a real write would have.</param>
/// <param name="DryRun">True when nothing was written.</param>
/// <param name="State">The stored codes and protection of the column after the change (or as they would be, for a dry run).</param>
public sealed record ColumnClassificationOutcome(
    string ColumnId,
    string Dataset,
    string Column,
    ColumnWriteOutcome Outcome,
    bool DryRun,
    ColumnClassificationState State);

/// <summary>The one use case that changes classification codes and protection of a column.</summary>
public interface IColumnClassificationService
{
    Task<DomainServiceResult<ColumnClassificationOutcome>> ApplyAsync(
        ColumnClassificationCaller caller,
        ColumnRef column,
        ColumnClassificationEdit edit,
        bool dryRun,
        CancellationToken ct = default);
}

/// <summary>
/// Single authorization, validation and audit path for column classification writes. Manual and proposal writers must pass the classify
/// capability of the table container (the global scope additionally needs a cluster administrator). Every <c>Applied</c> change writes
/// exactly one <see cref="AuditEventTypes.ColumnClassificationChanged"/> event atomically with the data; a dry run writes nothing.
/// </summary>
public sealed class ColumnClassificationService(
    GovernanceDomainService domainService,
    ITableMetadataRepository tables,
    IClassificationRepository classifications,
    IColumnClassificationStore store,
    IGovernanceCapabilities capabilities,
    TimeProvider? timeProvider = null) : IColumnClassificationService
{
    public const string ColumnNotFoundCode = "COLUMN_NOT_FOUND";
    public const string ColumnNotFoundMessage = "The column was not found.";
    public const string AuthorityRequiredCode = "CLASSIFICATION_AUTHORITY_REQUIRED";
    public const string ScopeForbiddenCode = "CLASSIFICATION_SCOPE_FORBIDDEN";
    public const string UnknownClassificationCode = "CLASSIFICATION_UNKNOWN";
    public const string InvalidCode = "CLASSIFICATION_INVALID";
    internal const int MaxCodes = 64;

    private readonly GovernanceDomainService _domain = domainService ?? throw new ArgumentNullException(nameof(domainService));
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IClassificationRepository _classifications = classifications ?? throw new ArgumentNullException(nameof(classifications));
    private readonly IColumnClassificationStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly IGovernanceCapabilities _capabilities = capabilities ?? throw new ArgumentNullException(nameof(capabilities));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<DomainServiceResult<ColumnClassificationOutcome>> ApplyAsync(
        ColumnClassificationCaller caller,
        ColumnRef column,
        ColumnClassificationEdit edit,
        bool dryRun,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(column);
        ArgumentNullException.ThrowIfNull(edit);

        var principal = caller.Principal;
        if (caller.RequiresAuthorization &&
            (principal is null || !principal.IsAuthenticated || principal.TenantClaimInvalid || principal.ResolvedTenant is not { Value: not null }))
        {
            return Fail(DomainServiceStatus.Forbidden, AuthorityRequiredCode, "The caller is not permitted to perform this classification change.");
        }

        var global = caller.Scope == ClassificationAdminScope.Global;
        if (global && caller.Kind == ColumnWriterKind.Manual && principal is { IsClusterAdmin: false })
        {
            return Fail(DomainServiceStatus.Forbidden, ScopeForbiddenCode, "Only a cluster administrator may write the global scope.");
        }

        var target = await ResolveTargetAsync(caller, column, ct).ConfigureAwait(false);
        if (target is null)
        {
            return ColumnNotFound();
        }

        var (meta, tableColumn, columnId) = target.Value;
        var callerTenant = principal?.ResolvedTenant ?? caller.Tenant;
        TenantId objectTenant;
        if (!string.IsNullOrWhiteSpace(meta.OwnerTenantId) && !ClassificationScopes.IsGlobal(meta.OwnerTenantId))
        {
            if (!TenantId.TryParse(meta.OwnerTenantId, out objectTenant))
            {
                return ColumnNotFound();
            }

            if (principal is { IsClusterAdmin: false } && callerTenant != objectTenant)
            {
                return ColumnNotFound();
            }
        }
        else if (callerTenant is { Value: not null } resolved)
        {
            objectTenant = resolved;
        }
        else
        {
            return caller.RequiresAuthorization
                ? Fail(DomainServiceStatus.Forbidden, AuthorityRequiredCode, "The caller is not permitted to perform this classification change.")
                : Fail(DomainServiceStatus.Invalid, InvalidCode, "The tenant is not valid.");
        }

        var container = await _domain.ResolveContainerForTableAsync(objectTenant, meta, ct).ConfigureAwait(false);
        if (caller.RequiresAuthorization)
        {
            var containerRef = container.IsValid ? container.Container : ContainerDefaults.Unassigned.Container;
            if (!await _capabilities.CanClassifyAsync(principal!, containerRef, objectTenant, ct).ConfigureAwait(false))
            {
                return callerTenant is { } own && own != objectTenant
                    ? ColumnNotFound()
                    : Fail(DomainServiceStatus.Forbidden, AuthorityRequiredCode, "The caller is not permitted to perform this classification change.");
            }
        }

        // Everything below runs only for an authorized caller on a column the caller may see.
        if (edit.ShapeError is { } shapeError)
        {
            return Fail(DomainServiceStatus.Invalid, InvalidCode, shapeError);
        }

        var shape = ValidateShape(edit);
        if (shape is not null)
        {
            return shape;
        }

        var scopeValue = global ? ClassificationScopes.Global : objectTenant.Value!;
        var codeError = await ValidateCodesAsync(objectTenant, edit, ct).ConfigureAwait(false);
        if (codeError is not null)
        {
            return codeError;
        }

        ProtectionEdit? protection = null;
        GovernanceDomainService.ColumnProtectionPlan? protectionPlan = null;
        if (edit.Protection is { } requested)
        {
            var clear = requested.Class is null && requested.MaskCategory is null;
            var plan = await _domain.PlanColumnProtectionAsync(
                objectTenant, meta, container, tableColumn.ColumnName, requested.Class, requested.MaskCategory, clear,
                forbidSecretLowering: caller.Kind == ColumnWriterKind.Ingestion, ct).ConfigureAwait(false);
            if (plan.Value is not { } planned)
            {
                return Fail(plan.Status, plan.ErrorCode ?? InvalidCode, plan.ErrorMessage ?? "Invalid column protection.");
            }

            protectionPlan = planned;
            protection = clear
                ? new ProtectionEdit(null, null)
                : new ProtectionEdit(planned.Validation.NormalizedProtection!.Class, planned.Validation.NormalizedProtection.MaskCategory);
        }

        var write = new ColumnClassificationWrite(
            objectTenant,
            scopeValue,
            columnId,
            caller.Source,
            caller.Actor.Value,
            edit.SetCodes,
            edit.AddCodes ?? [],
            edit.RemoveCodes ?? [],
            protection,
            caller.OwnSourceRemovalsOnly,
            dryRun,
            _time.GetUtcNow());

        var dataset = meta.Identifier.ToString();
        ColumnClassificationWriteResult result = null!;
        if (dryRun)
        {
            result = await _store.ApplyAsync(write, ct).ConfigureAwait(false);
        }
        else
        {
            await _domain.RunAtomicAsync(async innerCt =>
            {
                result = await _store.ApplyAsync(write, innerCt).ConfigureAwait(false);
                if (result.Outcome == ColumnWriteOutcome.Applied)
                {
                    await _domain.RecordAuditAsync(
                        objectTenant,
                        caller.Actor,
                        AuditEventTypes.ColumnClassificationChanged,
                        dataset,
                        tableColumn.ColumnName,
                        BuildAuditDetails(columnId, dataset, tableColumn.ColumnName, scopeValue, caller.Source, result, protectionPlan),
                        innerCt).ConfigureAwait(false);
                }
            }, ct).ConfigureAwait(false);
        }

        if (result.Outcome == ColumnWriteOutcome.ColumnNotFound)
        {
            return ColumnNotFound();
        }

        if (result.Outcome == ColumnWriteOutcome.Applied && !dryRun)
        {
            await _domain.InvalidateWideAsync(objectTenant, ct).ConfigureAwait(false);
        }

        return new DomainServiceResult<ColumnClassificationOutcome>(
            DomainServiceStatus.Ok,
            new ColumnClassificationOutcome(columnId, dataset, tableColumn.ColumnName, result.Outcome, dryRun, result.After));
    }

    private async Task<(TableMetadata Meta, TableColumn Column, string ColumnId)?> ResolveTargetAsync(
        ColumnClassificationCaller caller, ColumnRef column, CancellationToken ct)
    {
        if (column.ColumnId is { } id)
        {
            if (string.IsNullOrWhiteSpace(id) || !Guid.TryParse(id, out var guid))
            {
                return null;
            }

            var table = await _classifications.GetTableIdentifierByColumnIdAsync(id, ct).ConfigureAwait(false);
            if (table is null)
            {
                return null;
            }

            var meta = await _tables.GetTableMetadataAsync(table.Value, ct).ConfigureAwait(false);
            var found = meta?.Columns.FirstOrDefault(c => c.Id == guid);
            return meta is null || found is null ? null : (meta, found, id);
        }

        var tenant = caller.Principal?.ResolvedTenant ?? caller.Tenant;
        if (tenant is not { Value: not null } t ||
            string.IsNullOrWhiteSpace(column.DatasetId) ||
            string.IsNullOrWhiteSpace(column.Column) ||
            column.Column.Length > 256 ||
            column.Column.Any(char.IsControl))
        {
            return null;
        }

        var byName = await _domain.ResolveTenantTableAsync(t, column.DatasetId, ct).ConfigureAwait(false);
        var name = column.Column.Trim();
        var named = byName?.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));
        return byName is null || named is null ? null : (byName, named, named.Id.ToString());
    }

    private static DomainServiceResult<ColumnClassificationOutcome>? ValidateShape(ColumnClassificationEdit edit)
    {
        var hasCodes = edit.SetCodes is not null || edit.AddCodes is { Count: > 0 } || edit.RemoveCodes is { Count: > 0 };
        if (!hasCodes && edit.Protection is null)
        {
            return Fail(DomainServiceStatus.Invalid, InvalidCode, "The change needs codes or protection.");
        }

        if (edit.SetCodes is not null && (edit.AddCodes is { Count: > 0 } || edit.RemoveCodes is { Count: > 0 }))
        {
            return Fail(DomainServiceStatus.Invalid, InvalidCode, "'set' cannot be combined with 'add' or 'remove'.");
        }

        var total = (edit.SetCodes?.Count ?? 0) + (edit.AddCodes?.Count ?? 0) + (edit.RemoveCodes?.Count ?? 0);
        if (total > MaxCodes)
        {
            return Fail(DomainServiceStatus.Invalid, InvalidCode, $"At most {MaxCodes} codes can be changed at once.");
        }

        if (edit.AddCodes is { Count: > 0 } add && edit.RemoveCodes is { Count: > 0 } remove &&
            add.Intersect(remove, StringComparer.Ordinal).Any())
        {
            return Fail(DomainServiceStatus.Invalid, InvalidCode, "A code cannot be added and removed in the same change.");
        }

        return null;
    }

    private async Task<DomainServiceResult<ColumnClassificationOutcome>?> ValidateCodesAsync(
        TenantId tenant, ColumnClassificationEdit edit, CancellationToken ct)
    {
        foreach (var code in edit.RemoveCodes ?? [])
        {
            if (!ClassificationHierarchyValidator.IsValidClassificationCode(code))
            {
                return Fail(DomainServiceStatus.Invalid, InvalidCode, "The classification code is not valid.");
            }
        }

        var written = (edit.SetCodes ?? []).Concat(edit.AddCodes ?? []).ToArray();
        if (written.Length == 0)
        {
            return null;
        }

        var defs = await _classifications.GetClassificationsAsync(tenant.Value!, includeInactive: true, ct).ConfigureAwait(false);
        var catalog = defs.Count == 0
            ? ClassificationAccessResolver.BuiltInCatalog(tenant.Value!)
            : ClassificationAccessResolver.BuildCatalog(tenant.Value!, defs, []);
        foreach (var code in written)
        {
            if (!ClassificationHierarchyValidator.IsValidClassificationCode(code) ||
                !catalog.Definitions.TryGetValue(code, out var def) || !def.IsActive)
            {
                return Fail(DomainServiceStatus.Invalid, UnknownClassificationCode, "The classification is unknown or inactive.");
            }
        }

        return null;
    }

    private static object BuildAuditDetails(
        string columnId, string dataset, string column, string scope, string source, ColumnClassificationWriteResult result,
        GovernanceDomainService.ColumnProtectionPlan? plan) => new
        {
            columnId,
            dataset,
            column,
            scope,
            source,
            outcome = result.Outcome.ToString(),
            before = Project(result.Before),
            after = Project(result.After),
            previousSources = PreviousSources(result.Before, result.After),
            maskCategory = new { before = result.Before.Protection?.MaskCategory, after = result.After.Protection?.MaskCategory },
            tableRollup = plan is null
                ? null
                : new
                {
                    beforeClass = plan.Before.TableClass.ToCanonicalName(),
                    afterClass = plan.After.TableClass.ToCanonicalName(),
                    raised = plan.After.TableClass > plan.Before.TableClass,
                    coveringGrantsCount = plan.CoveringGrants
                }
        };

    private static object Project(ColumnClassificationState state) => new
    {
        codes = state.Codes.Select(static c => new { scope = c.Scope, code = c.Code, source = c.Source }).ToArray(),
        protection = state.Protection is null
            ? null
            : new { @class = state.Protection.Class?.ToCanonicalName(), mask = state.Protection.MaskCategory, source = state.Protection.Source }
    };

    private static string[] PreviousSources(ColumnClassificationState before, ColumnClassificationState after)
    {
        var sources = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var old in before.Codes)
        {
            if (!after.Codes.Contains(old))
            {
                sources.Add(old.Source);
            }
        }

        if (before.Protection is { Source: { } protectionSource } && before.Protection != after.Protection)
        {
            sources.Add(protectionSource);
        }

        return [.. sources];
    }

    private static DomainServiceResult<ColumnClassificationOutcome> ColumnNotFound() =>
        Fail(DomainServiceStatus.NotFound, ColumnNotFoundCode, ColumnNotFoundMessage);

    private static DomainServiceResult<ColumnClassificationOutcome> Fail(DomainServiceStatus status, string code, string message) =>
        new(status, ErrorCode: code, ErrorMessage: message);
}

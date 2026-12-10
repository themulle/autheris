namespace Autheris.Application.Policy.Classification;

using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Tenancy;

/// <summary>Outcome class of a classification administration use case.</summary>
public enum ClassificationAdminStatus
{
    Ok,
    NotFound,
    Forbidden,
    Invalid,
    Conflict,

    /// <summary>The <c>If-Match</c> precondition did not match the current version; nothing was written.</summary>
    PreconditionFailed
}

/// <summary>Result of a classification administration use case; failures carry a stable error code.</summary>
public sealed record ClassificationAdminResult<T>(
    ClassificationAdminStatus Status,
    T? Value = default,
    string? ErrorCode = null,
    string? Message = null)
{
    public bool IsOk => Status == ClassificationAdminStatus.Ok;
}

/// <summary>Factories of <see cref="ClassificationAdminResult{T}"/>.</summary>
public static class ClassificationAdminResults
{
    public static ClassificationAdminResult<T> Ok<T>(T value) => new(ClassificationAdminStatus.Ok, value);

    public static ClassificationAdminResult<T> Fail<T>(ClassificationAdminStatus status, string code, string message) =>
        new(status, default, code, message);
}

/// <summary>Stable error codes of the classification administration use cases.</summary>
public static class ClassificationAdminErrorCodes
{
    public const string ScopeForbidden = "CLASSIFICATION_SCOPE_FORBIDDEN";
    public const string AuthorityRequired = "CLASSIFICATION_AUTHORITY_REQUIRED";
    public const string NotFound = "CLASSIFICATION_NOT_FOUND";
    public const string ColumnNotFound = "CLASSIFICATION_COLUMN_NOT_FOUND";
    public const string UnknownClassification = "CLASSIFICATION_UNKNOWN";
    public const string Invalid = "CLASSIFICATION_INVALID";
    public const string InUse = "CLASSIFICATION_IN_USE";
}

/// <summary>Authenticated caller of a classification administration use case.</summary>
/// <param name="Tenant">Tenant resolved for the request.</param>
/// <param name="ActorSid">Authenticated actor identifier (never client supplied).</param>
/// <param name="IsClusterAdmin">Canonical cluster administrator (the only principal that may write <c>*</c> scope).</param>
/// <param name="IsGovernanceAdmin">Governance administrator of <paramref name="Tenant"/>.</param>
public sealed record ClassificationAdminCaller(
    TenantId Tenant,
    string ActorSid,
    bool IsClusterAdmin,
    bool IsGovernanceAdmin,
    bool IsContainerOwnerAuthorized = false);

/// <summary>Whether an administrative write targets the caller's tenant scope or the global <c>*</c> scope.</summary>
public enum ClassificationAdminScope
{
    Tenant,
    Global
}

public sealed record ClassificationDefinitionInput(
    string DisplayName,
    string? Description,
    string? ParentCode,
    int RestrictionRank,
    bool IsActive = true);

public sealed record MaskRuleInput(
    MaskFunction MaskFunction,
    string? ParamsJson,
    string? KeyRef,
    CatalogTextVisibility CatalogText = CatalogTextVisibility.Visible);

/// <summary>Administers the classification vocabulary, mask rules, column assignments and per-column overrides.</summary>
public interface IClassificationAdminService
{
    Task<ClassificationAdminResult<DataClassification>> GetClassificationAsync(
        ClassificationAdminCaller caller, string code, ClassificationAdminScope scope, CancellationToken ct = default);

    /// <summary>Lists the classifications the caller may read singly: the caller's tenant scope (with global rows) or the global scope.</summary>
    Task<ClassificationAdminResult<IReadOnlyList<DataClassification>>> ListClassificationsAsync(
        ClassificationAdminCaller caller, ClassificationAdminScope scope, CancellationToken ct = default);

    /// <param name="ifMatch">Entity tags (row versions) the write is conditional on; null writes unconditionally.</param>
    /// <param name="dryRun">Validates and authorizes exactly like the write and returns the row it would store, without writing.</param>
    Task<ClassificationAdminResult<DataClassification>> UpsertClassificationAsync(
        ClassificationAdminCaller caller, string code, ClassificationDefinitionInput input, ClassificationAdminScope scope,
        IReadOnlyList<string>? ifMatch = null, bool dryRun = false, CancellationToken ct = default);

    Task<ClassificationAdminResult<ClassificationMaskRule>> GetMaskRuleAsync(
        ClassificationAdminCaller caller, string code, ClassificationAdminScope scope, CancellationToken ct = default);

    Task<ClassificationAdminResult<ClassificationMaskRule>> UpsertMaskRuleAsync(
        ClassificationAdminCaller caller, string code, MaskRuleInput input, ClassificationAdminScope scope,
        IReadOnlyList<string>? ifMatch = null, bool dryRun = false, CancellationToken ct = default);

    /// <param name="code">Classification code, or <c>null</c> for the column-wide override (<c>_all</c>).</param>
    Task<ClassificationAdminResult<ColumnMaskOverride>> UpsertMaskOverrideAsync(
        ClassificationAdminCaller caller, string columnId, string? code, MaskRuleInput input, ClassificationAdminScope scope, CancellationToken ct = default);

    Task<ClassificationAdminResult<bool>> DeleteMaskOverrideAsync(
        ClassificationAdminCaller caller, string columnId, string? code, ClassificationAdminScope scope, CancellationToken ct = default);
}

/// <summary>
/// Default <see cref="IClassificationAdminService"/>. Scope isolation: the global <c>*</c> scope is writable by a
/// cluster administrator only, a tenant scope by that tenant's governance administrator, another tenant is invisible
/// (not found). Column assignment, removal and overrides additionally allow the owner or delegate of the column's table.
/// All writes go through <see cref="IClassificationRepository"/>, which flushes the catalog version immediately.
/// </summary>
public sealed class ClassificationAdminService(
    IClassificationRepository repository,
    ITableMetadataRepository tableMetadataRepository,
    IContainerOwnership? ownershipRepository = null,
    TimeProvider? timeProvider = null,
    IGovernanceDomainRepository? protectionRepository = null) : IClassificationAdminService
{
    private const string ColumnWideOverride = "_all";

    private readonly IClassificationRepository _repository = repository ?? throw new ArgumentNullException(nameof(repository));
    private readonly ITableMetadataRepository _tables = tableMetadataRepository ?? throw new ArgumentNullException(nameof(tableMetadataRepository));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public static string? ParseOverrideCode(string codeOrAll) =>
        string.Equals(codeOrAll, ColumnWideOverride, StringComparison.Ordinal) ? null : codeOrAll;

    public async Task<ClassificationAdminResult<DataClassification>> GetClassificationAsync(
        ClassificationAdminCaller caller, string code, ClassificationAdminScope scope, CancellationToken ct = default)
    {
        var resolved = ResolveVocabularyScope<DataClassification>(caller, scope, write: false);
        if (resolved.Failure is { } failure)
        {
            return failure;
        }

        if (!ClassificationHierarchyValidator.IsValidClassificationCode(code))
        {
            return Invalid<DataClassification>("The classification code is not valid.");
        }

        var row = await _repository.GetClassificationAsync(resolved.Scope!, code, ct).ConfigureAwait(false);
        return row is null
            ? NotFound<DataClassification>()
            : ClassificationAdminResults.Ok(row);
    }

    public async Task<ClassificationAdminResult<IReadOnlyList<DataClassification>>> ListClassificationsAsync(
        ClassificationAdminCaller caller, ClassificationAdminScope scope, CancellationToken ct = default)
    {
        var resolved = ResolveVocabularyScope<IReadOnlyList<DataClassification>>(caller, scope, write: false);
        if (resolved.Failure is { } failure)
        {
            return failure;
        }

        var rows = await _repository.GetClassificationsAsync(resolved.Scope!, includeInactive: true, ct).ConfigureAwait(false);
        return ClassificationAdminResults.Ok(rows);
    }

    public async Task<ClassificationAdminResult<DataClassification>> UpsertClassificationAsync(
        ClassificationAdminCaller caller, string code, ClassificationDefinitionInput input, ClassificationAdminScope scope,
        IReadOnlyList<string>? ifMatch = null, bool dryRun = false, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        var resolved = ResolveVocabularyScope<DataClassification>(caller, scope, write: true);
        if (resolved.Failure is { } failure)
        {
            return failure;
        }

        if (!ClassificationHierarchyValidator.IsValidClassificationCode(code))
        {
            return Invalid<DataClassification>("The classification code is not valid.");
        }

        // A tenant may adjust the texts and the active flag of a built-in code, never its rank or parent.
        if (resolved.Scope != ClassificationScopes.Global &&
            ClassificationAccessResolver.BuiltInCatalog(resolved.Scope!).Definitions.TryGetValue(code, out var builtIn) &&
            (builtIn.RestrictionRank != input.RestrictionRank ||
             !string.Equals(builtIn.ParentCode, input.ParentCode, StringComparison.Ordinal)))
        {
            return Invalid<DataClassification>("A tenant may not change the rank or parent of a built-in classification.");
        }

        var existing = await _repository.GetClassificationAsync(resolved.Scope!, code, ct).ConfigureAwait(false);
        if (!EntityTagMatch.Matches(ifMatch, existing is null ? null : EntityTag(existing.Version)))
        {
            return PreconditionFailed<DataClassification>();
        }

        // Retiring (deactivating) a category that a column classification or a mask category still names is refused: the columns
        // would otherwise be denied as unknown. A failing reference check throws, so the change is refused as well (fail closed).
        if (!input.IsActive && (existing is null || existing.IsActive) &&
            await IsReferencedAsync(resolved.Scope!, code, ct).ConfigureAwait(false))
        {
            return ClassificationAdminResults.Fail<DataClassification>(
                ClassificationAdminStatus.Conflict, ClassificationAdminErrorCodes.InUse, "The classification is still referenced by columns.");
        }

        var candidate = new DataClassification
        {
            Scope = resolved.Scope!,
            Code = code,
            DisplayName = input.DisplayName,
            Description = input.Description,
            ParentCode = input.ParentCode,
            RestrictionRank = input.RestrictionRank,
            IsActive = input.IsActive,
            Version = (existing?.Version ?? 0) + 1,
            UpdatedBy = caller.ActorSid,
            UpdatedAt = _time.GetUtcNow()
        };

        try
        {
            if (dryRun)
            {
                // The hierarchy check the store runs inside its write, against the same effective vocabulary.
                var scopeFilter = ClassificationScopes.IsGlobal(resolved.Scope!) ? null : resolved.Scope;
                var rows = await _repository.GetClassificationsAsync(scopeFilter, includeInactive: true, ct).ConfigureAwait(false);
                ClassificationHierarchyValidator.ValidateDefinition(candidate, EffectiveVocabulary(rows, resolved.Scope!));

                // GOV-3: a dry run carries the stored row's version (0: no row yet), never the prospective one, so its ETag names a real row.
                return ClassificationAdminResults.Ok(candidate with { Version = existing?.Version ?? 0 });
            }

            // A conditional write compares against the version read above, in the store's transaction: a writer in between makes it fail.
            var stored = await _repository.UpsertClassificationAsync(candidate, ifMatch is null ? null : existing?.Version ?? 0, ct).ConfigureAwait(false);
            return ClassificationAdminResults.Ok(stored);
        }
        catch (ResourcePreconditionFailedException)
        {
            return PreconditionFailed<DataClassification>();
        }
        catch (ArgumentException ex)
        {
            return Invalid<DataClassification>(ex.Message);
        }
    }

    public async Task<ClassificationAdminResult<ClassificationMaskRule>> GetMaskRuleAsync(
        ClassificationAdminCaller caller, string code, ClassificationAdminScope scope, CancellationToken ct = default)
    {
        var resolved = ResolveVocabularyScope<ClassificationMaskRule>(caller, scope, write: false);
        if (resolved.Failure is { } failure)
        {
            return failure;
        }

        if (!ClassificationHierarchyValidator.IsValidMaskRuleCode(code))
        {
            return Invalid<ClassificationMaskRule>("The classification code is not valid.");
        }

        var row = await _repository.GetClassificationMaskRuleAsync(resolved.Scope!, code, ct).ConfigureAwait(false);
        return row is null
            ? NotFound<ClassificationMaskRule>()
            : ClassificationAdminResults.Ok(row);
    }

    public async Task<ClassificationAdminResult<ClassificationMaskRule>> UpsertMaskRuleAsync(
        ClassificationAdminCaller caller, string code, MaskRuleInput input, ClassificationAdminScope scope,
        IReadOnlyList<string>? ifMatch = null, bool dryRun = false, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        var resolved = ResolveVocabularyScope<ClassificationMaskRule>(caller, scope, write: true);
        if (resolved.Failure is { } failure)
        {
            return failure;
        }

        if (!ClassificationHierarchyValidator.IsValidMaskRuleCode(code))
        {
            return Invalid<ClassificationMaskRule>("The classification code is not valid.");
        }

        var existing = await _repository.GetClassificationMaskRuleAsync(resolved.Scope!, code, ct).ConfigureAwait(false);
        if (!EntityTagMatch.Matches(ifMatch, existing is null ? null : EntityTag(existing.Version)))
        {
            return PreconditionFailed<ClassificationMaskRule>();
        }

        try
        {
            var candidate = new ClassificationMaskRule
            {
                Scope = resolved.Scope!,
                Code = code,
                MaskFunction = input.MaskFunction,
                ParamsJson = input.ParamsJson,
                KeyRef = input.KeyRef,
                CatalogText = input.CatalogText,
                Version = (existing?.Version ?? 0) + 1,
                UpdatedBy = caller.ActorSid,
                UpdatedAt = _time.GetUtcNow()
            };
            if (dryRun)
            {
                // GOV-3: the stored row's version (0: no row yet), never the prospective one.
                return ClassificationAdminResults.Ok(candidate with { Version = existing?.Version ?? 0 });
            }

            var stored = await _repository.UpsertClassificationMaskRuleAsync(candidate, ifMatch is null ? null : existing?.Version ?? 0, ct).ConfigureAwait(false);
            return ClassificationAdminResults.Ok(stored);
        }
        catch (ResourcePreconditionFailedException)
        {
            return PreconditionFailed<ClassificationMaskRule>();
        }
        catch (ArgumentException ex)
        {
            return Invalid<ClassificationMaskRule>(ex.Message);
        }
    }

    public async Task<ClassificationAdminResult<ColumnMaskOverride>> UpsertMaskOverrideAsync(
        ClassificationAdminCaller caller, string columnId, string? code, MaskRuleInput input, ClassificationAdminScope scope, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        var auth = await AuthorizeColumnAsync<ColumnMaskOverride>(caller, columnId, scope, ct).ConfigureAwait(false);
        if (auth.Failure is { } failure)
        {
            return failure;
        }

        if (code is not null && !await IsKnownActiveCodeAsync(auth.EffectiveTenant!, code, ct).ConfigureAwait(false))
        {
            return ClassificationAdminResults.Fail<ColumnMaskOverride>(
                ClassificationAdminStatus.Invalid, ClassificationAdminErrorCodes.UnknownClassification, "The classification is unknown or inactive.");
        }

        try
        {
            var stored = await _repository.UpsertColumnMaskOverrideAsync(new ColumnMaskOverride
            {
                Scope = auth.Scope!,
                TableColumnId = columnId,
                Code = code,
                MaskFunction = input.MaskFunction,
                ParamsJson = input.ParamsJson,
                KeyRef = input.KeyRef,
                CatalogText = input.CatalogText,
                UpdatedBy = caller.ActorSid,
                UpdatedAt = _time.GetUtcNow()
            }, ct).ConfigureAwait(false);
            return ClassificationAdminResults.Ok(stored);
        }
        catch (ArgumentException ex)
        {
            return Invalid<ColumnMaskOverride>(ex.Message);
        }
    }

    public async Task<ClassificationAdminResult<bool>> DeleteMaskOverrideAsync(
        ClassificationAdminCaller caller, string columnId, string? code, ClassificationAdminScope scope, CancellationToken ct = default)
    {
        var auth = await AuthorizeColumnAsync<bool>(caller, columnId, scope, ct).ConfigureAwait(false);
        if (auth.Failure is { } failure)
        {
            return failure;
        }

        if (code is not null && !ClassificationHierarchyValidator.IsValidClassificationCode(code))
        {
            return Invalid<bool>("The classification code is not valid.");
        }

        var removed = await _repository.DeleteColumnMaskOverrideAsync(auth.Scope!, columnId, code, ct).ConfigureAwait(false);
        return removed
            ? ClassificationAdminResults.Ok(true)
            : NotFound<bool>();
    }

    /// <summary>The strong entity tag of a classification or mask rule: its row version.</summary>
    public static string EntityTag(int version) => version.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static ClassificationAdminResult<T> PreconditionFailed<T>() =>
        ClassificationAdminResults.Fail<T>(ClassificationAdminStatus.PreconditionFailed, "PRECONDITION_FAILED", "The resource was changed in the meantime.");

    /// <summary>The global rows overlaid by the rows of <paramref name="scope"/>, as the store validates a definition against them.</summary>
    private static Dictionary<string, DataClassification> EffectiveVocabulary(IReadOnlyList<DataClassification> rows, string scope)
    {
        var map = new Dictionary<string, DataClassification>(StringComparer.Ordinal);
        foreach (var row in rows.Where(static r => ClassificationScopes.IsGlobal(r.Scope)))
        {
            map[row.Code] = row;
        }

        if (!ClassificationScopes.IsGlobal(scope))
        {
            foreach (var row in rows.Where(r => string.Equals(r.Scope, scope, StringComparison.Ordinal)))
            {
                map[row.Code] = row;
            }
        }

        return map;
    }

    private async ValueTask<bool> IsReferencedAsync(string scope, string code, CancellationToken ct)
    {
        if (await _repository.IsClassificationReferencedAsync(scope, code, ct).ConfigureAwait(false))
        {
            return true;
        }

        return protectionRepository is not null &&
               await protectionRepository.IsMaskCategoryReferencedAsync(
                   ClassificationScopes.IsGlobal(scope) ? (TenantId?)null : new TenantId(scope), code, ct).ConfigureAwait(false);
    }

    private async ValueTask<bool> IsKnownActiveCodeAsync(string tenant, string code, CancellationToken ct)
    {
        if (!ClassificationHierarchyValidator.IsValidClassificationCode(code))
        {
            return false;
        }

        var defs = await _repository.GetClassificationsAsync(tenant, includeInactive: true, ct).ConfigureAwait(false);
        var catalog = defs.Count == 0
            ? ClassificationAccessResolver.BuiltInCatalog(tenant)
            : ClassificationAccessResolver.BuildCatalog(tenant, defs, []);
        return catalog.Definitions.TryGetValue(code, out var def) && def.IsActive;
    }

    private static (string? Scope, string? EffectiveTenant, ClassificationAdminResult<T>? Failure) ResolveVocabularyScope<T>(
        ClassificationAdminCaller caller, ClassificationAdminScope scope, bool write)
    {
        if (!caller.IsClusterAdmin && !caller.IsGovernanceAdmin)
        {
            return (null, null, Forbidden<T>(ClassificationAdminErrorCodes.AuthorityRequired, "Governance administrator authority is required."));
        }

        if (scope == ClassificationAdminScope.Global)
        {
            return write && !caller.IsClusterAdmin
                ? (null, null, Forbidden<T>(ClassificationAdminErrorCodes.ScopeForbidden, "Only a cluster administrator may write the global scope."))
                : (ClassificationScopes.Global, caller.Tenant.Value, null);
        }

        // The target is always the caller's request tenant (own tenant, or the header tenant of a ClusterAdmin).
        var own = caller.Tenant.Value;
        return ClassificationScopes.IsValidTenantScope(own)
            ? (own, own, null)
            : (null, null, Invalid<T>("The tenant is not valid."));
    }

    private async ValueTask<(string? Scope, string? EffectiveTenant, ClassificationAdminResult<T>? Failure)> AuthorizeColumnAsync<T>(
        ClassificationAdminCaller caller, string columnId, ClassificationAdminScope scope, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(columnId))
        {
            return (null, null, Invalid<T>("The column id is required."));
        }

        if (scope == ClassificationAdminScope.Global && !caller.IsClusterAdmin)
        {
            return (null, null, Forbidden<T>(ClassificationAdminErrorCodes.ScopeForbidden, "Only a cluster administrator may write the global scope."));
        }

        var table = await _repository.GetTableIdentifierByColumnIdAsync(columnId, ct).ConfigureAwait(false);
        if (table is null)
        {
            return (null, null, ColumnNotFound<T>());
        }

        if (!caller.IsClusterAdmin)
        {
            var meta = await _tables.GetTableMetadataAsync(table.Value, ct).ConfigureAwait(false);
            if (meta is null)
            {
                return (null, null, ColumnNotFound<T>());
            }

            var owner = meta.OwnerTenantId;
            if (!string.IsNullOrWhiteSpace(owner)
                && !ClassificationScopes.IsGlobal(owner)
                && !string.Equals(owner, caller.Tenant.Value, StringComparison.Ordinal))
            {
                return (null, null, ColumnNotFound<T>());
            }
        }

        if (!caller.IsClusterAdmin && !caller.IsGovernanceAdmin && !caller.IsContainerOwnerAuthorized)
        {
            var authorized = ownershipRepository is not null
                && !string.IsNullOrWhiteSpace(caller.ActorSid)
                && await ownershipRepository.IsAuthorizedApproverForTableAsync(table.Value, new Sid(caller.ActorSid), ct).ConfigureAwait(false);
            if (!authorized)
            {
                return (null, null, Forbidden<T>(ClassificationAdminErrorCodes.AuthorityRequired, "Data owner, delegate or governance administrator authority is required."));
            }
        }

        var tenant = caller.Tenant.Value;
        if (scope == ClassificationAdminScope.Tenant && !ClassificationScopes.IsValidTenantScope(tenant))
        {
            return (null, null, Invalid<T>("The tenant is not valid."));
        }

        return (scope == ClassificationAdminScope.Global ? ClassificationScopes.Global : tenant, tenant, null);
    }

    private static ClassificationAdminResult<T> Forbidden<T>(string code, string message) =>
        ClassificationAdminResults.Fail<T>(ClassificationAdminStatus.Forbidden, code, message);

    private static ClassificationAdminResult<T> NotFound<T>() =>
        ClassificationAdminResults.Fail<T>(ClassificationAdminStatus.NotFound, ClassificationAdminErrorCodes.NotFound, "The resource was not found.");

    private static ClassificationAdminResult<T> ColumnNotFound<T>() =>
        ClassificationAdminResults.Fail<T>(ClassificationAdminStatus.NotFound, ClassificationAdminErrorCodes.ColumnNotFound, "The column was not found.");

    private static ClassificationAdminResult<T> Invalid<T>(string message) =>
        ClassificationAdminResults.Fail<T>(ClassificationAdminStatus.Invalid, ClassificationAdminErrorCodes.Invalid, message);
}

namespace Autheris.Application.Products.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

/// <summary>
/// Git synchronisation of data products. The repository state is validated as a whole before anything is written: the first violation
/// (file rules, the same creation authority, lineage, hash and base-object checks as a REST PUT, a product owner equal to the sync
/// identity) rejects the commit and writes nothing. The sync never creates grants, a deletion in the repository retires the product and
/// never deletes it, drift (a product that is not Git-managed, a changed owner, a stored hash that differs from its history) is reported
/// and never overwritten. The load settings and the description of a Git product belong to the product owner after creation.
/// Every result is audited with the commit id and counts, never with file content.
/// </summary>
public sealed partial class ProductSyncService(
    DataProductService products,
    IDataProductRepository repository,
    IAuditWriter audit,
    IProcedureRegistry? procedures = null,
    TimeProvider? timeProvider = null,
    ProcedureDefinitionLoader? procedureLoader = null,
    IProcedureDefinitionRepository? procedureRepository = null,
    ITableMetadataRepository? tableMetadata = null,
    IVirtualFilterSnapshotProvider? virtualFilters = null,
    IGovernanceDomainRepository? domains = null,
    IGovernanceWriteInvalidator? writeInvalidator = null,
    ILogger<ProductSyncService>? logger = null)
{
    /// <summary>A retirement is final (the name stays taken), so one commit retires only a bounded number of products.</summary>
    internal const int MaxRetirementsPerSync = 25;

    private const int DefaultPageSize = 200;
    private const int DefaultMaxPages = 50;

    /// <summary>Page size and page limit of the drift and retirement scan (fixed limits of the gateway, set per instance by tests only).</summary>
    internal int ScanPageSize { get; init; } = DefaultPageSize;

    internal int ScanMaxPages { get; init; } = DefaultMaxPages;

    private readonly DataProductService _products = products ?? throw new ArgumentNullException(nameof(products));
    private readonly IDataProductRepository _repository = repository ?? throw new ArgumentNullException(nameof(repository));
    private readonly IAuditWriter _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly IProcedureRegistry? _procedures = procedures;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly ProcedureDefinitionLoader? _procedureLoader = procedureLoader;
    private readonly IProcedureDefinitionRepository? _procedureRepository = procedureRepository;
    private readonly ITableMetadataRepository? _tableMetadata = tableMetadata;
    private readonly IVirtualFilterSnapshotProvider? _virtualFilters = virtualFilters;
    private readonly IGovernanceDomainRepository? _domains = domains;
    private readonly IGovernanceWriteInvalidator? _writeInvalidator = writeInvalidator;
    private readonly ILogger<ProductSyncService>? _logger = logger;

    [GeneratedRegex(@"\A[0-9a-fA-F]{7,64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex CommitRegex();

    private sealed class DomainLookupCache
    {
        public Dictionary<Guid, GovernanceDomain?> ById { get; } = [];
        public IReadOnlyList<GovernanceDomain>? AllDomains { get; set; }
    }

    private sealed record Work(
        ProductSyncItem Item,
        ProductSyncEntry? Entry,
        ProductPutRequest? Put,
        IReadOnlyList<ProductSyncClassification> Classify,
        ProcedureValidationResult? ProcedureValidation = null,
        bool IsRetiredProcedure = false,
        DataProduct? Existing = null,
        GovernanceDomain? TargetDomain = null,
        Guid? PreviousDomainId = null,
        bool DomainChanged = false,
        bool NeedsProductWrite = true);

    private sealed record BuildOutcome(
        IReadOnlyList<Work> Work,
        IReadOnlyList<string> Warnings,
        string PlanHash,
        int RetirementCount,
        bool HasExplicitRemovalInstructions,
        string CommitScope,
        IReadOnlyDictionary<string, Autheris.Application.Common.PersistedGitCommitInfo> PersistedCommitByScope);

    /// <summary>Validates the commit and reports what an apply would do; nothing is written.</summary>
    public async Task<ProductSyncResult> PlanAsync(ProductSyncRequest request, CancellationToken ct = default)
    {
        var outcome = await BuildAsync(request, ct).ConfigureAwait(false);
        return new ProductSyncResult(
            request.Commit,
            false,
            outcome.Work.Select(static w => w.Item).ToList(),
            outcome.PlanHash,
            outcome.Warnings);
    }

    /// <summary>Applies the commit: creates and changes the declared products, retires the removed ones, skips drift.</summary>
    public async Task<ProductSyncResult> ApplyAsync(ProductSyncRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        await using var tenantLock = request.Caller is not null && !string.IsNullOrWhiteSpace(request.Caller.Tenant.Value)
            ? await GitSyncTenantLock.Shared.AcquireAsync(request.Caller.Tenant.Value, ct).ConfigureAwait(false)
            : null;

        var outcome = await BuildAsync(request, ct).ConfigureAwait(false);
        await VerifyPlanHashForApplyAsync(request, outcome, ct).ConfigureAwait(false);

        var work = outcome.Work;
        var caller = request.Caller!;
        var compensations = new List<Func<Task>>();
        try
        {
            foreach (var w in work)
            {
                if (!w.NeedsProductWrite && w.Existing is not null && w.Put is not null &&
                    w.Item.Action is ProductSyncAction.Unchanged or ProductSyncAction.Change &&
                    !string.Equals(TryGetSourceMetaValue(w.Existing.SourceMeta, GitCommitMetaKey), request.Commit.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    await AdvanceCommitHeadAsync(caller, w, compensations, ct).ConfigureAwait(false);
                }

                switch (w.Item.Action)
                {
                    case ProductSyncAction.Create or ProductSyncAction.Change when w.NeedsProductWrite || w.DomainChanged:
                        await ApplyUpsertWorkAsync(caller, request.Commit, w, compensations, ct).ConfigureAwait(false);
                        break;
                    case ProductSyncAction.Retire:
                        await ApplyRetireWorkAsync(caller, request.Commit, w, compensations, ct).ConfigureAwait(false);
                        break;
                }
            }
        }
        catch (ProductException ex)
        {
            var compensationFailed = await RunCompensationsAsync(compensations).ConfigureAwait(false);
            await AuditAsync(AuditEventTypes.ProductSyncRejected, request, "ERROR", new { phase = "apply", code = ex.Code, compensation_failed = compensationFailed }, ct).ConfigureAwait(false);
            throw;
        }
        catch (Exception ex)
        {
            var compensationFailed = await RunCompensationsAsync(compensations).ConfigureAwait(false);
            if (ex is not OperationCanceledException)
            {
                await AuditAsync(AuditEventTypes.ProductSyncRejected, request, "ERROR", new { phase = "apply", code = ex.GetType().Name, compensation_failed = compensationFailed }, ct).ConfigureAwait(false);
            }

            throw;
        }

        var result = new ProductSyncResult(
            request.Commit,
            true,
            work.Select(static w => w.Item).ToList(),
            outcome.PlanHash,
            outcome.Warnings);
        var declassified = work.Sum(static w => w.Classify.Count(static c => c.Class != ProductColumnClass.PiiMasked)) +
                           work.Where(static w => w.Item.Action is ProductSyncAction.Create or ProductSyncAction.Change).Sum(static w => w.Entry?.Procedure?.ClearedResultColumns.Count ?? 0);
        try
        {
            await AuditAsync(
                AuditEventTypes.ProductSyncApplied, request, "ALLOW",
                new
                {
                    planHash = outcome.PlanHash,
                    created = result.Count(ProductSyncAction.Create),
                    changed = result.Count(ProductSyncAction.Change),
                    unchanged = result.Count(ProductSyncAction.Unchanged),
                    retired = result.Count(ProductSyncAction.Retire),
                    drift = result.Count(ProductSyncAction.Drift),
                    declassifiedColumns = declassified,
                    syncOriginated = true
                }, ct).ConfigureAwait(false);
        }
        catch
        {
            await RunCompensationsAsync(compensations).ConfigureAwait(false);
            throw;
        }

        return result;
    }

    private async Task VerifyPlanHashForApplyAsync(ProductSyncRequest request, BuildOutcome outcome, CancellationToken ct)
    {
        var requiresPlanHash = request.RequirePlanHash || outcome.RetirementCount > 0 || outcome.HasExplicitRemovalInstructions;
        if (request.PlanHash is null)
        {
            if (requiresPlanHash)
            {
                await AuditPlanVerificationRejectionAsync(request, ProductSyncReasons.PlanHashRequired, ct).ConfigureAwait(false);
                throw new ProductSyncRejectedException(ProductSyncReasons.PlanHashRequired);
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(request.PlanHash))
        {
            var reason = requiresPlanHash ? ProductSyncReasons.PlanHashRequired : ProductSyncReasons.PlanHashMismatch;
            await AuditPlanVerificationRejectionAsync(request, reason, ct).ConfigureAwait(false);
            throw new ProductSyncRejectedException(reason);
        }

        if (!FixedTimeHexEquals(request.PlanHash, outcome.PlanHash))
        {
            await AuditPlanVerificationRejectionAsync(request, ProductSyncReasons.PlanHashMismatch, ct).ConfigureAwait(false);
            throw new ProductSyncRejectedException(ProductSyncReasons.PlanHashMismatch);
        }
    }

    private Task AuditPlanVerificationRejectionAsync(ProductSyncRequest request, string reason, CancellationToken ct) =>
        AuditAsync(AuditEventTypes.ProductSyncRejected, request, "DENY", new { phase = "plan_verify", reason }, ct);

    private async Task<BuildOutcome> BuildAsync(ProductSyncRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            return await BuildCoreAsync(request, ct).ConfigureAwait(false);
        }
        catch (ProductSyncRejectedException ex)
        {
            await AuditAsync(AuditEventTypes.ProductSyncRejected, request, "DENY", new { phase = "validate", reason = ex.Reason, file = ex.FileIndex, code = ex.ProductCode }, ct).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<BuildOutcome> BuildCoreAsync(ProductSyncRequest request, CancellationToken ct)
    {
        var caller = request.Caller;
        if (caller is null || !caller.ViaSyncPath || string.IsNullOrWhiteSpace(caller.Tenant.Value))
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.NotAllowed);
        }

        if (string.IsNullOrEmpty(request.Commit) || !CommitRegex().IsMatch(request.Commit))
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.CommitInvalid);
        }

        var normalizedRepo = NormalizeRepository(request.Repository);
        var (retireTokens, retireProductRefs) = ParseRetireTargets(request.Retire);
        var entries = ProductSyncFileParser.Parse(request.Files ?? []);

        if (entries.Count == 0 && !request.AllowEmpty && retireTokens.Count == 0 && !request.RemoveAll)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.EmptyCommit);
        }

        if (request.RemoveAll && normalizedRepo is null)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.RepositoryRequired);
        }

        if (entries.Count > 0 && normalizedRepo is not null && retireTokens.Contains(normalizedRepo))
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.FieldInvalid);
        }

        var warnings = new List<string>();
        var work = new List<Work>(entries.Count);
        var domainCache = new DomainLookupCache();
        VirtualFilterSnapshot? filterSnapshot = null;
        var snapshotLoaded = false;
        foreach (var entry in entries)
        {
            if (retireProductRefs.ContainsKey((entry.Schema, entry.Name)))
            {
                throw new ProductSyncRejectedException(ProductSyncReasons.FieldInvalid, entry.FileIndex);
            }

            if (entry.Procedure is not null && !snapshotLoaded && _virtualFilters is not null)
            {
                filterSnapshot = await _virtualFilters.GetAsync(ct).ConfigureAwait(false);
                snapshotLoaded = true;
            }

            work.Add(await PlanEntryAsync(caller, entry, request.Commit, normalizedRepo, filterSnapshot, domainCache, ct).ConfigureAwait(false));
        }

        var declared = entries.Select(static e => (e.Schema, e.Name)).ToHashSet();
        var persistedByScope = new Dictionary<string, Autheris.Application.Common.PersistedGitCommitInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var w in work)
        {
            AccumulatePersistedCommitInfo(persistedByScope, w.Existing);
        }

        var retirements = new List<Work>();
        var matchedRetireTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var after = (string?)null;
        var exhausted = false;
        for (var page = 0; page < ScanMaxPages; page++)
        {
            var batch = await _repository.ListProductsAsync(caller.Tenant, after, ScanPageSize, ct).ConfigureAwait(false);
            foreach (var p in batch)
            {
                AccumulatePersistedCommitInfo(persistedByScope, p);
                if (p.Status == DataProductStatus.Retired || declared.Contains((p.Schema, p.Name)))
                {
                    continue;
                }

                var pRepo = GetRepository(p);
                var matchedProductRef = retireProductRefs.TryGetValue((p.Schema, p.Name), out var explicitRefToken);
                var matchedRepoRef = pRepo is not null && retireTokens.Contains(pRepo);

                if (matchedProductRef || matchedRepoRef)
                {
                    if (p.ManagedBy is null)
                    {
                        if (matchedProductRef)
                        {
                            matchedRetireTokens.Add(explicitRefToken!);
                            warnings.Add($"Product '{p.Schema}.{p.Name}' is not Git-managed and was skipped.");
                        }

                        continue;
                    }

                    if (pRepo is not null && !string.Equals(pRepo, normalizedRepo, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new ProductSyncRejectedException(ProductSyncReasons.RepositoryMismatch);
                    }

                    if (matchedProductRef)
                    {
                        matchedRetireTokens.Add(explicitRefToken!);
                    }

                    if (matchedRepoRef)
                    {
                        matchedRetireTokens.Add(pRepo!);
                    }

                    retirements.Add(new Work(
                        new ProductSyncItem(p.Schema, p.Name, ProductSyncAction.Retire),
                        null,
                        null,
                        [],
                        null,
                        IsRetiredProcedure: p.Kind == DataProductKind.Procedure,
                        Existing: p));
                }
                else if (p.ManagedBy is not null &&
                         (entries.Count > 0 || request.RemoveAll) &&
                         normalizedRepo is not null &&
                         pRepo is not null &&
                         string.Equals(pRepo, normalizedRepo, StringComparison.OrdinalIgnoreCase))
                {
                    retirements.Add(new Work(
                        new ProductSyncItem(p.Schema, p.Name, ProductSyncAction.Retire),
                        null,
                        null,
                        [],
                        null,
                        IsRetiredProcedure: p.Kind == DataProductKind.Procedure,
                        Existing: p));
                }
            }

            if (batch.Count < ScanPageSize)
            {
                exhausted = true;
                break;
            }

            after = $"{batch[^1].Schema}/{batch[^1].Name}";
        }

        if (!exhausted)
        {
            // never a silent partial scan: products beyond the limit would escape the drift and retirement check
            throw new ProductSyncRejectedException(ProductSyncReasons.TooManyProducts);
        }

        if (retirements.Count > MaxRetirementsPerSync)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.TooManyRetirements);
        }

        foreach (var token in retireTokens.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (!matchedRetireTokens.Contains(token))
            {
                warnings.Add($"No active Git-managed data product matched retire target '{token}'.");
            }
        }

        var commitScope = ResolveCommitScope(normalizedRepo);
        ValidateCommitOrderOrThrow(commitScope, request, persistedByScope);
        for (var i = 0; i < work.Count; i++)
        {
            if (work[i].Put is { } put)
            {
                work[i] = work[i] with
                {
                    Put = EnrichPutSourceMeta(put, commitScope, request.Commit, request.CommitTimestamp, persistedByScope)
                };
            }
        }

        work.AddRange(retirements);
        var planHash = ComputePlanHash(caller.Tenant, request.Commit, normalizedRepo, request.AllowEmpty, request.RemoveAll, retireTokens, work);
        var hasExplicitRemovals = retireTokens.Count > 0 || request.RemoveAll;
        return new BuildOutcome(work, warnings, planHash, retirements.Count, hasExplicitRemovals, commitScope, persistedByScope);
    }

    private async Task<Work> PlanEntryAsync(
        ProductCaller caller,
        ProductSyncEntry entry,
        string commit,
        string? normalizedRepo,
        VirtualFilterSnapshot? filterSnapshot,
        DomainLookupCache domainCache,
        CancellationToken ct)
    {
        ProcedureValidationResult? procedureValidation = null;
        var resolvedEntry = entry;
        var procedureChanged = false;
        if (entry.Procedure is not null)
        {
            var (validatedDef, validation) = await ValidateProcedureAsync(entry, filterSnapshot, ct).ConfigureAwait(false);
            validatedDef = validatedDef with { TenantId = caller.Tenant.Value };
            resolvedEntry = entry with { Procedure = validatedDef };
            procedureValidation = validation;

            if (_procedureRepository is not null)
            {
                var persisted = await _procedureRepository.GetAsync(caller.Tenant, entry.Name, ct).ConfigureAwait(false);
                procedureChanged = persisted is null ||
                                   !string.Equals(persisted.State, SyncedProcedureStates.Active, StringComparison.Ordinal) ||
                                   !string.Equals(persisted.YamlHash, entry.RawYamlHash, StringComparison.Ordinal);
            }
            else if (_procedures is not null)
            {
                procedureChanged = !_procedures.TryGet(caller.Tenant, validatedDef.Name, out _);
            }
        }

        GovernanceDomain? targetDomain = null;
        if (resolvedEntry.Domain is not null)
        {
            targetDomain = await ResolveDomainAsync(caller.Tenant, resolvedEntry.Domain, resolvedEntry.FileIndex, domainCache, ct).ConfigureAwait(false);
        }

        var existing = await _repository.GetProductAsync(caller.Tenant, resolvedEntry.Schema, resolvedEntry.Name, ct).ConfigureAwait(false);
        if (existing is not null && await DriftReasonAsync(caller, resolvedEntry, existing, normalizedRepo, ct).ConfigureAwait(false) is { } drift)
        {
            return new Work(new ProductSyncItem(resolvedEntry.Schema, resolvedEntry.Name, ProductSyncAction.Drift, drift), resolvedEntry, null, [], Existing: existing);
        }

        // The load settings and the description of an existing Git product belong to its product owner.
        var syncSourceMeta = BuildSyncSourceMeta(existing?.SourceMeta, commit, normalizedRepo);
        var put = new ProductPutRequest(
            caller, resolvedEntry.Schema, resolvedEntry.Name, resolvedEntry.Kind, resolvedEntry.Definition, resolvedEntry.Owner,
            existing?.Load ?? resolvedEntry.Load, resolvedEntry.Limits ?? existing?.Limits, existing?.Description ?? resolvedEntry.Description, DryRun: true,
            Visibility: resolvedEntry.Visibility,
            Procedure: resolvedEntry.Procedure,
            SourceMeta: syncSourceMeta);
        DataProduct planned;
        try
        {
            planned = await _products.PutAsync(put, ct).ConfigureAwait(false);
        }
        catch (ProductException ex)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.FieldInvalid, resolvedEntry.FileIndex, ex.Code);
        }

        var classify = PlanClassification(resolvedEntry, planned, caller);
        var visibilityChanged = existing is not null &&
                                existing.Visibility.NormalizeOrOnRequest() != planned.Visibility.NormalizeOrOnRequest();

        Guid? previousDomainId = null;
        var domainChanged = false;
        if (targetDomain is not null)
        {
            if (existing is not null)
            {
                var currentContainer = await _domains!.GetContainerForTableAsync(caller.Tenant, existing.Id, ct).ConfigureAwait(false);
                if (currentContainer.IsValid &&
                    currentContainer.Container.Kind == ContainerKind.Domain &&
                    currentContainer.Container.Id != Guid.Empty)
                {
                    previousDomainId = currentContainer.Container.Id;
                }

                domainChanged = previousDomainId != targetDomain.Id;
            }
            else
            {
                domainChanged = true;
            }
        }

        var repositoryBackfillNeeded = existing is not null && GetRepository(existing) is null && normalizedRepo is not null;
        var needsProductWrite = existing is null ||
                                existing.DefinitionHash != planned.DefinitionHash ||
                                existing.Limits != planned.Limits ||
                                visibilityChanged ||
                                classify.Count > 0 ||
                                procedureChanged ||
                                repositoryBackfillNeeded;
        var unchanged = !needsProductWrite && !domainChanged;
        var action = existing is null ? ProductSyncAction.Create : unchanged ? ProductSyncAction.Unchanged : ProductSyncAction.Change;
        return new Work(
            new ProductSyncItem(resolvedEntry.Schema, resolvedEntry.Name, action),
            resolvedEntry,
            put,
            classify,
            procedureValidation,
            Existing: existing,
            TargetDomain: targetDomain,
            PreviousDomainId: previousDomainId,
            DomainChanged: domainChanged,
            NeedsProductWrite: needsProductWrite);
    }

    private static string? TryGetSourceMetaValue(IReadOnlyDictionary<string, string>? meta, string key) =>
        meta is not null && meta.TryGetValue(key, out var value) ? value : null;

    /// <summary>Persists the new commit head for a product without a content write, including domain-only changes (meta-only, no version bump); compensation restores the previous row.</summary>
    private async Task AdvanceCommitHeadAsync(ProductCaller caller, Work w, List<Func<Task>> compensations, CancellationToken ct)
    {
        var existing = w.Existing!;
        var updated = await _products.UpdateSyncSourceMetaAsync(existing, w.Put!.SourceMeta!, ct).ConfigureAwait(false);
        compensations.Add(() => _products.RollbackReplacedOrThrowAsync(existing, updated.Version, removeVersion: null, caller.Sid));
    }

    private async Task ApplyUpsertWorkAsync(
        ProductCaller caller,
        string commit,
        Work w,
        List<Func<Task>> compensations,
        CancellationToken ct)
    {
        var existing = w.Existing;
        SyncedProcedureDefinition? previousProcRow = null;
        RegisteredProcedure? previousRegistered = null;
        var hasProcedure = w.NeedsProductWrite && w.Entry?.Procedure is { } && w.Entry.RawYaml is not null && w.Entry.RawYamlHash is not null;
        var managesRegistry = hasProcedure && _procedures is not null && _procedureLoader?.IsDirectoryManaged(w.Entry!.Procedure!.Name) != true;

        if (hasProcedure)
        {
            if (_procedureRepository is not null)
            {
                previousProcRow = await _procedureRepository.GetAsync(caller.Tenant, w.Item.Name, ct).ConfigureAwait(false);
            }

            if (managesRegistry)
            {
                _procedures!.TryGet(caller.Tenant, w.Entry!.Procedure!.Name, out previousRegistered);
                if (previousRegistered?.Definition.TenantId is null)
                {
                    previousRegistered = null;
                }
            }
        }

        DataProduct stored;
        if (w.NeedsProductWrite)
        {
            stored = await _products.PutAsync(w.Put! with { DryRun = false }, ct).ConfigureAwait(false);
            var latestVersion = stored.Version;
            var putVersion = stored.Version;
            var definitionChanged = existing is null ||
                                    !string.Equals(existing.DefinitionHash, stored.DefinitionHash, StringComparison.Ordinal) ||
                                    existing.BaseObjects.Count != stored.BaseObjects.Count ||
                                    !existing.BaseObjects.All(stored.BaseObjects.Contains);

            if (existing is null)
            {
                compensations.Add(() => _products.RollbackCreatedAsync(stored, latestVersion, caller.Sid, w.Entry?.Procedure));
            }
            else
            {
                compensations.Add(() => _products.RollbackReplacedOrThrowAsync(existing, latestVersion, definitionChanged ? putVersion : null, caller.Sid, previousRegistered?.Definition));
            }

            foreach (var c in w.Classify)
            {
                var classified = await _products.ClassifyColumnAsync(caller, w.Item.Schema, w.Item.Name, c.Column, c.Class, c.Reason, ct).ConfigureAwait(false);
                latestVersion = classified.Version;
            }
        }
        else
        {
            stored = existing!;
        }

        if (w.DomainChanged && w.TargetDomain is not null)
        {
            await _domains!.AssignTablesAsync(caller.Tenant, w.TargetDomain.Id, [stored.Id], caller.Sid, ct).ConfigureAwait(false);
            var productId = stored.Id;
            var previousDomainId = w.PreviousDomainId;
            compensations.Add(() => RestoreDomainAssignmentAsync(caller.Tenant, productId, previousDomainId, caller.Sid));
            await AuditDomainAssignmentAsync(caller, w.TargetDomain, productId, ct).ConfigureAwait(false);
            if (!w.NeedsProductWrite && _writeInvalidator is not null)
            {
                await _writeInvalidator.InvalidateWideAsync(caller.Tenant, ct: ct).ConfigureAwait(false);
            }
        }

        if (hasProcedure)
        {
            var proc = w.Entry!.Procedure!;
            var now = _time.GetUtcNow();
            if (_procedureRepository is not null)
            {
                await _procedureRepository.UpsertAsync(new SyncedProcedureDefinition(
                    TenantId: caller.Tenant,
                    Name: w.Item.Name,
                    YamlContent: w.Entry.RawYaml!,
                    YamlHash: w.Entry.RawYamlHash!,
                    DdlHash: proc.DdlHash,
                    ProductSchema: w.Item.Schema,
                    ProductName: w.Item.Name,
                    ProcedureName: proc.ProcedureName,
                    DataSource: proc.DataSource!,
                    Origin: SyncedProcedureOrigins.Git,
                    State: SyncedProcedureStates.Active,
                    CommitSha: commit,
                    CreatedAt: now,
                    UpdatedAt: now), ct).ConfigureAwait(false);

                compensations.Add(previousProcRow is not null
                    ? () => _procedureRepository.UpsertAsync(previousProcRow, CancellationToken.None)
                    : () => _procedureRepository.DeleteAsync(caller.Tenant, w.Item.Name, CancellationToken.None));
            }

            if (managesRegistry)
            {
                _procedures!.Register(caller.Tenant, proc);
                if (w.ProcedureValidation is not null)
                {
                    _procedures.TryMarkActive(proc, w.ProcedureValidation);
                }

                compensations.Add(() =>
                {
                    RestoreRegisteredProcedure(_procedures!, caller.Tenant, proc.Name, previousRegistered);
                    return Task.CompletedTask;
                });
            }
        }
    }

    private async Task<GovernanceDomain> ResolveDomainAsync(
        TenantId tenant,
        string domainRef,
        int fileIndex,
        DomainLookupCache cache,
        CancellationToken ct)
    {
        if (_domains is null)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.DomainUnknown, fileIndex);
        }

        var trimmed = domainRef.Trim();
        if (Guid.TryParse(trimmed, out var domainId))
        {
            if (domainId == Guid.Empty)
            {
                throw new ProductSyncRejectedException(ProductSyncReasons.DomainUnknown, fileIndex);
            }

            if (!cache.ById.TryGetValue(domainId, out var byId))
            {
                byId = await _domains.GetAsync(tenant, domainId, ct).ConfigureAwait(false);
                cache.ById[domainId] = byId;
            }

            if (byId is null || byId.Tenant != tenant || byId.IsSystemUnassigned)
            {
                throw new ProductSyncRejectedException(ProductSyncReasons.DomainUnknown, fileIndex);
            }

            return byId;
        }

        if (cache.AllDomains is null)
        {
            const int maxPages = 20;
            var loaded = new List<GovernanceDomain>();
            var offset = 0;
            for (var page = 0; page < maxPages; page++)
            {
                var batch = await _domains.ListAsync(tenant, IGovernanceDomainRepository.MaxPageSize, offset, ct).ConfigureAwait(false);
                if (batch.Count == 0)
                {
                    break;
                }

                loaded.AddRange(batch);
                if (batch.Count < IGovernanceDomainRepository.MaxPageSize)
                {
                    break;
                }

                offset += batch.Count;
            }

            cache.AllDomains = loaded;
        }

        var candidates = cache.AllDomains
            .Where(d => d.Tenant == tenant && !d.IsSystemUnassigned)
            .ToList();
        var exact = candidates.FirstOrDefault(d => string.Equals(d.Name, trimmed, StringComparison.Ordinal));
        if (exact is not null)
        {
            return exact;
        }

        var ciMatches = candidates
            .Where(d => string.Equals(d.Name, trimmed, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (ciMatches.Count == 1)
        {
            return ciMatches[0];
        }

        throw new ProductSyncRejectedException(ProductSyncReasons.DomainUnknown, fileIndex);
    }

    private async Task RestoreDomainAssignmentAsync(TenantId tenant, Guid productId, Guid? previousDomainId, Sid actor)
    {
        if (_domains is null)
        {
            return;
        }

        if (previousDomainId is { } prevId && prevId != Guid.Empty)
        {
            await _domains.AssignTablesAsync(tenant, prevId, [productId], actor, CancellationToken.None).ConfigureAwait(false);
        }
        else
        {
            await _domains.EnsureUnassignedAsync(tenant, CancellationToken.None).ConfigureAwait(false);
            await _domains.AssignTablesAsync(tenant, Guid.Empty, [productId], actor, CancellationToken.None).ConfigureAwait(false);
        }

        if (_writeInvalidator is not null)
        {
            await _writeInvalidator.InvalidateWideAsync(tenant, ct: CancellationToken.None).ConfigureAwait(false);
        }
    }

    private Task AuditDomainAssignmentAsync(ProductCaller caller, GovernanceDomain domain, Guid productId, CancellationToken ct) =>
        _audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.GovernanceDomainChanged,
            TenantId = caller.Tenant,
            ActorSid = caller.Sid,
            TargetTable = $"domain:{domain.Id:D}",
            Decision = "ALLOW",
            DetailsJson = JsonSerializer.Serialize(new
            {
                action = "tables_assigned",
                domainId = domain.Id,
                domainName = domain.Name,
                tableCount = 1,
                tableIds = new[] { productId },
                syncOriginated = true
            }),
            OccurredAt = _time.GetUtcNow()
        }, ct);

    private async Task ApplyRetireWorkAsync(
        ProductCaller caller,
        string commit,
        Work w,
        List<Func<Task>> compensations,
        CancellationToken ct)
    {
        var beforeRetire = await _repository.GetProductAsync(caller.Tenant, w.Item.Schema, w.Item.Name, ct).ConfigureAwait(false);
        SyncedProcedureDefinition? previousProcRow = null;
        RegisteredProcedure? previousRegistered = null;
        var managesRegistry = w.IsRetiredProcedure && _procedures is not null && _procedureLoader?.IsDirectoryManaged(w.Item.Name) != true;

        if (w.IsRetiredProcedure)
        {
            if (_procedureRepository is not null)
            {
                previousProcRow = await _procedureRepository.GetAsync(caller.Tenant, w.Item.Name, ct).ConfigureAwait(false);
            }

            if (managesRegistry)
            {
                _procedures!.TryGet(caller.Tenant, w.Item.Name, out previousRegistered);
                if (previousRegistered?.Definition.TenantId is null)
                {
                    previousRegistered = null;
                }
            }
        }

        var retired = await _products.RetireAsync(caller, w.Item.Schema, w.Item.Name, ct).ConfigureAwait(false);
        if (beforeRetire is not null)
        {
            compensations.Add(() => _products.RollbackReplacedOrThrowAsync(beforeRetire, retired.Version, removeVersion: null, caller.Sid, previousRegistered?.Definition, restoreOwnerGrant: true, current: retired));
        }

        if (w.IsRetiredProcedure)
        {
            if (_procedureRepository is not null)
            {
                await _procedureRepository.DeactivateByProductAsync(
                    caller.Tenant, w.Item.Schema, w.Item.Name, commit, _time.GetUtcNow(), ct).ConfigureAwait(false);
                if (previousProcRow is not null)
                {
                    compensations.Add(() => _procedureRepository.UpsertAsync(previousProcRow, CancellationToken.None));
                }
            }

            if (managesRegistry)
            {
                _procedures!.Unregister(caller.Tenant, w.Item.Name);
                compensations.Add(() =>
                {
                    RestoreRegisteredProcedure(_procedures!, caller.Tenant, w.Item.Name, previousRegistered);
                    return Task.CompletedTask;
                });
            }
        }
    }

    private async Task<int> RunCompensationsAsync(List<Func<Task>> compensations)
    {
        var failed = 0;
        for (var i = compensations.Count - 1; i >= 0; i--)
        {
            try
            {
                await compensations[i]().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // Best-effort compensation: log and count failures while unwinding remaining operations so the original failure is preserved.
                failed++;
                _logger?.LogWarning("Product sync compensation step failed with {ExceptionType}.", ex.GetType().Name);
            }
        }

        return failed;
    }

    private static void RestoreRegisteredProcedure(IProcedureRegistry registry, TenantId tenant, string name, RegisteredProcedure? previous)
    {
        if (previous is null)
        {
            registry.Unregister(tenant, name);
            return;
        }

        var restoredDef = previous.Definition with { TenantId = tenant.Value };
        registry.Register(restoredDef);
        if (previous.State == ProcedureState.Active && previous.Validation is not null)
        {
            registry.TryMarkActive(restoredDef, previous.Validation);
        }
        else if (previous.State == ProcedureState.Disabled && previous.DisabledReason is not null)
        {
            registry.TryMarkDisabled(restoredDef, previous.DisabledReason);
        }
    }

    /// <summary>
    /// Validates a synced <c>*.proc.yaml</c> with the exact same static policy, catalog, and row-scope rules as
    /// <see cref="ProcedureDefinitionLoader"/> and <see cref="ProcedureRegistrationService"/>.
    /// </summary>
    private async Task<(ProcedureDefinition Definition, ProcedureValidationResult Validation)> ValidateProcedureAsync(
        ProductSyncEntry entry,
        VirtualFilterSnapshot? filterSnapshot,
        CancellationToken ct)
    {
        var declared = entry.Procedure!;
        if (_procedures is null || _procedureLoader is null)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.ProcedureNotEnabled, entry.FileIndex);
        }

        var maxTimeout = Math.Max(1, _procedureLoader.MaxTimeoutSeconds);
        var effective = declared.TimeoutSeconds > maxTimeout
            ? declared with { TimeoutSeconds = maxTimeout }
            : declared;

        var policyRejection = _procedureLoader.CheckPolicy(effective);
        if (policyRejection is not null)
        {
            throw new ProductSyncRejectedException(ProductSyncReasons.ForProcedurePolicy(policyRejection), entry.FileIndex);
        }

        var outcome = await ProcedureContractValidator.ValidateAsync(effective, _tableMetadata, filterSnapshot, ct).ConfigureAwait(false);
        if (!outcome.IsValid || outcome.ValidationResult is null)
        {
            var reason = outcome.FailureCode switch
            {
                ProcedureContractValidator.ContractIncompleteCode => ProductSyncReasons.ProcedureContractIncomplete,
                ProcedureContractValidator.TableNotRegisteredCode => ProductSyncReasons.ProcedureTableNotRegistered,
                _ => ProductSyncReasons.ProcedurePolicyRejected
            };
            throw new ProductSyncRejectedException(reason, entry.FileIndex);
        }

        return (effective, outcome.ValidationResult);
    }

    private async Task<string?> DriftReasonAsync(ProductCaller caller, ProductSyncEntry entry, DataProduct existing, string? normalizedRepo, CancellationToken ct)
    {
        if (existing.Status == DataProductStatus.Retired)
        {
            return "RETIRED";
        }

        if (existing.ManagedBy is null)
        {
            return "NOT_GIT_MANAGED";
        }

        var existingRepo = GetRepository(existing);
        if (existingRepo is not null && !string.Equals(existingRepo, normalizedRepo, StringComparison.OrdinalIgnoreCase))
        {
            return RepositoryDiffersDriftReason;
        }

        if (existing.Kind != entry.Kind)
        {
            return "KIND_DIFFERS";
        }

        if (!string.Equals(existing.OwnerGroupSid?.Value, entry.Owner.Value, StringComparison.OrdinalIgnoreCase))
        {
            return "OWNER_DIFFERS";
        }

        var versions = await _repository.GetProductVersionsAsync(caller.Tenant, existing.Id, ct).ConfigureAwait(false);
        return versions.Count > 0 && !string.Equals(versions.MaxBy(static v => v.Version)!.DefinitionHash, existing.DefinitionHash, StringComparison.Ordinal)
            ? "HASH_DIFFERS"
            : null;
    }

    /// <summary>
    /// The classification changes the file asks for: every declared class that differs from the planned column, and a return to masked
    /// for a declassified column the file no longer declares. A column the product does not have rejects the commit.
    /// </summary>
    private static List<ProductSyncClassification> PlanClassification(ProductSyncEntry entry, DataProduct planned, ProductCaller caller)
    {
        var changes = new List<ProductSyncClassification>();
        foreach (var declared in entry.Classifications)
        {
            var column = planned.Columns.FirstOrDefault(c => string.Equals(c.Name, declared.Column, StringComparison.OrdinalIgnoreCase))
                         ?? throw new ProductSyncRejectedException(ProductSyncReasons.ColumnUnknown, entry.FileIndex);
            if (column.Class == declared.Class)
            {
                continue;
            }

            if (ProductColumnClassifier.Declassify(column, declared.Class, declared.Reason, caller.Sid).Column is null)
            {
                throw new ProductSyncRejectedException(ProductSyncReasons.ReasonRequired, entry.FileIndex);
            }

            changes.Add(declared with { Column = column.Name });
        }

        changes.AddRange(planned.Columns
            .Where(c => c.DeclassifiedBy is not null && !entry.Classifications.Any(d => string.Equals(d.Column, c.Name, StringComparison.OrdinalIgnoreCase)))
            .Select(static c => new ProductSyncClassification(c.Name, ProductColumnClass.PiiMasked, null)));
        return changes;
    }

    private Task AuditAsync(string eventType, ProductSyncRequest request, string decision, object details, CancellationToken ct) =>
        _audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = eventType,
            TenantId = request.Caller.Tenant,
            ActorSid = request.Caller.Sid,
            TargetTable = "products.sync",
            Decision = decision,
            DetailsJson = JsonSerializer.Serialize(new { commit = request.Commit is { } c && CommitRegex().IsMatch(c) ? c : "invalid", files = request.Files?.Count ?? 0, detail = details }),
            OccurredAt = _time.GetUtcNow()
        }, ct);
}

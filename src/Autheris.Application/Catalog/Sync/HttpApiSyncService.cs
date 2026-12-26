namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// Declarative Git synchronisation for HTTP/REST API definitions into the Governance DB (<c>TABLES.http_endpoint_json</c>).
/// Validates the entire commit before any write, rejects plaintext secrets fail-closed, enforces outbound egress and
/// OAuth2 token URL policies on both <see cref="PlanAsync"/> and <see cref="ApplyAsync"/>, idempotently upserts declared
/// endpoints, and soft-deactivates removed Git-managed endpoints to preserve consent and audit history.
/// </summary>
public sealed partial class HttpApiSyncService(
    ITableMetadataRepository metadataRepository,
    IAuditWriter audit,
    Autheris.Application.Plugins.IPluginManager pluginManager,
    IOptions<GatewayOptions>? options = null,
    ICatalogWriteScopeFactory? catalogWriteScopes = null,
    TimeProvider? timeProvider = null,
    HttpApiSyncGovernanceStage? governance = null)
{
    /// <summary>A sync service without loaded plugins: every <c>kind: plugin</c> declaration is rejected (#1930, fail closed).</summary>
    public HttpApiSyncService(
        ITableMetadataRepository metadataRepository,
        IAuditWriter audit,
        IOptions<GatewayOptions>? options = null,
        ICatalogWriteScopeFactory? catalogWriteScopes = null,
        TimeProvider? timeProvider = null)
        : this(metadataRepository, audit, Autheris.Application.Plugins.NoPluginManager.Instance, options, catalogWriteScopes, timeProvider)
    {
    }

    public const string ManagedDocumentationSource = "HttpApiGitSync";
    public const string ManagedByMetaKey = "managed_by";
    public const string ManagedByMetaValue = "git_http_api_sync";
    public const string ApiSourceMetaKey = "api_source";
    public const string GitCommitMetaKey = "git_commit";
    public const string DeactivatedByMetaKey = CatalogActivationOrigins.MetaKey;
    public const string DeactivatedBySyncValue = CatalogActivationOrigins.Sync;
    public const string DeactivatedByAdminDriftReason = "DEACTIVATED_BY_ADMIN";

    internal const int MaxDeactivationsPerSync = 50;
    private const int DefaultPageSize = 500;
    private const int DefaultMaxPages = 20;

    internal int ScanPageSize { get; init; } = DefaultPageSize;
    internal int ScanMaxPages { get; init; } = DefaultMaxPages;

    private readonly ITableMetadataRepository _metadataRepository = metadataRepository ?? throw new ArgumentNullException(nameof(metadataRepository));
    private readonly IAuditWriter _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly IOptions<GatewayOptions>? _options = options;
    private readonly ICatalogWriteScopeFactory? _catalogWriteScopes = catalogWriteScopes;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly Autheris.Application.Plugins.IPluginManager _pluginManager = pluginManager ?? throw new ArgumentNullException(nameof(pluginManager));
    private readonly HttpApiSyncGovernanceStage? _governance = governance;

    [GeneratedRegex(@"\A[0-9a-fA-F]{7,64}\z", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 100)]
    private static partial Regex CommitRegex();

    private sealed record PlannedWork(
        HttpApiSyncItem Item,
        TableMetadata? WritePayload,
        string ExistingStateDigest,
        TableMetadata? PreviousState = null,
        TableMetadata? CommitHeadPayload = null)
    {
        /// <summary>Payload persisted on apply: the content write, or the meta-only commit head advance for unchanged items.</summary>
        public TableMetadata? EffectivePayload => WritePayload ?? CommitHeadPayload;
    }

    private sealed record BuildOutcome(
        IReadOnlyList<PlannedWork> Work,
        IReadOnlyList<string> Warnings,
        string PlanHash,
        int DeactivationCount,
        bool HasExplicitRemovalInstructions,
        IReadOnlyCollection<string> CommitScopes,
        IReadOnlyDictionary<string, PersistedGitCommitInfo> PersistedCommitByScope,
        IReadOnlyList<ParsedHttpApiEntry> Entries,
        HttpApiSyncGovernancePlan? Governance = null);

    /// <summary>Returns true when <paramref name="path"/> has a declarative HTTP/REST API sync extension.</summary>
    public static bool IsHttpApiSyncFile(string? path) =>
        !string.IsNullOrWhiteSpace(path) &&
        (path.EndsWith(".api.yaml", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".api.yml", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".openapi.json", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".openapi.yaml", StringComparison.OrdinalIgnoreCase) ||
         path.EndsWith(".openapi.yml", StringComparison.OrdinalIgnoreCase));

    /// <summary>Validates the commit and computes the Create/Update/Unchanged/Deactivate/Drift diff without mutating the Governance DB.</summary>
    public async Task<HttpApiSyncResult> PlanAsync(HttpApiSyncRequest request, CancellationToken ct = default)
    {
        var outcome = await BuildAsync(request, includeSuggestions: true, ct).ConfigureAwait(false);
        return new HttpApiSyncResult(
            request.Commit,
            Applied: false,
            outcome.Work.Select(static w => w.Item).ToList(),
            outcome.Warnings,
            outcome.PlanHash) { Governance = outcome.Governance?.Items };
    }

    /// <summary>Validates and applies the commit idempotently, upserting declared endpoints and soft-deactivating removed ones.</summary>
    public async Task<HttpApiSyncResult> ApplyAsync(HttpApiSyncRequest request, CancellationToken ct = default)
    {
        var applyOutcome = await ApplyInternalAsync(request, ct).ConfigureAwait(false);
        return applyOutcome.Result;
    }

    private async Task<HttpApiSyncApplyOutcome> ApplyInternalAsync(HttpApiSyncRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        IAsyncDisposable? syncLock = null;
        if (request.Caller is not null)
        {
            syncLock = await GitSyncTenantLock.Shared.AcquireAsync(ct).ConfigureAwait(false);
        }

        await using var _ = syncLock;

        var outcome = await BuildAsync(request, includeSuggestions: false, ct).ConfigureAwait(false);
        await VerifyPlanHashForApplyAsync(request, outcome, ct).ConfigureAwait(false);

        var pendingWork = outcome.Work
            .Where(static w => w.EffectivePayload is not null && w.Item.Action is HttpApiSyncAction.Create or HttpApiSyncAction.Update or HttpApiSyncAction.Deactivate or HttpApiSyncAction.Unchanged)
            .ToList();

        var appliedWorks = new List<PlannedWork>(pendingWork.Count);
        try
        {
            if (pendingWork.Count > 0)
            {
                await using var writeScope = CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "http-api-git-sync");
                var payloads = pendingWork.Select(static w => w.EffectivePayload!).ToList();
                var batchResults = await _metadataRepository.UpsertTableMetadataBatchAsync(payloads, ct).ConfigureAwait(false);
                if (batchResults is { Count: var count } && count == payloads.Count)
                {
                    appliedWorks.AddRange(pendingWork);
                }
                else
                {
                    // A short or missing batch result gives no prefix guarantee: treat every pending item as possibly applied.
                    appliedWorks.AddRange(pendingWork);

                    async Task RunFallbackUpsertsAsync(CancellationToken loopCt)
                    {
                        foreach (var w in pendingWork)
                        {
                            await _metadataRepository.UpsertTableMetadataAsync(w.EffectivePayload!, loopCt).ConfigureAwait(false);
                        }
                    }

                    var txEntered = false;
                    await _metadataRepository.ExecuteInTransactionAsync(innerCt =>
                    {
                        txEntered = true;
                        return RunFallbackUpsertsAsync(innerCt);
                    }, ct).ConfigureAwait(false);
                    if (!txEntered)
                    {
                        await RunFallbackUpsertsAsync(ct).ConfigureAwait(false);
                    }
                }
            }

            // #1940: governance and consent are applied after the table writes; a failure compensates the table writes below.
            await HttpApiSyncGovernanceStage.ApplyAsync(_governance, request, outcome.Governance, outcome.PlanHash, ct).ConfigureAwait(false);

            var result = new HttpApiSyncResult(
                request.Commit,
                Applied: true,
                outcome.Work.Select(static w => w.Item).ToList(),
                outcome.Warnings,
                outcome.PlanHash) { Governance = outcome.Governance?.Items };

            await AuditAsync(
                AuditEventTypes.HttpApiSyncApplied,
                request,
                "ALLOW",
                new
                {
                    planHash = outcome.PlanHash,
                    created = result.Count(HttpApiSyncAction.Create),
                    updated = result.Count(HttpApiSyncAction.Update),
                    unchanged = result.Count(HttpApiSyncAction.Unchanged),
                    deactivated = result.Count(HttpApiSyncAction.Deactivate),
                    drift = result.Count(HttpApiSyncAction.Drift),
                    syncOriginated = true
                },
                ct).ConfigureAwait(false);

            var rollbackItems = appliedWorks
                .Select(static w => new HttpApiSyncRollbackItem(w.Item, w.EffectivePayload!.Identifier, w.PreviousState))
                .ToList();
            return new HttpApiSyncApplyOutcome(result, rollbackItems, outcome.Governance);
        }
        catch (Exception ex)
        {
            var governanceFailed = await HttpApiSyncGovernanceStage.UndoAsync(_governance, request, outcome.Governance).ConfigureAwait(false);
            var compensation = appliedWorks.Count > 0
                ? await CompensateWorkItemsAsync(appliedWorks, CancellationToken.None).ConfigureAwait(false)
                : new HttpApiSyncCompensationOutcome(0, [], []);
            compensation = compensation with { FailedCount = compensation.FailedCount + governanceFailed };

            if (ex is not OperationCanceledException)
            {
                await TryAuditApplyFailureAsync(
                    request,
                    phase: "apply",
                    code: ex.GetType().Name,
                    compensationFailed: compensation.FailedCount).ConfigureAwait(false);
            }

            if (compensation.FailedCount > 0)
            {
                throw new HttpApiSyncPartialApplyException(compensation, ex);
            }

            throw;
        }
    }

    private async Task VerifyPlanHashForApplyAsync(HttpApiSyncRequest request, BuildOutcome outcome, CancellationToken ct)
    {
        var requiresPlanHash = request.RequirePlanHash || outcome.DeactivationCount > 0 || outcome.HasExplicitRemovalInstructions;
        if (request.PlanHash is null)
        {
            if (requiresPlanHash)
            {
                await AuditPlanVerificationRejectionAsync(request, HttpApiSyncReasons.PlanHashRequired, ct).ConfigureAwait(false);
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.PlanHashRequired,
                    detail: "planHash is required to apply this synchronisation plan.");
            }

            return;
        }

        if (string.IsNullOrWhiteSpace(request.PlanHash))
        {
            var reason = requiresPlanHash ? HttpApiSyncReasons.PlanHashRequired : HttpApiSyncReasons.PlanHashMismatch;
            await AuditPlanVerificationRejectionAsync(request, reason, ct).ConfigureAwait(false);
            throw new HttpApiSyncRejectedException(reason, detail: "Submitted planHash must not be empty.");
        }

        if (!FixedTimeHexEquals(request.PlanHash, outcome.PlanHash))
        {
            await AuditPlanVerificationRejectionAsync(request, HttpApiSyncReasons.PlanHashMismatch, ct).ConfigureAwait(false);
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.PlanHashMismatch,
                detail: "The submitted planHash does not match the current execution plan.");
        }
    }

    private Task AuditPlanVerificationRejectionAsync(HttpApiSyncRequest request, string reason, CancellationToken ct) =>
        AuditAsync(
            AuditEventTypes.HttpApiSyncRejected,
            request,
            "DENY",
            new { phase = "plan_verify", reason },
            ct);

    private async Task<BuildOutcome> BuildAsync(HttpApiSyncRequest request, bool includeSuggestions, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        try
        {
            var outcome = await BuildCoreAsync(request, includeSuggestions, ct).ConfigureAwait(false);
            var governance = await HttpApiSyncGovernanceStage.PlanAsync(_governance, request, outcome.Entries, outcome.Work.Select(static w => w.Item).ToList(), ct).ConfigureAwait(false);
            return governance is null ? outcome : outcome with { Governance = governance, PlanHash = governance.CombinePlanHash(outcome.PlanHash), Warnings = [.. outcome.Warnings, .. governance.Warnings] };
        }
        catch (HttpApiSyncRejectedException ex)
        {
            await AuditAsync(
                AuditEventTypes.HttpApiSyncRejected,
                request,
                "DENY",
                new { phase = "validate", reason = ex.Reason, fileIndex = ex.FileIndex },
                ct).ConfigureAwait(false);
            throw;
        }
    }

    private async Task<BuildOutcome> BuildCoreAsync(HttpApiSyncRequest request, bool includeSuggestions, CancellationToken ct)
    {
        var caller = request.Caller;
        if (caller is null || !caller.ViaSyncPath)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.NotAllowed);
        }

        if (string.IsNullOrEmpty(request.Commit) || !CommitRegex().IsMatch(request.Commit))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.CommitInvalid);
        }

        var normalizedRepo = NormalizeRepository(request.Repository);
        var retireTargets = ParseRetireTargets(request.Retire);
        var explicitDomain = NormalizeExplicitDomain(request.Domain);
        var entries = HttpApiSyncFileParser.Parse(request.Files ?? [], _options?.Value.Egress);
        if (entries.Count == 0 && !request.AllowEmpty && retireTargets.Count == 0)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.EmptyCommit,
                detail: "Commit declares no HTTP API sources; specify allowEmpty: true or explicit retire targets.");
        }

        if (entries.Count > 0 && normalizedRepo is not null && retireTargets.Contains(normalizedRepo))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.FieldInvalid,
                detail: $"Repository '{normalizedRepo}' cannot be both declared and retired in the same commit.");
        }

        var warnings = new List<string>();
        var desiredList = new List<(string SourceName, TableMetadata Metadata)>();
        var declaredIds = new HashSet<TableIdentifier>();
        var declaredEntriesBySource = new Dictionary<string, (ParsedHttpApiEntry Entry, int ExtractedCount)>(StringComparer.OrdinalIgnoreCase);
        var scannedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { TableIdentifierNormalizer.DefaultDomain };
        if (explicitDomain is not null)
        {
            scannedDomains.Add(explicitDomain);
        }

        foreach (var entry in entries)
        {
            if (retireTargets.Contains(entry.SourceName))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.FieldInvalid,
                    entry.MetadataFileIndex,
                    $"Source '{entry.SourceName}' cannot be both declared and retired in the same commit.");
            }

            if (declaredEntriesBySource.ContainsKey(entry.SourceName))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.DuplicateFile,
                    entry.MetadataFileIndex,
                    $"Duplicate sourceName '{entry.SourceName}' in commit.");
            }

            var domain = string.IsNullOrWhiteSpace(entry.Domain) ? TableIdentifierNormalizer.DefaultDomain : entry.Domain;
            ValidateEntrySecretRefNamespace(entry, domain);

            scannedDomains.Add(domain);
            var schema = entry.Schema ?? entry.SourceName;
            var extracted = entry.IsPlugin
                ? HttpApiSyncPluginTables.Extract(entry, domain, schema, request.Commit, normalizedRepo, _pluginManager)
                : ExtractEndpoints(entry, domain, schema, request.Commit, includeSuggestions, warnings, normalizedRepo);
            declaredEntriesBySource[entry.SourceName] = (entry, extracted.Count);
            foreach (var metadata in extracted)
            {
                if (!declaredIds.Add(metadata.Identifier))
                {
                    throw new HttpApiSyncRejectedException(
                        HttpApiSyncReasons.DuplicateEndpoint,
                        entry.OpenApiFileIndex,
                        $"Duplicate endpoint '{metadata.Identifier}'.");
                }

                desiredList.Add((entry.SourceName, metadata));
            }
        }

        // Load existing tables in the scanned domains (including inactive so re-activation works cleanly).
        var existingById = new Dictionary<TableIdentifier, TableMetadata>();
        foreach (var domain in scannedDomains)
        {
            var domainTables = await ScanDomainTablesAsync(domain, ct).ConfigureAwait(false);
            foreach (var t in domainTables)
            {
                existingById[t.Identifier] = t;
            }
        }

        if (normalizedRepo is not null)
        {
            // A source can move to another domain: its tables in the former one belong to this commit as well.
            foreach (var t in await ScanRepositoryTablesAsync(normalizedRepo, ct).ConfigureAwait(false))
            {
                existingById.TryAdd(t.Identifier, t);
            }
        }

        var persistedByScope = CollectPersistedCommitByScope(existingById.Values);
        var initialCommitScopes = ResolveCommitScopes(normalizedRepo, declaredEntriesBySource);
        ValidateCommitOrderOrThrow(initialCommitScopes, request, persistedByScope);
        HttpApiSyncSourceOwnership.Validate(declaredEntriesBySource, desiredList, existingById.Values, normalizedRepo);

        // Empty-schema spec guard: never let a truncated/schemaless OpenAPI spec wipe active tables unless removeAll: true is set.
        foreach (var (sourceName, (entry, extractedCount)) in declaredEntriesBySource)
        {
            if (extractedCount > 0)
            {
                continue;
            }

            if (entry.RemoveAll && HasForeignRepositoryOwner(existingById.Values, sourceName, normalizedRepo))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.RepositoryMismatch,
                    entry.MetadataFileIndex,
                    $"Cannot remove all endpoints of source '{sourceName}' because it belongs to a different repository.");
            }

            if (!entry.RemoveAll && existingById.Values.Any(t => IsOwnedActiveGitHttpTable(t, sourceName, normalizedRepo)))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.EmptySchemaSpec,
                    entry.OpenApiFileIndex,
                    $"OpenAPI specification for source '{sourceName}' yielded no usable tables while active Git-managed tables exist; set removeAll: true to deactivate them.");
            }
        }

        var work = new List<PlannedWork>(desiredList.Count);
        foreach (var (sourceName, incoming) in desiredList)
        {
            TableMetadata? existing = existingById.GetValueOrDefault(incoming.Identifier);
            if (existing is null)
            {
                try
                {
                    existing = await _metadataRepository.GetTableMetadataAsync(incoming.Identifier, ct).ConfigureAwait(false);
                }
                catch (TableMetadataUnavailableException)
                {
                    work.Add(new PlannedWork(
                        new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Drift, "METADATA_UNAVAILABLE"),
                        null,
                        "unavailable"));
                    continue;
                }
            }

            var existingDigest = ComputeExistingStateDigest(existing);
            if (existing is null)
            {
                var createPayload = EnrichCommitSourceMeta(
                    incoming,
                    normalizedRepo,
                    sourceName,
                    request.Commit,
                    request.CommitTimestamp,
                    persistedByScope);
                work.Add(new PlannedWork(
                    new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Create),
                    createPayload,
                    existingDigest,
                    PreviousState: null));
                continue;
            }

            if (DriftReason(existing, incoming, normalizedRepo) is { } driftReason)
            {
                work.Add(new PlannedWork(
                    new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, HttpApiSyncAction.Drift, driftReason),
                    null,
                    existingDigest,
                    existing));
                continue;
            }

            var merged = CatalogGovernanceRatchet.Merge(incoming with { WriteIntent = GitSyncIntent }, existing, out var suppressedRelaxations);
            if (suppressedRelaxations.Count > 0)
            {
                warnings.Add($"Table '{incoming.Identifier}': suppressed {suppressedRelaxations.Count} required filter column group relaxation(s).");
            }
            var action = AreEquivalent(existing, merged) ? HttpApiSyncAction.Unchanged : HttpApiSyncAction.Update;
            // Unchanged content still advances the persisted commit head (meta-only write).
            var commitHeadPayload = action == HttpApiSyncAction.Unchanged &&
                !string.Equals(TryGetMetaValue(existing, GitCommitMetaKey), request.Commit.Trim(), StringComparison.OrdinalIgnoreCase)
                ? EnrichCommitSourceMeta(
                    existing,
                    normalizedRepo,
                    sourceName,
                    request.Commit,
                    request.CommitTimestamp,
                    persistedByScope)
                : null;
            var updatePayload = action == HttpApiSyncAction.Update
                ? EnrichCommitSourceMeta(
                    incoming,
                    normalizedRepo,
                    sourceName,
                    request.Commit,
                    request.CommitTimestamp,
                    persistedByScope)
                : null;
            work.Add(new PlannedWork(
                new HttpApiSyncItem(incoming.Identifier.Domain, incoming.Identifier.Schema, incoming.Identifier.TableName, sourceName, action),
                updatePayload,
                existingDigest,
                existing,
                commitHeadPayload));
        }

        // Soft-deactivate Git-managed HTTP declarative endpoints scoped strictly to declared sources or explicit retire targets.
        var deactivations = new List<PlannedWork>();
        var matchedRetireTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var existing in existingById.Values
            .OrderBy(static t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(static t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase))
        {
            if (!HttpApiSyncPluginTables.IsSyncedTableType(existing.Table.DataSourceType) ||
                !existing.Table.IsActive ||
                !IsGitManaged(existing) ||
                declaredIds.Contains(existing.Identifier))
            {
                continue;
            }

            var existingSource = TryGetMetaValue(existing, ApiSourceMetaKey);
            var existingRepo = TryGetMetaValue(existing, GitRepositoryMetaKey);
            var matchesRetireSource = existingSource is not null && retireTargets.Contains(existingSource);
            var matchesRetireRepo = existingRepo is not null && retireTargets.Contains(existingRepo);

            if (matchesRetireSource || matchesRetireRepo)
            {
                if (existingRepo is not null && !string.Equals(existingRepo, normalizedRepo, StringComparison.OrdinalIgnoreCase))
                {
                    throw new HttpApiSyncRejectedException(
                        HttpApiSyncReasons.RepositoryMismatch,
                        detail: $"Cannot retire source '{existingSource ?? existingRepo}' owned by a different repository.");
                }

                if (matchesRetireSource)
                {
                    matchedRetireTokens.Add(existingSource!);
                }

                if (matchesRetireRepo)
                {
                    matchedRetireTokens.Add(existingRepo!);
                }
            }
            else if (existingSource is not null && declaredEntriesBySource.ContainsKey(existingSource))
            {
                if (existingRepo is not null && !string.Equals(existingRepo, normalizedRepo, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
            }
            else
            {
                continue;
            }

            var updatedMeta = existing.Table.SourceMeta is not null
                ? new Dictionary<string, string>(existing.Table.SourceMeta, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            updatedMeta[ManagedByMetaKey] = ManagedByMetaValue;
            updatedMeta[GitCommitMetaKey] = request.Commit;
            updatedMeta[DeactivatedByMetaKey] = DeactivatedBySyncValue;

            var deactivated = existing with
            {
                Table = existing.Table with
                {
                    IsActive = false,
                    SourceMeta = updatedMeta
                }
            };

            var sourceName = existingSource ?? existing.Identifier.Schema;
            var enrichedDeactivated = EnrichCommitSourceMeta(
                deactivated,
                normalizedRepo,
                sourceName,
                request.Commit,
                request.CommitTimestamp,
                persistedByScope);
            deactivations.Add(new PlannedWork(
                new HttpApiSyncItem(existing.Identifier.Domain, existing.Identifier.Schema, existing.Identifier.TableName, sourceName, HttpApiSyncAction.Deactivate),
                enrichedDeactivated,
                ComputeExistingStateDigest(existing),
                existing));
        }

        foreach (var retireToken in retireTargets.OrderBy(static x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (!matchedRetireTokens.Contains(retireToken))
            {
                warnings.Add($"No active Git-managed HTTP API endpoints matched retire target '{retireToken}'.");
            }
        }

        if (deactivations.Count > MaxDeactivationsPerSync)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TooManyDeactivations);
        }

        var finalCommitScopes = ResolveCommitScopes(normalizedRepo, declaredEntriesBySource, deactivations);
        if (finalCommitScopes.Count != initialCommitScopes.Count ||
            !finalCommitScopes.All(initialCommitScopes.Contains))
        {
            ValidateCommitOrderOrThrow(finalCommitScopes, request, persistedByScope);
        }

        work.AddRange(deactivations);
        var planHash = ComputePlanHash(request.Commit, normalizedRepo, request.AllowEmpty, retireTargets, work);
        var hasExplicitRemovals = retireTargets.Count > 0 || entries.Any(static e => e.RemoveAll);
        return new BuildOutcome(work, warnings, planHash, deactivations.Count, hasExplicitRemovals, finalCommitScopes, persistedByScope, entries);
    }

    private static void ValidateEntrySecretRefNamespace(ParsedHttpApiEntry entry, string domain)
    {
        if (string.IsNullOrWhiteSpace(entry.Auth.SecretRef))
        {
            return;
        }

        try
        {
            var sourcePrefix = DatasourceSecretRefPolicy.GitSyncSourcePrefix(domain, entry.SourceName);
            DatasourceSecretRefPolicy.ValidateClientRef(entry.Auth.SecretRef, sourcePrefix);
            if (entry.Auth is { AuthMode: HttpAuthMode.OAuth2Password, OAuth2.ClientAuthMethod: not HttpOAuth2ClientAuthMethod.None })
            {
                DatasourceSecretRefPolicy.ValidateClientRef(DatasourceSecretRefPolicy.PasswordGrantClientSecretRef(entry.Auth.SecretRef), sourcePrefix);
            }
        }
        catch (ArgumentException)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.SecretRefInvalid,
                entry.MetadataFileIndex,
                "secretRef must be inside the source's Git-sync secret namespace (datasource:{domain}:_gitsync:{sourceName}:).");
        }
    }

    private async Task<List<TableMetadata>> ScanDomainTablesAsync(string domain, CancellationToken ct)
    {
        var results = new List<TableMetadata>();
        string? after = null;
        var exhausted = false;

        for (var page = 0; page < ScanMaxPages; page++)
        {
            var batch = await _metadataRepository.QueryTablesAsync(
                new CatalogTableQuery(DataSource: domain, IncludeInactive: true, Limit: ScanPageSize, After: after),
                ct).ConfigureAwait(false);
            results.AddRange(batch.Items);
            if (string.IsNullOrEmpty(batch.NextAfter))
            {
                exhausted = true;
                break;
            }

            after = batch.NextAfter;
        }

        if (!exhausted)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TooManyTables);
        }

        return results;
    }

    /// <summary>The active tables of a repository in every domain. The catalog is read one page at a time; only the tables of the repository are held.</summary>
    private async Task<List<TableMetadata>> ScanRepositoryTablesAsync(string repository, CancellationToken ct)
    {
        var results = new List<TableMetadata>();
        string? after = null;
        do
        {
            var batch = await _metadataRepository.QueryTablesAsync(new CatalogTableQuery(Limit: ScanPageSize, After: after), ct).ConfigureAwait(false);
            results.AddRange(batch.Items.Where(t => IsGitManaged(t) && string.Equals(TryGetMetaValue(t, GitRepositoryMetaKey), repository, StringComparison.OrdinalIgnoreCase)));
            after = batch.NextAfter;
        }
        while (!string.IsNullOrEmpty(after));

        return results;
    }

    private static List<TableMetadata> ExtractEndpoints(
        ParsedHttpApiEntry entry,
        string domain,
        string schema,
        string commit,
        bool includeSuggestions,
        List<string> warnings,
        string? normalizedRepository)
    {
        using var doc = JsonDocument.Parse(entry.OpenApiJson);
        var root = doc.RootElement;

        var resolution = OpenApiOperationSchemaResolver.Resolve(root, ManagedDocumentationSource, entry.SourceName);
        foreach (var op in resolution.SkippedOperations)
        {
            warnings.Add($"Skipped non-GET operation '{op.Method} {op.PathTemplate}' in source '{entry.SourceName}'.");
        }

        warnings.AddRange(resolution.Warnings);

        if (!resolution.SchemasFound)
        {
            return [];
        }

        var results = new List<TableMetadata>();
        var usedTableOverrides = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var resolved in resolution.ResolvedSchemas)
        {
            var schemaName = resolved.SchemaName;
            var tableName = schemaName.ToLowerInvariant();
            if (!HttpApiSyncFileParser.IsValidTableName(tableName) ||
                !TableIdentifier.TryCreate(domain, schema, tableName, out var tableId))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.TableNameInvalid,
                    entry.OpenApiFileIndex,
                    $"OpenAPI schema '{HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(schemaName)}' yields an invalid table name; derived table names must match ^[a-z][a-z0-9_]{{0,62}}$.");
            }

            ParsedHttpApiTableOverride? tableOverride = null;
            if (entry.Tables is not null)
            {
                if (entry.Tables.TryGetValue(tableName, out var byTable))
                {
                    tableOverride = byTable;
                    usedTableOverrides.Add(tableName);
                }
                else if (entry.Tables.TryGetValue(schemaName, out var bySchema))
                {
                    tableOverride = bySchema;
                    usedTableOverrides.Add(schemaName);
                }
            }

            HttpApiSyncTableSettings.ThrowIfUnsendable(resolved, tableName, entry.OpenApiFileIndex);
            var effectiveJsonRootPath = tableOverride?.JsonRootPath ?? resolved.JsonRootPath;
            var effectivePagination = tableOverride?.Pagination is not null
                ? HttpEndpointConfigRules.NormalizeEffectivePagination(tableOverride.Pagination)
                : (resolved.HasExplicitPagination
                    ? resolved.Pagination
                    : HttpEndpointConfigRules.NormalizeEffectivePagination(entry.DefaultPagination));

            HttpApiSyncTableSettings.WarnOnRepeatedBasePath(entry, resolved.PathTemplate, includeSuggestions, warnings);
            if (includeSuggestions && effectivePagination is null && resolved.SuggestedPaginationHint is not null)
            {
                warnings.Add(resolved.SuggestedPaginationHint);
            }

            var sourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [ManagedByMetaKey] = ManagedByMetaValue,
                [ApiSourceMetaKey] = entry.SourceName,
                [GitCommitMetaKey] = commit
            };
            if (normalizedRepository is not null)
            {
                sourceMeta[GitRepositoryMetaKey] = normalizedRepository;
            }

            var metadata = new TableMetadata
            {
                Identifier = tableId,
                Table = new Table
                {
                    SourceName = domain,
                    SchemaName = schema,
                    TableName = tableName,
                    DisplayName = schemaName,
                    Description = resolved.Description,
                    LongDescription = resolved.LongDescription,
                    DocumentationSource = ManagedDocumentationSource,
                    DataSourceType = DataSourceType.HttpDeclarative,
                    IsActive = true,
                    Tags = entry.Tags,
                    SourceMeta = sourceMeta,
                    HttpEndpoint = new HttpEndpointDescriptor
                    {
                        Name = schemaName,
                        BaseUrl = entry.BaseUrl,
                        PathTemplate = resolved.PathTemplate,
                        Method = "GET",
                        AuthMode = entry.Auth.AuthMode,
                        ApiKeyHeaderName = entry.Auth.ApiKeyHeaderName,
                        ApiKeySecretName = entry.Auth.SecretRef,
                        OAuth2 = entry.Auth.OAuth2,
                        BasicUsername = entry.Auth.BasicUsername,
                        JsonRootPath = effectiveJsonRootPath,
                        CompleteResponse = tableOverride?.CompleteResponse ?? resolved.Extensions?.CompleteResponse ?? false,
                        ExpectedRows = tableOverride?.ExpectedRows ?? resolved.Extensions?.ExpectedRows,
                        Pagination = effectivePagination,
                        Parameters = HttpEndpointConfigRules.FilterOperationParameters(
                            HttpApiSyncTableSettings.ApplyParameterOverrides(resolved, tableOverride, tableName, entry.SourceName, warnings),
                            resolved.PathTemplate,
                            effectivePagination,
                            apiKeyHeaderName: entry.Auth.ApiKeyHeaderName)
                    }
                },
                Columns = resolved.Columns,
                ColumnClassifications = ClassificationMetadata.AssignPii(resolved.FlaggedColumns, Autheris.Domain.Model.ClassificationSource.Ingestion)
            };

            results.Add(HttpApiSyncGovernanceDeclarations.ApplyToMetadata(metadata, tableOverride?.Governance, entry.MetadataFileIndex));
        }

        if (entry.Tables is not null)
        {
            foreach (var key in entry.Tables.Keys)
            {
                if (!usedTableOverrides.Contains(key))
                {
                    HttpApiSyncGovernanceDeclarations.RejectUnmatched(entry.Tables[key].Governance, key, entry);

                    warnings.Add($"Table configuration 'tables.{key}' in source '{entry.SourceName}' did not match any resolved OpenAPI table.");
                }
            }
        }

        return results;
    }

    /// <summary>Why an existing table is not updated by the sync (it is reported as drift), or null when the sync owns it.</summary>
    private static string? DriftReason(TableMetadata existing, TableMetadata incoming, string? normalizedRepo) =>
        !IsGitManaged(existing) ? "NOT_GIT_MANAGED"
        : IsOwnedByDifferentRepository(existing, normalizedRepo) ? RepositoryDiffersDriftReason
        : existing.Table.DataSourceType != incoming.Table.DataSourceType ? HttpApiSyncPluginTables.DataSourceTypeDiffersDriftReason
        : !existing.Table.IsActive && !IsDeactivatedBySync(existing) ? DeactivatedByAdminDriftReason
        : null;

    /// <summary>
    /// The write intent of the sync (set on every payload by <c>EnrichCommitSourceMeta</c>): the repository owns the routing, and the sync
    /// lifts only the deactivations it wrote. The upsert merges the payload with the stored state inside its transaction.
    /// </summary>
    internal static readonly CatalogWriteIntent GitSyncIntent = new()
    {
        IncomingOwnsRouting = true,
        ActivationOrigin = CatalogActivationOrigins.Sync
    };

    internal static bool IsDeactivatedBySync(TableMetadata table) =>
        !DatasetLifecycle.HasDenyingState(table.Table) &&
        table.Table.SourceMeta is not null &&
        table.Table.SourceMeta.TryGetValue(DeactivatedByMetaKey, out var value) &&
        string.Equals(value, DeactivatedBySyncValue, StringComparison.OrdinalIgnoreCase);

    public static bool IsGitManaged(TableMetadata table)
    {
        if (!HttpApiSyncPluginTables.IsSyncedTableType(table.Table.DataSourceType))
        {
            return false;
        }

        if (string.Equals(table.Table.DocumentationSource, ManagedDocumentationSource, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return table.Table.SourceMeta is not null &&
               table.Table.SourceMeta.TryGetValue(ManagedByMetaKey, out var managedBy) &&
               string.Equals(managedBy, ManagedByMetaValue, StringComparison.OrdinalIgnoreCase);
    }

    private Task AuditAsync(string eventType, HttpApiSyncRequest request, string decision, object details, CancellationToken ct) =>
        _audit.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = eventType,
            ActorSid = request.Caller?.Sid ?? new Sid("S-1-5-21-UNKNOWN"),
            TargetTable = "catalog.apis.sync",
            Decision = decision,
            DetailsJson = JsonSerializer.Serialize(new
            {
                commit = request.Commit is { } c && CommitRegex().IsMatch(c) ? c : "invalid",
                files = request.Files?.Count ?? 0,
                detail = details
            }),
            OccurredAt = _time.GetUtcNow()
        }, ct);
}

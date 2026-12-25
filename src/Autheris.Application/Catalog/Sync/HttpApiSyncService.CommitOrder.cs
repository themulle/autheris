namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

public sealed partial class HttpApiSyncService
{
    public Task<HttpApiSyncApplyOutcome> ApplyWithRollbackAsync(HttpApiSyncRequest request, CancellationToken ct = default) =>
        ApplyInternalAsync(request, ct);

    public async Task<HttpApiSyncCompensationOutcome> CompensateMixedApplyAsync(
        HttpApiSyncApplyOutcome appliedOutcome,
        HttpApiSyncRequest request,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(appliedOutcome);
        ArgumentNullException.ThrowIfNull(request);

        var governanceFailed = await HttpApiSyncGovernanceStage.UndoAsync(_governance, request, appliedOutcome.Governance).ConfigureAwait(false);
        var compensation = await CompensateRollbackItemsAsync(appliedOutcome.RollbackItems, ct).ConfigureAwait(false);
        compensation = compensation with { FailedCount = compensation.FailedCount + governanceFailed };
        await TryAuditApplyFailureAsync(
            request,
            phase: "mixed_rollback",
            code: "MIXED_SYNC_PRODUCT_FAILED",
            compensationFailed: compensation.FailedCount,
            partialApply: compensation.FailedCount > 0,
            committedCount: compensation.CommittedItems.Count,
            rolledBackCount: compensation.RolledBackItems.Count).ConfigureAwait(false);

        return compensation;
    }

    private static IReadOnlyCollection<string> ResolveCommitScopes(
        string? normalizedRepo,
        IReadOnlyDictionary<string, (ParsedHttpApiEntry Entry, int ExtractedCount)> declaredEntriesBySource,
        IReadOnlyList<PlannedWork>? deactivations = null)
    {
        if (normalizedRepo is not null)
        {
            return [$"repo:{normalizedRepo.ToLowerInvariant()}"];
        }

        var scopes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var sourceName in declaredEntriesBySource.Keys)
        {
            scopes.Add($"source:{sourceName.ToLowerInvariant()}");
        }

        if (deactivations is not null)
        {
            foreach (var d in deactivations)
            {
                if (!string.IsNullOrWhiteSpace(d.Item.SourceName))
                {
                    scopes.Add($"source:{d.Item.SourceName.ToLowerInvariant()}");
                }
            }
        }

        if (scopes.Count == 0)
        {
            scopes.Add("default");
        }

        return scopes.OrderBy(static s => s, StringComparer.Ordinal).ToList();
    }

    private static Dictionary<string, PersistedGitCommitInfo> CollectPersistedCommitByScope(
        IEnumerable<TableMetadata> existingTables)
    {
        var result = new Dictionary<string, PersistedGitCommitInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var table in existingTables)
        {
            if (!HttpApiSyncPluginTables.IsSyncedTableType(table.Table.DataSourceType) || !IsGitManaged(table))
            {
                continue;
            }

            var info = GitSyncCommitCoordinator.ReadPersistedCommitInfo(table.Table.SourceMeta, GitCommitMetaKey);
            if (info is null)
            {
                continue;
            }

            var repo = TryGetMetaValue(table, GitRepositoryMetaKey);
            if (repo is not null)
            {
                var repoKey = $"repo:{repo.ToLowerInvariant()}";
                result[repoKey] = result.TryGetValue(repoKey, out var curRepo)
                    ? GitSyncCommitCoordinator.MergePersistedInfos(curRepo, info)
                    : info;
            }

            var source = TryGetMetaValue(table, ApiSourceMetaKey);
            if (source is not null)
            {
                var sourceKey = $"source:{source.ToLowerInvariant()}";
                result[sourceKey] = result.TryGetValue(sourceKey, out var curSource)
                    ? GitSyncCommitCoordinator.MergePersistedInfos(curSource, info)
                    : info;
            }

            if (repo is null)
            {
                result["default"] = result.TryGetValue("default", out var curDefault)
                    ? GitSyncCommitCoordinator.MergePersistedInfos(curDefault, info)
                    : info;
            }
        }

        return result;
    }

    private void ValidateCommitOrderOrThrow(
        IReadOnlyCollection<string> commitScopes,
        HttpApiSyncRequest request,
        IReadOnlyDictionary<string, PersistedGitCommitInfo> persistedByScope)
    {
        var validation = GitSyncCommitCoordinator.ValidateCommitOrder(
            commitScopes,
            request.Commit,
            request.ExpectedPreviousCommit,
            request.CommitTimestamp,
            request.ParentCommits,
            persistedByScope);

        switch (validation.Failure)
        {
            case GitCommitOrderFailure.None:
                return;
            case GitCommitOrderFailure.CommitInvalid:
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.CommitInvalid, detail: validation.Detail);
            case GitCommitOrderFailure.ExpectedPreviousCommitMismatch:
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.ExpectedPreviousCommitMismatch, detail: validation.Detail);
            case GitCommitOrderFailure.StaleCommit:
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.StaleCommit, detail: validation.Detail);
        }
    }

    private TableMetadata EnrichCommitSourceMeta(
        TableMetadata payload,
        string? normalizedRepo,
        string sourceName,
        string commit,
        DateTimeOffset? commitTimestamp,
        IReadOnlyDictionary<string, PersistedGitCommitInfo> persistedByScope)
    {
        var scopeKey = normalizedRepo is not null
            ? $"repo:{normalizedRepo.ToLowerInvariant()}"
            : $"source:{sourceName.ToLowerInvariant()}";
        persistedByScope.TryGetValue(scopeKey, out var persisted);
        var (nextSeq, history) = GitSyncCommitCoordinator.PreviewNextMeta(commit, persisted);

        var meta = payload.Table.SourceMeta is not null
            ? new Dictionary<string, string>(payload.Table.SourceMeta, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        GitSyncCommitCoordinator.ApplyCommitSourceMeta(meta, commit, nextSeq, history, commitTimestamp, GitCommitMetaKey);

        return payload with
        {
            Table = payload.Table with { SourceMeta = meta },
            WriteIntent = GitSyncIntent
        };
    }

    private async Task<HttpApiSyncCompensationOutcome> CompensateWorkItemsAsync(
        IReadOnlyList<PlannedWork> appliedWorks,
        CancellationToken ct)
    {
        var rollbackItems = appliedWorks
            .Select(static w => new HttpApiSyncRollbackItem(w.Item, w.EffectivePayload!.Identifier, w.PreviousState))
            .ToList();
        return await CompensateRollbackItemsAsync(rollbackItems, ct).ConfigureAwait(false);
    }

    private async Task<HttpApiSyncCompensationOutcome> CompensateRollbackItemsAsync(
        IReadOnlyList<HttpApiSyncRollbackItem> rollbackItems,
        CancellationToken ct)
    {
        var failed = 0;
        var committed = new List<HttpApiSyncItem>();
        var rolledBack = new List<HttpApiSyncItem>();
        await using var writeScope = CatalogWriteScopeFactoryExtensions.BeginOrNoop(_catalogWriteScopes, "http-api-git-sync-rollback");

        for (var i = rollbackItems.Count - 1; i >= 0; i--)
        {
            var entry = rollbackItems[i];
            try
            {
                var current = await TryFindStoredTableAsync(entry.Identifier, ct).ConfigureAwait(false);
                if (entry.PreviousState is null)
                {
                    if (current is null)
                    {
                        rolledBack.Add(entry.Item);
                        continue;
                    }

                    var deleted = await _metadataRepository.DeleteTableMetadataAsync(entry.Identifier, ct).ConfigureAwait(false);
                    if (deleted)
                    {
                        rolledBack.Add(entry.Item);
                    }
                    else
                    {
                        // The store keeps a table that still has grants or protections: it must not stay active.
                        await DeactivateKeptTableAsync(current, ct).ConfigureAwait(false);
                        failed++;
                        committed.Add(entry.Item);
                    }
                }
                else
                {
                    if (current is not null &&
                        current.Table.IsActive == entry.PreviousState.Table.IsActive &&
                        string.Equals(TryGetMetaValue(current, GitCommitMetaKey), TryGetMetaValue(entry.PreviousState, GitCommitMetaKey), StringComparison.OrdinalIgnoreCase) &&
                        AreEquivalent(current, entry.PreviousState))
                    {
                        rolledBack.Add(entry.Item);
                        continue;
                    }

                    // The previous state is written back as it was; the stored lifecycle state of a governance decision still wins.
                    await _metadataRepository.UpsertTableMetadataAsync(
                        entry.PreviousState with { WriteIntent = GitSyncIntent with { Mode = CatalogWriteMode.Replace } }, ct).ConfigureAwait(false);
                    rolledBack.Add(entry.Item);
                }
            }
            catch (Exception)
            {
                failed++;
                committed.Add(entry.Item);
            }
        }

        return new HttpApiSyncCompensationOutcome(failed, committed, rolledBack);
    }

    /// <summary>The store keeps a table that still has grants or protections: a table created by a failed commit must not stay active.</summary>
    private async Task DeactivateKeptTableAsync(TableMetadata table, CancellationToken ct)
    {
        var meta = table.Table.SourceMeta is not null
            ? new Dictionary<string, string>(table.Table.SourceMeta, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        meta[DeactivatedByMetaKey] = DeactivatedBySyncValue;
        try
        {
            await _metadataRepository.UpsertTableMetadataAsync(
                table with { Table = table.Table with { IsActive = false, SourceMeta = meta }, WriteIntent = GitSyncIntent }, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Reported through the failed count of the compensation either way.
        }
    }

    private async Task<TableMetadata?> TryFindStoredTableAsync(TableIdentifier identifier, CancellationToken ct)
    {
        try
        {
            var page = await _metadataRepository.QueryTablesAsync(
                new CatalogTableQuery(
                    DataSource: identifier.Domain,
                    Schema: identifier.Schema,
                    NamePrefix: identifier.TableName,
                    IncludeInactive: true,
                    Limit: 20),
                ct).ConfigureAwait(false);
            var exact = page.Items.FirstOrDefault(t => t.Identifier.Equals(identifier));
            if (exact is not null)
            {
                return exact;
            }
        }
        catch (Exception)
        {
            // Fallback to single lookup if custom test fake does not support QueryTablesAsync filtering.
        }

        // A read error propagates: the caller counts the table as not rolled back instead of as already gone.
        return await _metadataRepository.GetTableMetadataAsync(identifier, ct).ConfigureAwait(false);
    }

    private async Task TryAuditApplyFailureAsync(
        HttpApiSyncRequest request,
        string phase,
        string code,
        int compensationFailed,
        bool partialApply = false,
        int committedCount = 0,
        int rolledBackCount = 0)
    {
        try
        {
            await AuditAsync(
                AuditEventTypes.HttpApiSyncRejected,
                request,
                "ERROR",
                new
                {
                    phase,
                    reason = HttpApiSyncReasons.ApplyFailed,
                    code,
                    compensation_failed = compensationFailed,
                    partial_apply = partialApply,
                    committed_count = committedCount,
                    rolled_back_count = rolledBackCount
                },
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Best-effort failure audit when audit store itself caused the failure.
        }
    }
}

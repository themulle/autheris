namespace Autheris.Application.Products.Sync;

using System;
using System.Collections.Generic;
using Autheris.Application.Common;
using Autheris.Application.Products;
using Autheris.Domain.Model;

public sealed partial class ProductSyncService
{
    private static string ResolveCommitScope(string? normalizedRepository) =>
        normalizedRepository is not null
            ? $"repo:{normalizedRepository.ToLowerInvariant()}"
            : "default";

    private static void AccumulatePersistedCommitInfo(
        IDictionary<string, PersistedGitCommitInfo> target,
        DataProduct? product)
    {
        if (product?.ManagedBy is null)
        {
            return;
        }

        var info = GitSyncCommitCoordinator.ReadPersistedCommitInfo(product.SourceMeta, GitCommitMetaKey);
        if (info is null)
        {
            return;
        }

        var scopeKey = ResolveCommitScope(GetRepository(product));
        target[scopeKey] = target.TryGetValue(scopeKey, out var current)
            ? GitSyncCommitCoordinator.MergePersistedInfos(current, info)
            : info;
    }

    private void ValidateCommitOrderOrThrow(
        string commitScope,
        ProductSyncRequest request,
        IReadOnlyDictionary<string, PersistedGitCommitInfo> persistedByScope)
    {
        var validation = GitSyncCommitCoordinator.ValidateCommitOrder(
            [commitScope],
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
                throw new ProductSyncRejectedException(ProductSyncReasons.CommitInvalid);
            case GitCommitOrderFailure.ExpectedPreviousCommitMismatch:
                throw new ProductSyncRejectedException(ProductSyncReasons.ExpectedPreviousCommitMismatch);
            case GitCommitOrderFailure.StaleCommit:
                throw new ProductSyncRejectedException(ProductSyncReasons.StaleCommit);
        }
    }

    private ProductPutRequest EnrichPutSourceMeta(
        ProductPutRequest put,
        string commitScope,
        string commit,
        DateTimeOffset? commitTimestamp,
        IReadOnlyDictionary<string, PersistedGitCommitInfo> persistedByScope)
    {
        persistedByScope.TryGetValue(commitScope, out var persisted);
        var (nextSeq, history) = GitSyncCommitCoordinator.PreviewNextMeta(commit, persisted);

        var meta = put.SourceMeta is not null
            ? new Dictionary<string, string>(put.SourceMeta, StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        GitSyncCommitCoordinator.ApplyCommitSourceMeta(meta, commit, nextSeq, history, commitTimestamp, GitCommitMetaKey);

        return put with { SourceMeta = meta };
    }
}

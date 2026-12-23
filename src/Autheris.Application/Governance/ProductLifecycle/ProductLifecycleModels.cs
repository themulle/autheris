namespace Autheris.Application.Governance.ProductLifecycle;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>An intake decision on a proposed product.</summary>
public sealed record ProductIntakeDecision(Guid Id, Guid ProductId, ProductIntakeDecisionKind Decision, string? Reason, string DecidedBy, DateTimeOffset DecidedAt);

/// <summary>What one load of a product cost and how it ended. Codes and numbers only.</summary>
public sealed record ProductLoadRun(
    Guid Id,
    Guid ProductId,
    string NodeId,
    string TriggerKind,
    DateTimeOffset StartedAt,
    long DurationMs,
    long? RowCount,
    long? ByteCount,
    bool Succeeded,
    string? ErrorCode,
    long? CostMicros);

/// <summary>The loads of one product in a window, summed by the store. No timestamps of single runs, no node names.</summary>
public sealed record ProductLoadSummary(Guid ProductId, long Runs, long Failed, DateTimeOffset LastStartedAt, long TotalDurationMs, long TotalCostMicros);

/// <summary>A request to load a product again. There is at most one per product: later requests merge into it.</summary>
public sealed record ProductRefreshRequest(Guid ProductId, string? Reason, string RequestedBy, DateTimeOffset RequestedAt, DateTimeOffset? NotBefore);

/// <summary>
/// Changes the lifecycle of a product. A separate port: the product replace (used by loads and syncs) never writes the lifecycle, so no load can
/// change it. A host-only port: modules cannot register or replace it.
/// </summary>
public interface IProductLifecycleStore
{
    /// <summary>Sets the lifecycle and the sunset facts of a product. False when the product does not exist.</summary>
    Task<bool> SetLifecycleAsync(
        Guid productId,
        DataProductLifecycle lifecycle,
        DateTimeOffset? sunsetAt,
        string? replacementSchema,
        string? replacementName,
        CancellationToken ct = default);

    Task AddIntakeDecisionAsync(ProductIntakeDecision decision, CancellationToken ct = default);

    /// <summary>The decisions of a product, newest first.</summary>
    Task<IReadOnlyList<ProductIntakeDecision>> ListIntakeDecisionsAsync(Guid productId, int limit, CancellationToken ct = default);
}

/// <summary>History of product loads for the KPI views. A host-only port.</summary>
public interface IProductLoadRunStore
{
    Task RecordAsync(ProductLoadRun run, CancellationToken ct = default);

    /// <summary>The runs of a product, newest first.</summary>
    Task<IReadOnlyList<ProductLoadRun>> ListAsync(Guid productId, int limit, CancellationToken ct = default);

    /// <summary>
    /// The runs started at or after <paramref name="since"/>, summed per product and ordered by product id; <paramref name="productId"/> narrows to one
    /// product. At most <paramref name="limit"/> products.
    /// </summary>
    Task<IReadOnlyList<ProductLoadSummary>> SummarizeAsync(DateTimeOffset since, Guid? productId, int limit, CancellationToken ct = default);

    /// <summary>Deletes runs started before <paramref name="olderThan"/>.</summary>
    Task<int> PurgeAsync(DateTimeOffset olderThan, CancellationToken ct = default);
}

/// <summary>Durable refresh requests, consumed by the leased scheduler. A host-only port.</summary>
public interface IProductRefreshQueue
{
    /// <summary>Records a request, merging it into the pending one of the product (the newest request replaces the older). False when the product does not exist.</summary>
    Task<bool> RequestAsync(ProductRefreshRequest request, CancellationToken ct = default);

    /// <summary>The requests that may run at <paramref name="now"/> (no or past <c>NotBefore</c>), oldest first.</summary>
    Task<IReadOnlyList<ProductRefreshRequest>> ListDueAsync(DateTimeOffset now, int limit, CancellationToken ct = default);

    /// <summary>Takes a request off the queue when it is still the one that was read (a request merged in the meantime stays queued).</summary>
    Task<bool> TryCompleteAsync(Guid productId, DateTimeOffset requestedAt, CancellationToken ct = default);
}

namespace Autheris.Tests.Unit.TestDoubles;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.Olap;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Model;

/// <summary>A cost quota that answers every admission with <see cref="Outcome"/> and records admissions and settlements.</summary>
internal sealed class FakeQueryCostQuota : IQueryCostQuota
{
    private int _next;

    public Func<QueryCostRequest, QueryCostAdmission> Outcome { get; set; } = _ => Admission(QueryCostOutcome.Admitted);

    public ConcurrentQueue<QueryCostRequest> Admits { get; } = new();

    public ConcurrentQueue<(QueryCostAdmission Admission, int ActualCost)> Settles { get; } = new();

    public bool Touched => !Admits.IsEmpty || !Settles.IsEmpty;

    /// <summary>A distinct admission (the record compares by value, so each carries its own scope tag).</summary>
    public static QueryCostAdmission Admission(QueryCostOutcome outcome, int reserved = 10, int max = 2000, int retryAfter = 0, string? tag = null) =>
        new(outcome, "subject", ClientQuotaPolicy.ForTier(ClientTier.Standard), reserved, max, 0, retryAfter, tag);

    public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
    {
        Admits.Enqueue(request);
        var admission = Outcome(request);
        return Task.FromResult(admission.Scope is null && admission.Outcome == QueryCostOutcome.Admitted
            ? admission with { Scope = "admission-" + Interlocked.Increment(ref _next) }
            : admission);
    }

    public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct)
    {
        Settles.Enqueue((admission, actualCost));
        return Task.FromResult<CostQuotaResult?>(null);
    }

    public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
}

/// <summary>Resolves every caller to one subject with a fixed per-scope policy.</summary>
internal sealed class FixedTierResolver(ClientQuotaPolicy policy) : IClientTierResolver
{
    public Task<ClientQuotaContext> ResolveAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, CancellationToken ct = default) =>
        Task.FromResult(new ClientQuotaContext("subject-1", ClientTier.Standard, policy, "Agent.Read"));
}

/// <summary>An OLAP engine that records each request and returns two rows.</summary>
internal sealed class RecordingOlapEngine : IDuckDbOlapEngine
{
    public ConcurrentQueue<OlapQueryRequest> Requests { get; } = new();

    public Task<OlapQueryResult> ExecuteOlapQueryAsync(OlapQueryRequest request, CancellationToken ct = default)
    {
        Requests.Enqueue(request);
        return Task.FromResult(new OlapQueryResult(["x"], [new List<object?> { 1 }, new List<object?> { 2 }], 2, TimeSpan.FromMilliseconds(1)));
    }

    public Task<OlapQueryResult> ExecuteGeneratedAsync(GeneratedOlapQuery query, IReadOnlyList<OlapTableSource> sources, int? limit = null, CancellationToken ct = default) =>
        throw new NotSupportedException();

    public void Dispose()
    {
    }
}

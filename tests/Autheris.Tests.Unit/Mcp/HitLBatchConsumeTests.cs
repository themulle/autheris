namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class HitLBatchConsumeTests
{
    private const string Tool = "query_sql";
    private const string Tenant = "tenant-a";
    private const string Requester = "S-1-5-21-REQ";
    private const string MarkerPrefix = "hitl:consumed:";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private static readonly TableIdentifier Table1 = new("hr", "dbo", "salaries");
    private static readonly TableIdentifier Table2 = new("hr", "dbo", "bonuses");
    private static readonly TableIdentifier Table3 = new("hr", "dbo", "reviews");

    [Fact]
    public async Task Batch_AllValid_ConsumesAllTickets()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var a = await h.IssueAsync(svc, Table1);
        var b = await h.IssueAsync(svc, Table2);

        (await svc.TryConsumeApprovedTicketsAsync([a, b])).ShouldBeTrue();

        (await svc.TryConsumeApprovedTicketsAsync([a, b])).ShouldBeFalse();
        (await Single(svc, a)).ShouldBeFalse();
        (await Single(svc, b)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_SecondTicketExpired_LeavesFirstTicketConsumable()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var expiring = await h.IssueAsync(svc, Table1);
        h.Time.Advance(TimeSpan.FromSeconds(40));
        var fresh = await h.IssueAsync(svc, Table2);
        h.Time.Advance(TimeSpan.FromSeconds(30));

        (await svc.TryConsumeApprovedTicketsAsync([fresh, expiring])).ShouldBeFalse();

        // A leftover marker or local consume of the fresh ticket would make this fail.
        (await Single(svc, fresh)).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_SecondTicketAlreadyConsumedInCluster_ReleasesFirstMarker()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        (await h.Store.SetIfNotExistsAsync<object?>(MarkerPrefix + second.ApprovalId, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();

        (await svc.TryConsumeApprovedTicketsAsync([first, second])).ShouldBeFalse();

        (await h.Store.GetAsync<bool?>(MarkerPrefix + first.ApprovalId)).ShouldBeNull();
        (await Single(svc, first)).ShouldBeTrue();
        (await Single(svc, second)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_ClusterPartitionFailClosed_ConsumesNothing()
    {
        var h = new Harness();
        var svc = h.CreateNode(failClosed: true);
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        h.ClaimHook = (n, _) => n == 2
            ? throw new ClusterStateUnavailableException("set_if_not_exists", "k", new InvalidOperationException("redis down"))
            : ValueTask.CompletedTask;

        (await svc.TryConsumeApprovedTicketsAsync([second, first])).ShouldBeFalse();

        (await h.Store.GetAsync<bool?>(MarkerPrefix + first.ApprovalId)).ShouldBeNull();
        (await Single(svc, first)).ShouldBeTrue();
        (await Single(svc, second)).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_ClusterPartitionFailOpen_DoesNotRemoveUnwrittenMarkers()
    {
        var h = new Harness();
        var svc = h.CreateNode(failClosed: false);
        var older = await h.IssueAsync(svc, Table1);
        h.Time.Advance(TimeSpan.FromSeconds(40));
        var newer = await h.IssueAsync(svc, Table2);
        h.ClaimHook = (n, _) =>
        {
            if (n != 2)
            {
                return ValueTask.CompletedTask;
            }

            // The older ticket expires while the claims are in flight, so re-validation fails after the claim.
            h.Time.Advance(TimeSpan.FromSeconds(30));
            throw new ClusterStateUnavailableException("set_if_not_exists", "k", new InvalidOperationException("redis down"));
        };

        (await svc.TryConsumeApprovedTicketsAsync([older, newer])).ShouldBeFalse();

        var claims = h.Claims.ToArray();
        claims.Length.ShouldBe(2);
        h.Removed.ToArray().ShouldBe([claims[0]]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_RemoveFails_RemainsDeniedAndLogs()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        (await h.Store.SetIfNotExistsAsync<object?>(MarkerPrefix + second.ApprovalId, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();
        h.RemoveHook = (_, _) => throw new InvalidOperationException("redis down");

        (await svc.TryConsumeApprovedTicketsAsync([first, second])).ShouldBeFalse();

        h.Logger.Warnings.ShouldContain(static m => m.Contains("stays burned", StringComparison.Ordinal));
        (await Single(svc, first)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_ParallelOverlappingBatchesCrossNode_ExactlyOneWinsNoDeadlock()
    {
        var h = new Harness();
        var nodeA = h.CreateNode();
        var nodeB = h.CreateNode();
        var tickets = new[]
        {
            await h.IssueAsync(nodeA, Table1),
            await h.IssueAsync(nodeA, Table2),
            await h.IssueAsync(nodeA, Table3),
        };

        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = new List<Task<bool>>();
        for (var i = 0; i < 8; i++)
        {
            var svc = i % 2 == 0 ? nodeA : nodeB;
            var batch = i % 3 == 0 ? tickets.Reverse().ToArray() : tickets.ToArray();
            tasks.Add(Task.Run(async () =>
            {
                await gate.Task.ConfigureAwait(false);
                return await svc.TryConsumeApprovedTicketsAsync(batch).ConfigureAwait(false);
            }));
        }

        gate.SetResult();
        var outcomes = await Task.WhenAll(tasks).WaitAsync(Timeout);

        outcomes.Count(static x => x).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_MixedCaseIdsAcrossBatches_NoDeadlockAndSingleWinner()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var tickets = new[]
        {
            await h.IssueAsync(svc, Table1),
            await h.IssueAsync(svc, Table2),
            await h.IssueAsync(svc, Table3),
        };

        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = new List<Task<bool>>();
        for (var i = 0; i < 8; i++)
        {
            var batch = tickets
                .Select((t, idx) => (idx + i) % 2 == 0 ? t with { ApprovalId = t.ApprovalId.ToUpperInvariant() } : t)
                .ToArray();
            if (i % 2 == 1)
            {
                Array.Reverse(batch);
            }

            tasks.Add(Task.Run(async () =>
            {
                await gate.Task.ConfigureAwait(false);
                return await svc.TryConsumeApprovedTicketsAsync(batch).ConfigureAwait(false);
            }));
        }

        gate.SetResult();
        var outcomes = await Task.WhenAll(tasks).WaitAsync(Timeout);

        outcomes.Count(static x => x).ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_CaseVariantApprovalId_UsesCanonicalMarkerKey()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var a = await h.IssueAsync(svc, Table1);
        var b = await h.IssueAsync(svc, Table2);
        var c = await h.IssueAsync(svc, Table3);

        (await svc.TryConsumeApprovedTicketsAsync([
            a with { ApprovalId = a.ApprovalId.ToUpperInvariant() },
            b with { ApprovalId = b.ApprovalId.ToUpperInvariant() }])).ShouldBeTrue();
        (await Single(svc, c with { ApprovalId = c.ApprovalId.ToUpperInvariant() })).ShouldBeTrue();

        foreach (var t in new[] { a, b, c })
        {
            (await h.Store.GetAsync<bool?>(MarkerPrefix + t.ApprovalId)).ShouldBe(true);
            (await h.Store.GetAsync<bool?>(MarkerPrefix + t.ApprovalId.ToUpperInvariant())).ShouldBeNull();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_Cancelled_ReleasesWrittenMarkers()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        const string foreignKey = MarkerPrefix + "foreign-ticket";
        (await h.Store.SetIfNotExistsAsync<object?>(foreignKey, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();
        using var cts = new CancellationTokenSource();
        h.ClaimHook = (n, ct) =>
        {
            if (n != 2)
            {
                return ValueTask.CompletedTask;
            }

            cts.Cancel();
            ct.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
        };

        await Should.ThrowAsync<OperationCanceledException>(async () =>
            await svc.TryConsumeApprovedTicketsAsync([second, first], cts.Token));

        (await h.Store.GetAsync<bool?>(MarkerPrefix + first.ApprovalId)).ShouldBeNull();
        (await h.Store.GetAsync<bool?>(foreignKey)).ShouldBe(true);
        h.Removed.ToArray().ShouldBe([MarkerPrefix + first.ApprovalId]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_ReleaseDoesNotRemoveForeignMarker()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        (await h.Store.SetIfNotExistsAsync<object?>(MarkerPrefix + second.ApprovalId, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();

        (await svc.TryConsumeApprovedTicketsAsync([first, second])).ShouldBeFalse();

        h.Removed.ToArray().ShouldNotContain(MarkerPrefix + second.ApprovalId);
        (await h.Store.GetAsync<bool?>(MarkerPrefix + second.ApprovalId)).ShouldBe(true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_SameNodeLoserWhileClaimInFlight_DoesNotBurnLocalEntry()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        var reachedSecondClaim = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        h.ClaimHook = async (n, _) =>
        {
            if (n == 2)
            {
                reachedSecondClaim.SetResult();
                await release.Task;
            }
        };

        var winner = Task.Run(() => svc.TryConsumeApprovedTicketsAsync([first, second]));
        await reachedSecondClaim.Task.WaitAsync(Timeout);

        // The winner holds the first marker in flight; this attempt loses on it and must not burn the shared entry.
        (await svc.TryConsumeApprovedTicketsAsync([first, second])).ShouldBeFalse();

        release.SetResult();
        (await winner.WaitAsync(Timeout)).ShouldBeTrue();
        (await Single(svc, first)).ShouldBeFalse();
        (await Single(svc, second)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_ForeignClusterMarkerWithoutInFlightClaim_BurnsLocalEntry()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var (first, second) = await h.IssueOrderedPairAsync(svc);
        (await h.Store.SetIfNotExistsAsync<object?>(MarkerPrefix + first.ApprovalId, true, TimeSpan.FromMinutes(5))).ShouldBeTrue();

        (await svc.TryConsumeApprovedTicketsAsync([first, second])).ShouldBeFalse();

        // Even after the foreign marker disappears, the local copy stays burned; the other ticket is untouched.
        (await h.Store.RemoveAsync(MarkerPrefix + first.ApprovalId)).ShouldBeTrue();
        (await Single(svc, first)).ShouldBeFalse();
        (await Single(svc, second)).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_DuplicateApprovalIds_ReturnsFalse()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var a = await h.IssueAsync(svc, Table1);
        var b = await h.IssueAsync(svc, Table2);

        (await svc.TryConsumeApprovedTicketsAsync([a, b, a])).ShouldBeFalse();
        (await svc.TryConsumeApprovedTicketsAsync([a, a with { ApprovalId = a.ApprovalId.ToUpperInvariant() }])).ShouldBeFalse();

        h.Claims.ShouldBeEmpty();
        (await Single(svc, a)).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Batch_Empty_ReturnsFalse()
    {
        var svc = new Harness().CreateNode();

        (await svc.TryConsumeApprovedTicketsAsync([])).ShouldBeFalse();
        (await svc.TryConsumeApprovedTicketsAsync(null!)).ShouldBeFalse();
    }

    [Fact]
    public async Task Batch_SingleTicket_DelegatesToSingleConsume()
    {
        var h = new Harness();
        var svc = h.CreateNode();
        var a = await h.IssueAsync(svc, Table1);

        (await svc.TryConsumeApprovedTicketsAsync([a])).ShouldBeTrue();
        (await Single(svc, a)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DefaultInterfaceImpl_MultiTicket_IsSequentialAndStopsAtFirstFailure()
    {
        var fake = new MinimalService(failOnCall: 2);
        IHitLStepUpApprovalService svc = fake;
        var requests = Enumerable.Range(0, 3)
            .Select(i => new HitLTicketConsumeRequest($"id-{i}", Tool, Tenant, Requester, Table1, null))
            .ToArray();

        (await svc.TryConsumeApprovedTicketsAsync(requests)).ShouldBeFalse();

        fake.Calls.ShouldBe(["id-0", "id-1"]);
        (await svc.TryConsumeApprovedTicketsAsync([])).ShouldBeFalse();
    }

    private static Task<bool> Single(HitLStepUpApprovalService svc, HitLTicketConsumeRequest r) =>
        svc.TryConsumeApprovedTicketAsync(r.ApprovalId, r.ToolName, r.TenantId, r.RequesterSid, r.TargetTable, r.Justification);

    private sealed class Harness
    {
        private readonly byte[] _secret = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        private int _claimCount;

        public Harness()
        {
            Store = new InMemoryClusterStateProvider(Time);
            Stub = new StubClusterStateProvider(Time)
            {
                OnSetIfNotExists = async (key, value, ttl, ct) =>
                {
                    if (key.StartsWith(MarkerPrefix, StringComparison.Ordinal) && key != MarkerPrefix + "foreign-ticket")
                    {
                        var n = Interlocked.Increment(ref _claimCount);
                        Claims.Enqueue(key);
                        if (ClaimHook is not null)
                        {
                            await ClaimHook(n, ct);
                        }
                    }

                    return await Store.SetIfNotExistsAsync(key, value, ttl, ct);
                },
                OnRemove = async (key, ct) =>
                {
                    Removed.Enqueue(key);
                    if (RemoveHook is not null)
                    {
                        await RemoveHook(key, ct);
                    }

                    return await Store.RemoveAsync(key, ct);
                },
            };
        }

        public FakeTimeProvider Time { get; } = new(DateTimeOffset.Parse("2026-01-01T00:00:00Z"));
        public InMemoryClusterStateProvider Store { get; }
        public StubClusterStateProvider Stub { get; }
        public ConcurrentQueue<string> Claims { get; } = new();
        public ConcurrentQueue<string> Removed { get; } = new();
        public TestLogger Logger { get; } = new();
        public Func<int, CancellationToken, ValueTask>? ClaimHook { get; set; }
        public Func<string, CancellationToken, ValueTask>? RemoveHook { get; set; }

        public HitLStepUpApprovalService CreateNode(bool failClosed = true)
        {
            var options = Options.Create(new GatewayOptions
            {
                DataMasking = new DataMaskingOptions { HmacSecretKeyVaultRef = "kv://test/hitl-hmac" },
                HitLStepUp = new HitLStepUpOptions
                {
                    Enabled = true,
                    ApprovalTimeoutSeconds = 60,
                    RequireDifferentApprover = true,
                    RequireTotp2Fa = false,
                    FailClosedOnClusterPartition = failClosed,
                },
            });
            return new HitLStepUpApprovalService(
                options,
                Logger,
                clusterState: Stub,
                secretProvider: new StaticKeyVaultSecretProvider(_secret),
                timeProvider: Time);
        }

        public async Task<HitLTicketConsumeRequest> IssueAsync(HitLStepUpApprovalService svc, TableIdentifier table)
        {
            var justification = $"stepup:v1:{table}";
            var challenge = await svc.CreateChallengeAsync(Tool, Tenant, Requester, table, justification);
            var approval = await svc.ApproveStepUpRequestAsync(
                challenge.ApprovalId,
                new HitLApproverContext("S-1-5-21-APP", ["S-1-5-21-APP"], Tenant));
            approval.IsApproved.ShouldBeTrue();
            return new HitLTicketConsumeRequest(challenge.ApprovalId, Tool, Tenant, Requester, table, justification);
        }

        // Returns the two requests ordered the way the service claims them (case-insensitive id order).
        public async Task<(HitLTicketConsumeRequest First, HitLTicketConsumeRequest Second)> IssueOrderedPairAsync(HitLStepUpApprovalService svc)
        {
            var a = await IssueAsync(svc, Table1);
            var b = await IssueAsync(svc, Table2);
            return StringComparer.OrdinalIgnoreCase.Compare(a.ApprovalId, b.ApprovalId) < 0 ? (a, b) : (b, a);
        }
    }

    private sealed class TestLogger : CapturingLogger, ILogger<HitLStepUpApprovalService>;

    private sealed class MinimalService(int failOnCall) : IHitLStepUpApprovalService
    {
        public List<string> Calls { get; } = [];

        public Task<HitLApprovalResult> RequestStepUpApprovalAsync(string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<HitLApprovalResult> ApproveStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? totpCode, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<HitLApprovalResult> RejectStepUpRequestAsync(string approvalId, HitLApproverContext approver, string? reason = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<HitLApprovalTicket?> GetTicketAsync(string approvalId, CancellationToken ct = default)
            => throw new NotSupportedException();

        public IReadOnlyList<HitLApprovalTicket> GetPendingTickets(string? tenantId = null)
            => throw new NotSupportedException();

        public Task<bool> TryConsumeApprovedTicketAsync(string approvalId, string toolName, string tenantId, string requesterSid, TableIdentifier targetTable, string? justification = null, CancellationToken ct = default)
        {
            Calls.Add(approvalId);
            return Task.FromResult(Calls.Count != failOnCall);
        }
    }

    // Helper types placed after all [Fact] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class StaticKeyVaultSecretProvider(byte[] secret) : IKeyVaultSecretProvider
    {
        public string? GetSecret(string reference) => null;
        public byte[] GetSecretBytes(string reference) => secret;
    }
}

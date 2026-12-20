namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Unit.Hosting.Cluster;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>Issue #1854: one replica per interval verifies the audit hash chain; the others adopt its verdict.</summary>
[Trait("Category", "Security")]
public sealed class AuditChainIntegrityMonitorLeaseTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromHours(24);
    private static readonly byte[] AuditKey = System.Text.Encoding.UTF8.GetBytes("0123456789012345678901234567890123456789");
    private static readonly byte[] VerdictKey = AuditHmacKeyRing.DeriveVerdictKey(AuditKey);

    private static SharedAuditChainVerdict Signed(bool completed, bool intact, DateTimeOffset checkedAt, string slotId = "slot-1") =>
        SharedAuditChainVerdict.Sign(VerdictKey, completed, intact, checkedAt, 0, slotId, "node-a");

    private static Task PutVerdictAsync(InMemoryClusterStateProvider state, SharedAuditChainVerdict verdict) =>
        state.SetAsync(AuditChainIntegrityMonitor.VerdictKey, verdict, TimeSpan.FromDays(3)).AsTask();

    private static AuditChainIntegrityMonitor Monitor(CountingAuditRepository repo, IDistributedClusterStateProvider state, TimeProvider time) =>
        new(repo, Options.Create(new GatewayOptions()), NullLogger<AuditChainIntegrityMonitor>.Instance, time, clusterState: state);

    [Fact]
    public async Task One_replica_per_interval_verifies_and_the_other_adopts_its_verdict()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var repoA = new CountingAuditRepository(intact: true);
        var repoB = new CountingAuditRepository(intact: true);
        var a = Monitor(repoA, state, time);
        var b = Monitor(repoB, state, time);

        await a.RunScheduledCycleAsync(Interval, CancellationToken.None);
        time.Advance(TimeSpan.FromMinutes(1));
        await b.RunScheduledCycleAsync(Interval, CancellationToken.None);

        repoA.Calls.ShouldBe(1);
        repoB.Calls.ShouldBe(0, "the slot of this interval is taken; the verification is not repeated");
        b.LastCheckedAt.ShouldBe(a.LastCheckedAt);
        b.IsViolated.ShouldBeFalse();

        // The next interval: the slot expired, the first replica to tick verifies.
        time.Advance(Interval);
        await b.RunScheduledCycleAsync(Interval, CancellationToken.None);
        repoB.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task A_violation_found_by_the_verifying_replica_is_adopted()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var a = Monitor(new CountingAuditRepository(intact: false), state, time);
        var b = Monitor(new CountingAuditRepository(intact: true), state, time);

        await a.RunScheduledCycleAsync(Interval, CancellationToken.None);
        time.Advance(TimeSpan.FromMinutes(1));
        await b.RunScheduledCycleAsync(Interval, CancellationToken.None);

        b.IsViolated.ShouldBeTrue();
    }

    [Fact]
    public async Task Shared_intact_verdict_older_than_the_violation_never_clears_it()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        await PutVerdictAsync(state, Signed(completed: true, intact: true, time.GetUtcNow() - TimeSpan.FromMinutes(5)));
        var monitor = Monitor(new CountingAuditRepository(intact: false), state, time);
        await monitor.VerifyNowAsync();

        await monitor.AdoptSharedVerdictAsync(Interval, CancellationToken.None);

        monitor.IsViolated.ShouldBeTrue();
    }

    [Fact]
    public async Task An_incomplete_shared_verdict_never_clears_a_violation()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var monitor = Monitor(new CountingAuditRepository(intact: false), state, time);
        await monitor.VerifyNowAsync();
        time.Advance(TimeSpan.FromMinutes(1));
        await PutVerdictAsync(state, Signed(completed: false, intact: false, time.GetUtcNow()));

        await monitor.AdoptSharedVerdictAsync(Interval, CancellationToken.None);

        monitor.IsViolated.ShouldBeTrue();
        monitor.LastRunFailed.ShouldBeTrue();
    }

    [Fact]
    public async Task A_forged_verdict_without_a_valid_mac_is_not_adopted_and_the_replica_verifies()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var repo = new CountingAuditRepository(intact: false);
        var monitor = Monitor(repo, state, time);
        await state.SetIfNotExistsAsync(AuditChainIntegrityMonitor.VerificationSlotKey, "slot-1", TimeSpan.FromHours(20));

        // No MAC, then a MAC made with another key: a writer of the cluster store reporting "intact".
        await PutVerdictAsync(state, new SharedAuditChainVerdict(true, true, time.GetUtcNow(), 0, "slot-1", "node-x", null));
        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);
        monitor.IsViolated.ShouldBeTrue("the forged intact verdict must not be adopted; the own verification found the violation");
        repo.Calls.ShouldBe(1);

        var otherKey = AuditHmacKeyRing.DeriveVerdictKey(System.Text.Encoding.UTF8.GetBytes("another-audit-key-that-is-not-the-ring-key"));
        time.Advance(TimeSpan.FromMinutes(1));
        await PutVerdictAsync(state, SharedAuditChainVerdict.Sign(otherKey, true, true, time.GetUtcNow(), 0, "slot-1", "node-x"));
        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);
        monitor.IsViolated.ShouldBeTrue();
        repo.Calls.ShouldBe(2);
    }

    [Theory]
    [InlineData("intact")]
    [InlineData("completed")]
    [InlineData("checkedAt")]
    [InlineData("legacy")]
    [InlineData("slot")]
    [InlineData("node")]
    public void A_tampered_field_invalidates_the_mac(string field)
    {
        var at = new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero);
        var verdict = SharedAuditChainVerdict.Sign(VerdictKey, completed: true, intact: false, at, 7, "slot-1", "node-a");
        verdict.HasValidMac(VerdictKey).ShouldBeTrue();

        var tampered = field switch
        {
            "intact" => verdict with { Intact = true },
            "completed" => verdict with { Completed = false },
            "checkedAt" => verdict with { CheckedAt = at.AddSeconds(1) },
            "legacy" => verdict with { LegacyVerifiedThroughSequence = 8 },
            "slot" => verdict with { SlotId = "slot-2" },
            _ => verdict with { NodeId = "node-b" },
        };

        tampered.HasValidMac(VerdictKey).ShouldBeFalse();
    }

    [Fact]
    public async Task A_tampered_verdict_is_rejected_and_the_replica_verifies()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var repo = new CountingAuditRepository(intact: false);
        var monitor = Monitor(repo, state, time);
        await state.SetIfNotExistsAsync(AuditChainIntegrityMonitor.VerificationSlotKey, "slot-1", TimeSpan.FromHours(20));
        await PutVerdictAsync(state, Signed(completed: true, intact: false, time.GetUtcNow()) with { Intact = true });

        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);

        repo.Calls.ShouldBe(1);
        monitor.IsViolated.ShouldBeTrue();
    }

    [Fact]
    public async Task A_stale_verdict_is_ignored_and_the_replica_verifies()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var repo = new CountingAuditRepository(intact: false);
        var monitor = Monitor(repo, state, time);
        await state.SetIfNotExistsAsync(AuditChainIntegrityMonitor.VerificationSlotKey, "slot-1", TimeSpan.FromHours(20));
        // A genuine intact verdict, replayed two intervals later.
        await PutVerdictAsync(state, Signed(completed: true, intact: true, time.GetUtcNow() - (Interval * 2)));

        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);

        repo.Calls.ShouldBe(1);
        monitor.IsViolated.ShouldBeTrue();
    }

    [Fact]
    public async Task Without_an_audit_key_every_replica_verifies_on_its_own()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var repoA = new CountingAuditRepository(intact: true, useDefaultKey: false);
        var repoB = new CountingAuditRepository(intact: true, useDefaultKey: false);

        await Monitor(repoA, state, time).RunScheduledCycleAsync(Interval, CancellationToken.None);
        await Monitor(repoB, state, time).RunScheduledCycleAsync(Interval, CancellationToken.None);

        repoA.Calls.ShouldBe(1);
        repoB.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task An_unreachable_cluster_state_verifies_locally()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var repo = new CountingAuditRepository(intact: true);
        var monitor = Monitor(repo, new ClusterLeaseRunnerTests.UnavailableClusterState(), time);

        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);

        repo.Calls.ShouldBe(1);
        monitor.LastCheckedAt.ShouldNotBeNull();
    }

    [Fact]
    public async Task A_held_slot_without_a_verdict_does_not_suppress_verification_past_the_freshness_window()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        await state.SetIfNotExistsAsync(AuditChainIntegrityMonitor.VerificationSlotKey, "held", TimeSpan.FromDays(30));
        var repo = new CountingAuditRepository(intact: true);
        var monitor = Monitor(repo, state, time);

        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);
        repo.Calls.ShouldBe(0, "within the freshness window the slot holder is still verifying");

        time.Advance(Interval + TimeSpan.FromHours(2));
        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);

        repo.Calls.ShouldBe(1, "no valid shared verdict newer than the interval plus tolerance exists, so the replica verifies on its own");
        monitor.LastCheckedAt.ShouldBe(time.GetUtcNow());
    }

    [Fact]
    public async Task A_deleted_verdict_does_not_keep_an_adopted_verdict_forever()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var a = Monitor(new CountingAuditRepository(intact: true), state, time);
        var repoB = new CountingAuditRepository(intact: true);
        var b = Monitor(repoB, state, time);

        await a.RunScheduledCycleAsync(Interval, CancellationToken.None);
        time.Advance(TimeSpan.FromMinutes(1));
        await b.RunScheduledCycleAsync(Interval, CancellationToken.None);
        repoB.Calls.ShouldBe(0);

        // The verdict is removed and the slot is kept occupied by another writer of the cluster store.
        time.Advance(Interval);
        await state.RemoveAsync(AuditChainIntegrityMonitor.VerdictKey);
        await state.SetAsync(AuditChainIntegrityMonitor.VerificationSlotKey, "held", TimeSpan.FromDays(30));
        await b.RunScheduledCycleAsync(Interval, CancellationToken.None);
        repoB.Calls.ShouldBe(0, "the adopted verdict is still within the freshness window");

        time.Advance(TimeSpan.FromHours(2));
        await b.RunScheduledCycleAsync(Interval, CancellationToken.None);
        repoB.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task A_verdict_of_a_foreign_slot_does_not_suppress_verification_past_the_freshness_window()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 17, 0, 0, 0, TimeSpan.Zero));
        var state = new InMemoryClusterStateProvider(time);
        var repo = new CountingAuditRepository(intact: true);
        var monitor = Monitor(repo, state, time);
        await monitor.VerifyNowAsync();
        repo.Calls.ShouldBe(1);

        time.Advance(Interval + TimeSpan.FromHours(2));
        await PutVerdictAsync(state, Signed(completed: true, intact: true, time.GetUtcNow() - TimeSpan.FromMinutes(1), slotId: "other"));
        await state.SetAsync(AuditChainIntegrityMonitor.VerificationSlotKey, "held", TimeSpan.FromDays(30));

        await monitor.RunScheduledCycleAsync(Interval, CancellationToken.None);

        repo.Calls.ShouldBe(2);
    }

    private sealed class CountingAuditRepository(bool intact, byte[]? key = null, bool useDefaultKey = true) : IAuditLogRepository, IAuditPurgeKeyProvider
    {
        public byte[]? GetAuditHmacKey() => key ?? (useDefaultKey ? AuditKey : null);

        public int Calls { get; private set; }

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;

        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null, int limit = 1000, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<Autheris.Application.Governance.Paging.AuditLogPage> QueryAuditLogPageAsync(
            Autheris.Application.Governance.Paging.AuditLogPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(intact);
        }
    }
}

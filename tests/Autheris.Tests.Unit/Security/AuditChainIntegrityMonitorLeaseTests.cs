namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Health;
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
        await state.SetAsync(
            AuditChainIntegrityMonitor.VerdictKey,
            new SharedAuditChainVerdict(Completed: true, Intact: true, time.GetUtcNow() - TimeSpan.FromMinutes(5), 0),
            TimeSpan.FromDays(3));
        var monitor = Monitor(new CountingAuditRepository(intact: false), state, time);
        await monitor.VerifyNowAsync();

        await monitor.AdoptSharedVerdictAsync(CancellationToken.None);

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
        await state.SetAsync(
            AuditChainIntegrityMonitor.VerdictKey,
            new SharedAuditChainVerdict(Completed: false, Intact: false, time.GetUtcNow(), 0),
            TimeSpan.FromDays(3));

        await monitor.AdoptSharedVerdictAsync(CancellationToken.None);

        monitor.IsViolated.ShouldBeTrue();
        monitor.LastRunFailed.ShouldBeTrue();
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

    private sealed class CountingAuditRepository(bool intact) : IAuditLogRepository
    {
        public int Calls { get; private set; }

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;

        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default) => Task.CompletedTask;

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null, int limit = 1000, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>(Array.Empty<AuditLogEntry>());

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(intact);
        }
    }
}

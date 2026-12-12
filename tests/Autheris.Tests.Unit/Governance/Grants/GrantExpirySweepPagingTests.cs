namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// The reminder and timeout sweeps page through all candidates (keyset, bounded per sweep, resumed on the next sweep), so rows
/// that are not due yet never starve due rows of the same or another tenant.
/// </summary>
[Trait("Category", "Security")]
public sealed class GrantExpirySweepPagingTests
{
    private static readonly TenantId TenantA = new("tenant-long");
    private static readonly TenantId TenantB = new("tenant-short");
    private static readonly TableIdentifier TableA = new("warehouse", "dbo", "orders");
    private static readonly TableIdentifier TableB = new("warehouse", "dbo", "customers");
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    [Trait("Category", "Security")]
    public async Task Reminder_sweep_reaches_a_due_final_stage_behind_501_stage_zero_grants()
    {
        var store = new PagingStore();
        // 501 grants that already received their final reminder and expire sooner than the due grant fill the first page.
        for (var i = 0; i < 501; i++)
        {
            store.Grants.Add(Grant(TenantA, Now.AddDays(1).AddMinutes(i), stage: 2));
        }

        // 501 grants far from expiry at stage 0 (not due yet).
        for (var i = 0; i < 501; i++)
        {
            store.Grants.Add(Grant(TenantA, Now.AddDays(100).AddMinutes(i), stage: 0));
        }

        var due = Grant(TenantB, Now.AddDays(6), stage: 1);
        store.Grants.Add(due);

        var summary = await Service(store).RunSweepAsync();

        summary.NoticesSent.ShouldBe(1);
        store.MarkedStages.ShouldBe([(due.Id, 2)]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Reminder_sweep_is_bounded_per_run_and_resumes_on_the_next_run()
    {
        var store = new PagingStore();
        var notDue = GrantExpiryHostedService.MaxPagesPerSweep * GrantExpiryHostedService.SweepPageSize;
        for (var i = 0; i < notDue; i++)
        {
            store.Grants.Add(Grant(TenantA, Now.AddDays(1).AddSeconds(i), stage: 2));
        }

        var due = Grant(TenantB, Now.AddDays(6), stage: 1);
        store.Grants.Add(due);
        var service = Service(store);

        (await service.RunSweepAsync()).NoticesSent.ShouldBe(0);
        store.ReminderPageCalls.ShouldBe(GrantExpiryHostedService.MaxPagesPerSweep);

        store.ReminderPageCalls = 0;
        (await service.RunSweepAsync()).NoticesSent.ShouldBe(1);
        store.ReminderPageCalls.ShouldBe(1);
        store.MarkedStages.ShouldBe([(due.Id, 2)]);

        // The pass was exhausted, so the next run starts from the beginning again.
        store.ReminderAfter.Clear();
        await service.RunSweepAsync();
        store.ReminderAfter[0].ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Timeout_sweep_reaches_a_due_request_behind_a_full_page_of_long_timeout_requests()
    {
        var store = new PagingStore();
        // Tenant A: 600 old requests on a 365-day route, none due.
        for (var i = 0; i < 600; i++)
        {
            store.Requests.Add(Request(TenantA, TableA, Now.AddDays(-100).AddMinutes(i)));
        }

        // Tenant B: one newer request on a 30-day route, due.
        var due = Request(TenantB, TableB, Now.AddDays(-31));
        var fresh = Request(TenantB, TableB, Now.AddDays(-29));
        store.Requests.Add(due);
        store.Requests.Add(fresh);

        var summary = await Service(store).RunSweepAsync();

        summary.RequestsTimedOut.ShouldBe(1);
        store.ExpiredRequests.ShouldBe([due.Id]);
        store.RequestedAtOrBefore.ShouldAllBe(cutoff => cutoff == Now.AddDays(-GrantExpiryHostedService.MinRequestTimeoutDays));
    }

    [Theory]
    [InlineData(30, -30, true)]
    [InlineData(30, -29, false)]
    [InlineData(0, -1, true)]
    [InlineData(-5, -1, true)]
    [Trait("Category", "Security")]
    public void Request_timeout_never_falls_below_one_day(int routeDays, int ageDays, bool expected)
    {
        GrantExpiryHostedService.IsRequestTimedOut(Now, Now.AddDays(ageDays), routeDays).ShouldBe(expected);
    }

    private static GrantExpiryHostedService Service(PagingStore store) =>
        new(store, new PerTenantRouter(), NullLogger<GrantExpiryHostedService>.Instance, timeProvider: new FakeTimeProvider(Now));

    private static Consent Grant(TenantId tenant, DateTimeOffset validTo, int stage) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = tenant == TenantA ? TableA : TableB,
        TenantId = tenant,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("S-1-5-21-1001"),
        ValidFrom = validTo.AddDays(-365),
        ValidTo = validTo,
        ExpiryNoticeStage = stage
    };

    private static ConsentRequest Request(TenantId tenant, TableIdentifier table, DateTimeOffset requestedAt) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = table,
        TenantId = tenant,
        RequesterSid = new Sid("S-1-5-21-1001"),
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = "S-1-5-21-1001",
        BusinessJustification = "Reporting query",
        Status = "PENDING",
        RequestedAt = requestedAt,
        RequestedValidTo = Now.AddDays(30)
    };

    private sealed class PerTenantRouter : IConsentWorkflowRouter
    {
        public Task<ConsentWorkflowRouteResolution> ResolveForTableAsync(TenantId tenantId, TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(new ConsentWorkflowRouteResolution(
                ConsentWorkflowMode.Internal, null, 60, tenantId == TenantA ? 365 : 30, true, WorkflowRouteScopeKind.Tenant));

        public Task<ConsentWorkflowRouteResolution> ResolveForTablesAsync(TenantId tenantId, IReadOnlyList<TableIdentifier> tables, CancellationToken ct = default) =>
            ResolveForTableAsync(tenantId, tables[0], ct);
    }

    /// <summary>In-memory store with the keyset contract of the SQL implementation: order by (timestamp, id), rows after the cursor.</summary>
    private sealed class PagingStore : IGrantExpiryStore
    {
        public List<Consent> Grants { get; } = [];
        public List<ConsentRequest> Requests { get; } = [];
        public List<(Guid Id, int Stage)> MarkedStages { get; } = [];
        public List<Guid> ExpiredRequests { get; } = [];
        public List<DateTimeOffset> RequestedAtOrBefore { get; } = [];
        public List<GrantExpirySweepCursor?> ReminderAfter { get; } = [];
        public int ReminderPageCalls { get; set; }

        public Task<IReadOnlyList<ExpiringGrantCandidate>> GetGrantsWithPendingReminderAsync(
            DateTimeOffset now, DateTimeOffset horizon, int maxStage, GrantExpirySweepCursor? after = null, int limit = IGrantExpiryStore.DefaultPageSize, CancellationToken ct = default)
        {
            ReminderPageCalls++;
            ReminderAfter.Add(after);
            IReadOnlyList<ExpiringGrantCandidate> page = Grants
                .Where(c => c.ExpiryNoticeStage < maxStage && c.ValidTo > now && c.ValidTo <= horizon)
                .Select(c => (Row: c, Key: (c.ValidTo, Id: c.Id.ToString("D"))))
                .Where(x => after is not { } cur || IsAfter(x.Key.ValidTo, x.Key.Id, cur))
                .OrderBy(x => x.Key.ValidTo).ThenBy(x => x.Key.Id, StringComparer.Ordinal)
                .Take(limit)
                .Select(x => new ExpiringGrantCandidate(x.Row, ConsentWorkflowMode.Internal, null))
                .ToList();
            return Task.FromResult(page);
        }

        public Task<bool> MarkReminderStageSentAsync(ExpiringGrantCandidate candidate, int stage, DateTimeOffset sentAt, CancellationToken ct = default)
        {
            MarkedStages.Add((candidate.Consent.Id, stage));
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<ExpiringGrantCandidate>> GetExpiredGrantsWithoutRecordAsync(DateTimeOffset now, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ExpiringGrantCandidate>>([]);

        public Task<bool> RecordGrantExpiryAsync(ExpiringGrantCandidate candidate, DateTimeOffset expiredAt, CancellationToken ct = default) =>
            Task.FromResult(false);

        public Task<IReadOnlyList<ConsentRequest>> GetOpenPendingRequestsAsync(
            DateTimeOffset requestedAtOrBefore, GrantExpirySweepCursor? after = null, int limit = IGrantExpiryStore.DefaultPageSize, CancellationToken ct = default)
        {
            RequestedAtOrBefore.Add(requestedAtOrBefore);
            IReadOnlyList<ConsentRequest> page = Requests
                .Where(r => r.Status == "PENDING" && r.RequestedAt <= requestedAtOrBefore)
                .Where(r => after is not { } cur || IsAfter(r.RequestedAt, r.Id.ToString("D"), cur))
                .OrderBy(r => r.RequestedAt).ThenBy(r => r.Id.ToString("D"), StringComparer.Ordinal)
                .Take(limit)
                .ToList();
            return Task.FromResult(page);
        }

        public Task<bool> ExpirePendingRequestAsync(ConsentRequest request, DateTimeOffset expiredAt, CancellationToken ct = default)
        {
            ExpiredRequests.Add(request.Id);
            request.Status = "EXPIRED";
            return Task.FromResult(true);
        }

        private static bool IsAfter(DateTimeOffset at, string id, GrantExpirySweepCursor cursor) =>
            at > cursor.At || (at == cursor.At && string.CompareOrdinal(id, cursor.Id) > 0);
    }
}

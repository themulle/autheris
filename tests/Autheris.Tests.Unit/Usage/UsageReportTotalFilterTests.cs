namespace Autheris.Tests.Unit.Usage;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Usage;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>The tenant total of a usage report covers the same rows as the report: every filter applies to it.</summary>
public sealed class UsageReportTotalFilterTests
{
    [Fact]
    public async Task TenantTotal_AppliesTheGroupAndGrantFilters()
    {
        var repo = new RecordingUsageRepo();
        var options = Options.Create(new UsageAccountingOptions());
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero));
        var service = new UsageReportService(repo, new UsageGroupNameResolver(options, timeProvider: time), new NoAuditWriter(), options, time);
        var day = new DateOnly(2026, 11, 10);

        await service.GetReportAsync(new UsageReportFilter(day, day, UsageGroupBy.User, GroupSid: "S-1-5-21-1-2-3-500", GrantId: "grant-1", IncludeTenantTotal: true));

        repo.Queries.Count.ShouldBe(2);
        repo.Queries.ShouldAllBe(q => q.GroupSid == "S-1-5-21-1-2-3-500" && q.GrantId == "grant-1");
    }

    private sealed class NoAuditWriter : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class RecordingUsageRepo : IUsageRepository
    {
        public List<UsageReportQuery> Queries { get; } = [];
        public Task AccumulateAsync(UsageGenerationSnapshot snapshot, CancellationToken ct = default) => Task.CompletedTask;
        public Task<UsageReportPage> QueryAsync(UsageReportQuery query, CancellationToken ct = default)
        {
            Queries.Add(query);
            return Task.FromResult(new UsageReportPage([], null));
        }
        public Task<int> PurgeAsync(DateOnly cutoffExclusive, int batchSize = 10_000, CancellationToken ct = default) => Task.FromResult(0);
        public Task<int> EraseUserAsync(string userKey, CancellationToken ct = default) => Task.FromResult(0);
        public Task<IReadOnlyList<UsageTariffVersion>> GetTariffsAsync(DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<UsageTariffVersion>>([]);
        public Task<UsageTariffVersion> AddTariffVersionAsync(UsageTariffVersion tariff, int? expectedLatestVersion, CancellationToken ct = default) => Task.FromResult(tariff);
        public Task<UsageGrantRefRecord?> GetGrantRefAsync(string grantId, CancellationToken ct = default) => Task.FromResult<UsageGrantRefRecord?>(null);
        public Task<IReadOnlyList<ConsumerAppDailySummary>> QueryConsumerAppDailyAsync(TableIdentifier t, DateTimeOffset f, DateTimeOffset to, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ConsumerAppDailySummary>>([]);
        public Task<IReadOnlyDictionary<string, int>> QueryDistinctActorCountsAsync(TableIdentifier t, DateTimeOffset f, DateTimeOffset to, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<string, int>>(new Dictionary<string, int>());
        public Task<UsageQuotaTenantSnapshot> GetQuotaSnapshotAsync(DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) =>
            Task.FromResult(UsageQuotaTenantSnapshot.Empty);
    }
}

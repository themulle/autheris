namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Usage;

public partial class GovernanceRepository : IUsageRepository
{
    public Task AccumulateAsync(UsageGenerationSnapshot snapshot, CancellationToken ct = default) =>
        UsageStore.AccumulateAsync(this, snapshot, ct);

    public Task<UsageReportPage> QueryAsync(UsageReportQuery query, CancellationToken ct = default) =>
        UsageStore.QueryAsync(this, query, ct);

    public Task<int> PurgeAsync(DateOnly cutoffExclusive, int batchSize = 10_000, CancellationToken ct = default) =>
        UsageStore.PurgeAsync(this, cutoffExclusive, batchSize, ct);

    public Task<int> EraseUserAsync(string userKey, CancellationToken ct = default) =>
        UsageStore.EraseUserAsync(this, userKey, ct);

    public Task<IReadOnlyList<UsageTariffVersion>> GetTariffsAsync(
        DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) =>
        UsageStore.GetTariffsAsync(this, fromUtc, toUtc, ct);

    public Task<UsageTariffVersion> AddTariffVersionAsync(UsageTariffVersion tariff, int? expectedLatestVersion, CancellationToken ct = default) =>
        UsageStore.AddTariffVersionAsync(this, tariff, expectedLatestVersion, ct);

    public Task<UsageGrantRefRecord?> GetGrantRefAsync(string grantId, CancellationToken ct = default) =>
        UsageStore.GetGrantRefAsync(this, grantId, ct);

    public Task<IReadOnlyList<ConsumerAppDailySummary>> QueryConsumerAppDailyAsync(
        TableIdentifier tableId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default) =>
        UsageStore.QueryConsumerAppDailyAsync(this, tableId, fromUtc, toUtc, ct);

    public Task<IReadOnlyDictionary<string, int>> QueryDistinctActorCountsAsync(
        TableIdentifier tableId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default) =>
        UsageStore.QueryDistinctActorCountsAsync(this, tableId, fromUtc, toUtc, ct);

    public Task<UsageQuotaTenantSnapshot> GetQuotaSnapshotAsync(
        DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) =>
        UsageStore.GetQuotaSnapshotAsync(this, fromUtc, toUtc, ct);
}

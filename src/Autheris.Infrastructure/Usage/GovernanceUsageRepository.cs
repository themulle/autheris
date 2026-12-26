namespace Autheris.Infrastructure.Usage;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;

/// <summary>
/// Usage accounting in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>, registered directly on
/// <see cref="IUsageRepository"/>.
/// </summary>
public sealed class GovernanceUsageRepository(IGovernanceDbSession session) : IUsageRepository, IClassReadStore
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public Task AccumulateAsync(UsageGenerationSnapshot snapshot, CancellationToken ct = default) =>
        UsageStore.AccumulateAsync(_session, snapshot, ct);

    public Task<UsageReportPage> QueryAsync(UsageReportQuery query, CancellationToken ct = default) =>
        UsageStore.QueryAsync(_session, query, ct);

    public Task<int> PurgeAsync(DateOnly cutoffExclusive, int batchSize = 10_000, CancellationToken ct = default) =>
        UsageStore.PurgeAsync(_session, cutoffExclusive, batchSize, ct);

    public Task<int> EraseUserAsync(string userKey, CancellationToken ct = default) =>
        UsageStore.EraseUserAsync(_session, userKey, ct);

    public Task<IReadOnlyList<UsageTariffVersion>> GetTariffsAsync(
        DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) =>
        UsageStore.GetTariffsAsync(_session, fromUtc, toUtc, ct);

    public Task<UsageTariffVersion> AddTariffVersionAsync(UsageTariffVersion tariff, int? expectedLatestVersion, CancellationToken ct = default) =>
        UsageStore.AddTariffVersionAsync(_session, tariff, expectedLatestVersion, ct);

    public Task<UsageGrantRefRecord?> GetGrantRefAsync(string grantId, CancellationToken ct = default) =>
        UsageStore.GetGrantRefAsync(_session, grantId, ct);

    public Task<IReadOnlyList<ConsumerAppDailySummary>> QueryConsumerAppDailyAsync(
        TableIdentifier tableId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default) =>
        UsageStore.QueryConsumerAppDailyAsync(_session, tableId, fromUtc, toUtc, ct);

    public Task<IReadOnlyDictionary<string, int>> QueryDistinctActorCountsAsync(
        TableIdentifier tableId, DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken ct = default) =>
        UsageStore.QueryDistinctActorCountsAsync(_session, tableId, fromUtc, toUtc, ct);

    public Task<UsageQuotaTenantSnapshot> GetQuotaSnapshotAsync(
        DateOnly fromUtc, DateOnly toUtc, CancellationToken ct = default) =>
        UsageStore.GetQuotaSnapshotAsync(_session, fromUtc, toUtc, ct);

    public Task<IReadOnlyList<ClassReadCount>> GetByTableAsync(IReadOnlyCollection<string> tableIds, DateOnly fromUtc, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(tableIds);
        return UsageStore.GetClassReadsAsync(_session, tableIds, fromUtc, ct);
    }

    public Task<DateOnly?> GetFirstDayAsync(CancellationToken ct = default) => UsageStore.GetFirstClassReadDayAsync(_session, ct);

    public Task<IReadOnlyList<ClassReadCount>> GetTotalsAsync(DateOnly fromUtc, CancellationToken ct = default) =>
        UsageStore.GetClassReadsAsync(_session, tableIds: null, fromUtc, ct);
}

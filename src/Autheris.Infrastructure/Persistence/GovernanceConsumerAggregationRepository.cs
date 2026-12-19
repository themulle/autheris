namespace Autheris.Infrastructure.Persistence;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Consumer query-name aggregation metrics in the governance database. A standalone store over <see cref="IGovernanceDbSession"/>,
/// registered directly on <see cref="IConsumerAggregationRepository"/>.
/// </summary>
public sealed class GovernanceConsumerAggregationRepository(IGovernanceDbSession session) : IConsumerAggregationRepository
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    private ConsumerAggregationDialect ConsumerDialect =>
        _session.Dialect is PostgreSqlGovernanceDialect
            ? ConsumerAggregationDialect.PostgreSql
            : ConsumerAggregationDialect.SqlServer;

    public async Task RecordQueryNameAsync(
        TableIdentifier tableId,
        string day,
        string application,
        string queryName,
        long calls,
        CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        await ConsumerAggregationStore.RecordQueryNameAsync(
            conn, ConsumerDialect, null, tableId, day, application, queryName, calls, ct).ConfigureAwait(false);
    }

    public async Task<int> PurgeExpiredConsumerMetricsAsync(
        int retentionDays,
        DateTimeOffset asOfUtc,
        CancellationToken ct = default)
    {
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await ConsumerAggregationStore.PurgeExpiredConsumerMetricsAsync(
            conn, null, retentionDays, asOfUtc, ct).ConfigureAwait(false);
    }
}

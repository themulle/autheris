namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Infrastructure.Persistence.Dialects;

/// <summary>
/// Standalone audit chain export source implementing <see cref="IAuditChainExportSource"/> over <see cref="IGovernanceDbSession"/> (#1856).
/// </summary>
public sealed class GovernanceAuditChainExportSource(IGovernanceDbSession session) : IAuditChainExportSource
{
    private readonly IGovernanceDbSession _session = session ?? throw new ArgumentNullException(nameof(session));

    public async Task<AuditChainRange?> GetAuditChainRangeAsync(DateTimeOffset windowFrom, DateTimeOffset windowTo, CancellationToken ct = default)
    {
        await _session.FlushAuditChannelAsync(ct).ConfigureAwait(false);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        return await AuditSqlCore.GetAuditChainRangeAsync(
            conn,
            GovernanceRepository.AuditSql.SelectChainRangeMinMax,
            GovernanceRepository.AuditSql.SelectChainRangeCount,
            windowFrom,
            windowTo,
            ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<AuditChainRecord>> GetAuditChainPageAsync(long afterRowId, long lastRowIdInclusive, int pageSize, CancellationToken ct = default)
    {
        await _session.FlushAuditChannelAsync(ct).ConfigureAwait(false);
        await using var conn = await _session.OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = _session.Dialect.Select(
            GovernanceRepository.AuditSql.SelectChainPagePg,
            GovernanceRepository.AuditSql.SelectChainPageSs);
        return await AuditSqlCore.GetAuditChainPageAsync(conn, sql, afterRowId, lastRowIdInclusive, pageSize, ct).ConfigureAwait(false);
    }

    public AuditChainAnchor? GetVerifiedChainAnchor() => _session.TryLoadVerifiedAnchor();
}

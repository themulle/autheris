using System.Data.Common;
using System.Globalization;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Infrastructure.Persistence;

/// <summary>
/// The chain heads verified by the single-domain conversion (<c>legacy_chain_heads</c>) and the sequence of the
/// <see cref="AuditEventTypes.AuditChainRebased"/> genesis entry that anchors them (null until the first start wrote it).
/// </summary>
internal sealed record AuditChainRebaseState(IReadOnlyList<LegacyChainHead> Heads, long? GenesisSeq)
{
    private LegacyChainHead? AuditHead =>
        Heads.FirstOrDefault(h => string.Equals(h.Label, AuditChainRebase.AuditChainLabel, StringComparison.Ordinal));

    /// <summary>The last sequence of the legacy audit chain (0 when the legacy audit chain was empty).</summary>
    public long LegacyAuditSeq => AuditHead?.LastSeq ?? 0;

    /// <summary>The verified entry hash at <see cref="LegacyAuditSeq"/>.</summary>
    public string LegacyAuditHash => AuditHead?.LastHash ?? AuditSqlCore.AuditGenesisHash;

    /// <summary>
    /// The verified head of the legacy grant-record chain, if the conversion found one. The conversion keeps at most one grant-record chain
    /// (the sequence key is rebuilt without the tenant column), so more than one head is an integrity error.
    /// </summary>
    public LegacyChainHead? LegacyGrantHead
    {
        get
        {
            var grantHeads = Heads.Where(h => h.Label.StartsWith(AuditChainRebase.GrantChainLabelPrefix, StringComparison.Ordinal)).ToList();
            return grantHeads.Count switch
            {
                0 => null,
                1 => grantHeads[0],
                _ => throw new InvalidOperationException("More than one legacy grant-record chain head is stored; the grant-record chain cannot be verified.")
            };
        }
    }
}

public partial class GovernanceRepository
{
    internal static class AuditRebaseSql
    {
        public const string SelectHeadsPg = "SELECT chain_label, last_seq, last_hash, genesis_seq FROM legacy_chain_heads";
        public const string SelectHeadsSs = "SELECT chain_label, last_seq, last_hash, genesis_seq FROM dbo.legacy_chain_heads";
        public const string SetGenesisPg = "UPDATE legacy_chain_heads SET genesis_seq = @genesis WHERE genesis_seq IS NULL";
        public const string SetGenesisSs = "UPDATE dbo.legacy_chain_heads SET genesis_seq = @genesis WHERE genesis_seq IS NULL";
    }

    /// <summary>Reads the conversion heads; null when the database holds none (created after the conversion, or no legacy chain).</summary>
    internal static async Task<AuditChainRebaseState?> ReadAuditChainRebaseAsync(DbConnection conn, DbTransaction? tx, bool postgreSql, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = postgreSql ? AuditRebaseSql.SelectHeadsPg : AuditRebaseSql.SelectHeadsSs;
        var heads = new List<LegacyChainHead>();
        long? genesisSeq = null;
        await using (var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                heads.Add(new LegacyChainHead(reader.GetString(0), Convert.ToInt64(reader.GetValue(1), CultureInfo.InvariantCulture), reader.GetString(2)));
                if (!reader.IsDBNull(3))
                {
                    genesisSeq = Convert.ToInt64(reader.GetValue(3), CultureInfo.InvariantCulture);
                }
            }
        }

        return heads.Count == 0 ? null : new AuditChainRebaseState(AuditChainRebase.Sort(heads), genesisSeq);
    }

    /// <summary>
    /// Writes the <see cref="AuditEventTypes.AuditChainRebased"/> genesis entry once after the single-domain conversion: under the audit chain
    /// lock, only when conversion heads exist and no genesis was recorded yet. Its <c>prev_hash</c> is the keyed digest over the verified
    /// heads (<see cref="AuditChainRebase.ComputeGenesisPrevHash"/>), its details list them, and its sequence is recorded with the heads in
    /// the same transaction. Runs before the audit processor starts; a latched chain violation suppresses it (the integrity check then
    /// reports the missing genesis).
    /// </summary>
    internal async Task WriteAuditChainRebaseGenesisAsync(CancellationToken ct)
    {
        if (Volatile.Read(ref _auditChainViolation) != null)
        {
            return;
        }

        // The store is not marked ready yet: the genesis is written during initialization.
        await using var conn = await OpenUncheckedConnectionAsync(ct).ConfigureAwait(false);
        var pending = await ReadAuditChainRebaseAsync(conn, null, IsPostgreSql, ct).ConfigureAwait(false);
        if (pending is null || pending.GenesisSeq is not null)
        {
            return;
        }

        await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);
        await AuditSqlCore.AcquireAuditChainLockAsync(conn, tx, _dialect, ct).ConfigureAwait(false);
        var rebase = await ReadAuditChainRebaseAsync(conn, tx, IsPostgreSql, ct).ConfigureAwait(false);
        if (rebase is null || rebase.GenesisSeq is not null)
        {
            await tx.RollbackAsync(ct).ConfigureAwait(false);
            return;
        }

        var (tailHash, tailSeq) = await ReadAuditTailAsync(tx, ct).ConfigureAwait(false);
        var heads = AuditChainRebase.GenesisHeads(rebase.Heads, tailSeq, tailHash ?? AuditSqlCore.AuditGenesisHash);
        var genesis = new AuditLogEntry
        {
            EventType = AuditEventTypes.AuditChainRebased,
            ActorSid = new Sid("SYSTEM"),
            TargetTable = "AUDIT_LOG_ENTRIES",
            Decision = "ALLOW",
            TraceId = Guid.NewGuid().ToString("N"),
            DetailsJson = AuditChainRebase.BuildDetailsJson(heads)
        };

        long lastSequence = tailSeq;
        string lastEntryHash = AuditChainRebase.ComputeGenesisPrevHash(_auditKeyRing.LegacyKey, heads);
        var rows = BuildChainedRows([genesis], ref lastSequence, ref lastEntryHash);
        await AuditSqlCore.InsertAuditRowsAsync(conn, tx, _dialect, rows, ct).ConfigureAwait(false);

        await using (var mark = conn.CreateCommand())
        {
            mark.Transaction = tx;
            mark.CommandText = IsPostgreSql ? AuditRebaseSql.SetGenesisPg : AuditRebaseSql.SetGenesisSs;
            mark.AddBound("@genesis", lastSequence, System.Data.DbType.Int64);
            await mark.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        await tx.CommitAsync(ct).ConfigureAwait(false);

        lock (_pendingAuditTxStates)
        {
            if (lastSequence >= _lastAuditSeq)
            {
                _lastAuditSeq = lastSequence;
                _lastAuditHash = lastEntryHash;
            }
        }

        if (_auditAnchorStore != null)
        {
            try
            {
                _auditAnchorStore.Save(CreateSignedAnchor(lastSequence, lastEntryHash));
            }
            catch (Exception ex)
            {
                AuditSqlCore.LogAnchorPersistError(ex, lastSequence, _logger);
            }
        }

        AuditSqlCore.LogChainRebased(lastSequence, heads.Count, _logger);
    }
}

namespace Autheris.Infrastructure.Persistence.Migrations;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Audit;
using Autheris.Domain.Grants;

/// <summary>
/// Fail-closed chain precondition of governance step 0004 (single governance domain, #1851). The step drops the tenant column from
/// <c>AUDIT_LOG_ENTRIES</c> and <c>GRANT_RECORDS</c>, after which the stored rows can no longer be recomputed. Before any statement of the
/// step it therefore verifies, with the legacy layouts (<see cref="LegacyAuditCanonicalizerV2"/>, <see cref="LegacyGrantRecordCanonicalizerV1"/>)
/// and the audit HMAC key the legacy chain was written with:
/// <list type="bullet">
/// <item>the full audit chain in sequence order (from genesis, or from a validly signed purge checkpoint), and</item>
/// <item>every grant-record chain (one per former tenant id).</item>
/// </list>
/// A chain that does not verify refuses the step with <c>AUDIT_LEGACY_CHAIN_INVALID</c> (nothing executed); the message names the chain and
/// the kind of failure, never row data. The verified heads are written to <c>legacy_chain_heads</c> inside the step transaction, after the
/// statements, so that the first start can anchor them in the <see cref="AuditEventTypes.AuditChainRebased"/> genesis entry even after a
/// restart.
/// </summary>
internal static class LegacyChainPrecondition
{
    public const string ErrorCode = "AUDIT_LEGACY_CHAIN_INVALID";

    private const string AuditColumns = "id, occurred_at, event_type, actor_sid, target_table, target_column, decision, trace_id, details_json, prev_hash, entry_hash, seq, tenant_id";
    private const string GrantColumns = "tenant_id, seq, id, record_type, consent_id, request_id, grant_source, profile_assignment_id, grantee_type, grantee_ref, object_id, scope_json, valid_from, valid_until, requested_by, decision_json, decided_at, recorded_at, prev_hash, record_hash, signature, key_id";

    /// <summary>Verifies the legacy audit chain and every legacy grant-record chain and returns the verified heads of the non-empty chains.</summary>
    public static async Task<IReadOnlyList<LegacyChainHead>> VerifyAsync(MigrationContext ctx, bool postgreSql)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        var heads = new List<LegacyChainHead>();

        var checkpoint = await ReadLatestCheckpointAsync(ctx, postgreSql).ConfigureAwait(false);
        var audit = new LegacyAuditChainVerifier(ctx.AuditHmacKey, checkpoint);
        await using (var cmd = CreateCommand(ctx, $"SELECT {AuditColumns} FROM {Qualify("AUDIT_LOG_ENTRIES", postgreSql)} ORDER BY rowid ASC"))
        await using (var reader = await cmd.ExecuteReaderAsync(ctx.CancellationToken).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ctx.CancellationToken).ConfigureAwait(false))
            {
                var failure = audit.Accept(ReadAuditRow(reader));
                if (failure is not null)
                {
                    throw Failure("audit", failure);
                }
            }
        }

        var auditFailure = audit.Complete();
        if (auditFailure is not null)
        {
            throw Failure("audit", auditFailure);
        }

        if (audit.Head is { } auditHead)
        {
            heads.Add(auditHead);
        }

        var grants = new LegacyGrantChainVerifier();
        await using (var cmd = CreateCommand(ctx, $"SELECT {GrantColumns} FROM {Qualify("GRANT_RECORDS", postgreSql)} ORDER BY seq ASC"))
        await using (var reader = await cmd.ExecuteReaderAsync(ctx.CancellationToken).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ctx.CancellationToken).ConfigureAwait(false))
            {
                var failure = TryReadGrantRow(reader, out var tenantId, out var record) ?? grants.Accept(tenantId, record!);
                if (failure is not null)
                {
                    throw Failure("grant-record", failure);
                }
            }
        }

        heads.AddRange(grants.Heads);
        return AuditChainRebase.Sort(heads);
    }

    /// <summary>Stores the verified heads in <c>legacy_chain_heads</c> (created by the step); runs on the step transaction after the statements.</summary>
    public static async Task PersistHeadsAsync(MigrationContext ctx, bool postgreSql, IReadOnlyList<LegacyChainHead> heads)
    {
        ArgumentNullException.ThrowIfNull(ctx);
        ArgumentNullException.ThrowIfNull(heads);
        foreach (var head in heads)
        {
            await using var cmd = CreateCommand(
                ctx, $"INSERT INTO {Qualify("legacy_chain_heads", postgreSql)} (chain_label, last_seq, last_hash) VALUES (@label, @seq, @hash)");
            cmd.AddBound("@label", head.Label);
            cmd.AddBound("@seq", head.LastSeq, DbType.Int64);
            cmd.AddBound("@hash", head.LastHash);
            await cmd.ExecuteNonQueryAsync(ctx.CancellationToken).ConfigureAwait(false);
        }
    }

    internal static GovernanceSchemaDriftException Failure(string chain, string reason) =>
        new(ErrorCode, $"the legacy {chain} chain does not verify ({reason}). Nothing was executed; restore the governance database from a backup whose chains verify before the conversion.");

    private static string Qualify(string table, bool postgreSql) => postgreSql ? table : "dbo." + table;

    private static DbCommand CreateCommand(MigrationContext ctx, string sql)
    {
        var cmd = ctx.Connection.CreateCommand();
        cmd.Transaction = ctx.Transaction;
        cmd.CommandText = sql;
        return cmd;
    }

    private static async Task<AuditPurgeCheckpoint?> ReadLatestCheckpointAsync(MigrationContext ctx, bool postgreSql)
    {
        var sql = postgreSql ? GovernanceRepository.AuditSql.SelectLatestPurgeCheckpointPg : GovernanceRepository.AuditSql.SelectLatestPurgeCheckpointSs;
        await using var cmd = CreateCommand(ctx, sql);
        await using var reader = await cmd.ExecuteReaderAsync(ctx.CancellationToken).ConfigureAwait(false);
        if (!await reader.ReadAsync(ctx.CancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        try
        {
            return AuditSqlCore.ReadPurgeCheckpoint(reader);
        }
        catch (Exception ex) when (ex is FormatException or InvalidCastException or ArgumentException)
        {
            throw Failure("audit", "unreadable purge checkpoint");
        }
    }

    private static LegacyAuditRow ReadAuditRow(DbDataReader reader) => new(
        reader.GetString(0),
        reader.IsDBNull(1) ? string.Empty : reader.GetString(1),
        reader.IsDBNull(2) ? null : reader.GetString(2),
        reader.IsDBNull(3) ? null : reader.GetString(3),
        reader.IsDBNull(4) ? null : reader.GetString(4),
        reader.IsDBNull(5) ? null : reader.GetString(5),
        reader.IsDBNull(6) ? null : reader.GetString(6),
        reader.IsDBNull(7) ? null : reader.GetString(7),
        reader.IsDBNull(8) ? null : reader.GetString(8),
        reader.IsDBNull(9) ? string.Empty : reader.GetString(9),
        reader.IsDBNull(10) ? string.Empty : reader.GetString(10),
        reader.IsDBNull(11) ? null : reader.GetInt64(11),
        reader.IsDBNull(12) ? null : reader.GetString(12));

    private static string? TryReadGrantRow(DbDataReader reader, out string? tenantId, out GrantRecord? record)
    {
        tenantId = reader.IsDBNull(0) ? null : reader.GetString(0);
        try
        {
            record = new GrantRecord(
                reader.GetInt64(1), Guid.Parse(reader.GetString(2)), GrantRecordCanonicalizer.ParseSqlString(reader.GetString(3)),
                ConsentWorkflowSql.ReadOptionalGuid(reader, 4), ConsentWorkflowSql.ReadOptionalGuid(reader, 5), ConsentWorkflowSql.ReadGrantSource(reader, 6),
                ConsentWorkflowSql.ReadOptionalGuid(reader, 7), reader.GetString(8), reader.GetString(9), reader.GetString(10), reader.GetString(11),
                ConsentWorkflowSql.ReadOptionalTimestamp(reader, 12), ConsentWorkflowSql.ReadOptionalTimestamp(reader, 13), reader.GetString(14),
                reader.GetString(15), ConsentWorkflowSql.ReadOptionalTimestamp(reader, 16) ?? DateTimeOffset.MinValue,
                ConsentWorkflowSql.ReadOptionalTimestamp(reader, 17) ?? DateTimeOffset.MinValue,
                reader.GetString(18), reader.GetString(19), reader.GetString(20), reader.GetString(21));
            return null;
        }
        catch (Exception ex) when (ex is not DbException and not OperationCanceledException)
        {
            record = null;
            return "unreadable record";
        }
    }
}

/// <summary>One stored legacy audit row as read by the step-0004 precondition (the tenant column still present).</summary>
internal sealed record LegacyAuditRow(
    string Id,
    string OccurredAt,
    string? EventType,
    string? ActorSid,
    string? TargetTable,
    string? TargetColumn,
    string? Decision,
    string? TraceId,
    string? DetailsJson,
    string PrevHash,
    string EntryHash,
    long? Seq,
    string? LegacyTenantId);

/// <summary>
/// Streaming verifier of the legacy audit chain: gap-free sequence, prev-hash links and the legacy entry hash of every row. Starts at the
/// genesis hash or at a purge checkpoint whose signature verifies with the same key. Failure reasons never carry row data.
/// </summary>
internal sealed class LegacyAuditChainVerifier
{
    private readonly byte[]? _hmacKey;
    private readonly AuditPurgeCheckpoint? _checkpoint;
    private readonly bool _checkpointValid;
    private long _position;
    private string _expectedPrevHash;
    private bool _readAny;

    public LegacyAuditChainVerifier(byte[]? hmacKey, AuditPurgeCheckpoint? checkpoint)
    {
        _hmacKey = hmacKey;
        _checkpoint = checkpoint;
        _checkpointValid = checkpoint is null || AuditChainEngine.VerifyPurgeCheckpointSignature(hmacKey, checkpoint);
        _expectedPrevHash = checkpoint?.SurvivingPrevHash ?? AuditChainEngine.AuditGenesisHash;
        _position = checkpoint is null ? 0 : checkpoint.FirstSurvivingSequence - 1;
    }

    /// <summary>The verified head (last sequence and entry hash) once at least one row was accepted; null for an empty chain.</summary>
    public LegacyChainHead? Head => _readAny ? new LegacyChainHead(AuditChainRebase.AuditChainLabel, _position, _expectedPrevHash) : null;

    /// <summary>Checks the next row in sequence order; returns null when it verifies, otherwise the failure kind.</summary>
    public string? Accept(LegacyAuditRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!_checkpointValid)
        {
            return "purge checkpoint signature mismatch";
        }

        _readAny = true;
        _position++;
        if (row.Seq is not { } seq)
        {
            return "unsequenced entry";
        }

        if (seq != _position)
        {
            return "sequence gap";
        }

        if (string.IsNullOrEmpty(row.LegacyTenantId))
        {
            return "entry without a stored tenant";
        }

        if (!AuditSqlCore.FixedTimeEqualsString(row.PrevHash, _expectedPrevHash))
        {
            return "broken prev_hash link";
        }

        if (!DateTimeOffset.TryParse(row.OccurredAt, CultureInfo.InvariantCulture, DateTimeStyles.None, out var occurredAt))
        {
            return "unreadable timestamp";
        }

        var computed = LegacyAuditCanonicalizerV2.ComputeEntryHash(
            _hmacKey, seq, row.Id, row.PrevHash, occurredAt, row.EventType, row.ActorSid, row.TargetTable, row.TargetColumn,
            row.Decision, row.TraceId, row.DetailsJson, row.LegacyTenantId);
        if (!AuditSqlCore.FixedTimeEqualsString(row.EntryHash, computed))
        {
            return "entry hash mismatch";
        }

        _expectedPrevHash = row.EntryHash;
        return null;
    }

    /// <summary>Checks the end of the scan: a purge checkpoint requires its surviving rows; returns null when the chain is complete.</summary>
    public string? Complete()
    {
        if (!_checkpointValid)
        {
            return "purge checkpoint signature mismatch";
        }

        return _checkpoint is not null && !_readAny ? "surviving rows of the purge checkpoint missing" : null;
    }
}

/// <summary>
/// Streaming verifier of the legacy grant-record chains, one per former tenant id: gap-free sequence from 1, prev-hash links and the legacy
/// record hash. Failure reasons never carry row data.
/// </summary>
internal sealed class LegacyGrantChainVerifier
{
    private readonly Dictionary<string, (long Seq, string Hash)> _heads = new(StringComparer.Ordinal);

    /// <summary>The verified head of every non-empty chain, labelled <c>grant:&lt;former tenant id&gt;</c>.</summary>
    public IEnumerable<LegacyChainHead> Heads =>
        _heads.Select(h => new LegacyChainHead(AuditChainRebase.GrantChainLabelPrefix + h.Key, h.Value.Seq, h.Value.Hash));

    /// <summary>Checks the next record of the chain of <paramref name="tenantId"/>; returns null when it verifies, otherwise the failure kind.</summary>
    public string? Accept(string? tenantId, GrantRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        if (string.IsNullOrEmpty(tenantId))
        {
            return "record without a stored tenant";
        }

        var (lastSeq, lastHash) = _heads.TryGetValue(tenantId, out var head) ? head : (0L, GrantRecordChain.GenesisHash);
        if (record.Seq != lastSeq + 1)
        {
            return "sequence gap";
        }

        if (!string.Equals(record.PrevHash, lastHash, StringComparison.Ordinal))
        {
            return "broken prev_hash link";
        }

        if (!AuditSqlCore.FixedTimeEqualsString(record.RecordHash, LegacyGrantRecordCanonicalizerV1.ComputeRecordHash(record, tenantId)))
        {
            return "record hash mismatch";
        }

        _heads[tenantId] = (record.Seq, record.RecordHash);
        return null;
    }
}

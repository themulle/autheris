namespace Autheris.Infrastructure.Persistence;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using System.Text.Json;
using Autheris.Infrastructure.Persistence.Dialects;
using Microsoft.Extensions.Logging;

/// <summary>Statements required for planning an audit purge prefix.</summary>
internal readonly record struct AuditPurgePlanStatements(
    string SelectOldestRowSql,
    string SelectSurvivingRowSql,
    string SelectNewestRowSql,
    string SelectMaxEligibleSeqSql);

/// <summary>Result of verifying the hash chain rows.</summary>
internal readonly record struct AuditChainVerificationResult(
    bool Success,
    long Position,
    string FinalHash,
    long LegacyThroughSeq = 0);

/// <summary>
/// Engine-neutral statement execution, parameter binding, row hydration, and cryptographic verification
/// for audit operations across PostgreSQL and SQL Server ( Step 2).
/// This class operates over <see cref="DbConnection"/> and <see cref="DbCommand"/>, and never opens,
/// commits, rolls back, or disposes connections or transactions.
/// </summary>
internal static partial class AuditSqlCore
{
    public const string AuditGenesisHash = "GENESIS_0000000000000000000000000000000000000000000000000000000000000000";

    public static AuditLogEntry ReadAuditEntry(DbDataReader reader, int o = 0) => new()
    {
        Id = Guid.Parse(reader.GetString(o)),
        OccurredAt = DateTimeOffset.Parse(reader.GetString(o + 1)),
        EventType = reader.GetString(o + 2),
        ActorSid = new Sid(reader.GetString(o + 3)),
        TargetTable = reader.GetString(o + 4),
        TargetColumn = reader.IsDBNull(o + 5) ? null : reader.GetString(o + 5),
        Decision = reader.GetString(o + 6),
        TraceId = reader.GetString(o + 7),
        DetailsJson = reader.GetString(o + 8),
        PrevHash = reader.GetString(o + 9),
        EntryHash = reader.GetString(o + 10),
        ChainSequence = reader.FieldCount > o + 11 && !reader.IsDBNull(o + 11) ? reader.GetInt64(o + 11) : null
    };

    public static AuditPurgeCheckpoint ReadPurgeCheckpoint(DbDataReader reader, int o = 0) => new(
        reader.GetInt64(o),
        reader.GetString(o + 1),
        reader.GetInt64(o + 2),
        UtcTimestamp.ParseText(reader.GetString(o + 3)),
        UtcTimestamp.ParseText(reader.GetString(o + 4)),
        reader.GetString(o + 5),
        reader.IsDBNull(o + 6) ? null : reader.GetString(o + 6));

    public static bool FixedTimeEqualsString(string? a, string? b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a ?? string.Empty), Encoding.UTF8.GetBytes(b ?? string.Empty));

    /// <summary>
    /// Computes the entry hash over the stored redacted <paramref name="detailsJson"/> using the unchanged 12-field canonical layout.
    /// </summary>
    public static string ComputeAuditEntryHash(
        byte[]? hmacKey,
        long? sequence,
        string id,
        string prevHash,
        DateTimeOffset occurredAt,
        string? eventType,
        string? actorSid,
        string? targetTable,
        string? targetColumn,
        string? decision,
        string? traceId,
        string? detailsJson)
    {
        return AuditChainEngine.ComputeEntryHash(
            hmacKey,
            sequence,
            id,
            prevHash,
            occurredAt.ToUniversalTime(),
            eventType,
            actorSid,
            targetTable,
            targetColumn,
            decision,
            traceId,
            detailsJson);
    }

    /// <summary>
    /// The anchor HMAC. An anchor that names the sequence of the anchor before it (<paramref name="previousSequence"/>, the link that
    /// lets an append-only anchor directory detect a removed anchor file) signs it too (<c>anchor-v2</c>); older anchors keep <c>anchor-v1</c>.
    /// </summary>
    public static string ComputeAnchorSignature(byte[] anchorKey, long sequence, string entryHash, DateTimeOffset updatedAt, long? previousSequence = null)
    {
        var data = Encoding.UTF8.GetBytes(previousSequence is { } previous
            ? $"anchor-v2|{sequence}|{entryHash}|{UtcTimestamp.ToText(updatedAt)}|{previous}"
            : $"anchor-v1|{sequence}|{entryHash}|{UtcTimestamp.ToText(updatedAt)}");
        return Convert.ToHexString(HMACSHA256.HashData(anchorKey, data));
    }

    public static AuditChainAnchor CreateSignedAnchor(byte[] anchorKey, long sequence, string entryHash, TimeProvider? clock = null, long? previousSequence = null)
    {
        var updatedAt = (clock ?? TimeProvider.System).GetUtcNow();
        return new AuditChainAnchor(sequence, entryHash, updatedAt, ComputeAnchorSignature(anchorKey, sequence, entryHash, updatedAt, previousSequence))
        {
            PreviousSequence = previousSequence,
        };
    }

    public static AuditChainAnchor? TryLoadVerifiedAnchor(IAuditChainAnchorStore? store, byte[] anchorKey, ILogger? logger, out bool invalid) =>
        TryLoadVerifiedAnchor(store, [anchorKey], logger, out invalid);

    /// <summary>Loads the anchor and accepts it when its HMAC verifies with one of <paramref name="anchorKeys"/> (active key first).</summary>
    public static AuditChainAnchor? TryLoadVerifiedAnchor(IAuditChainAnchorStore? store, IReadOnlyList<byte[]> anchorKeys, ILogger? logger, out bool invalid) =>
        TryLoadVerifiedAnchor(store, anchorKeys, logger, out invalid, requireKeyMatch: true);

    private static AuditChainAnchor? TryLoadVerifiedAnchor(IAuditChainAnchorStore? store, IReadOnlyList<byte[]> anchorKeys, ILogger? logger, out bool invalid, bool requireKeyMatch)
    {
        invalid = false;
        AuditChainAnchor? anchor;
        try
        {
            anchor = store?.Load();
        }
        catch (Exception ex)
        {
            logger?.LogError(ex, "Failed to load audit anchor from external store.");
            invalid = true;
            return null;
        }

        if (anchor == null) return null;

        if (anchor.Sequence < 0 || string.IsNullOrEmpty(anchor.EntryHash) || string.IsNullOrEmpty(anchor.Signature))
        {
            logger?.LogError("External audit anchor has invalid sequence or hash.");
            invalid = true;
            return null;
        }

        if (!requireKeyMatch)
        {
            return anchor;
        }

        var verified = false;
        foreach (var anchorKey in anchorKeys)
        {
            verified |= FixedTimeEqualsString(ComputeAnchorSignature(anchorKey, anchor.Sequence, anchor.EntryHash, anchor.UpdatedAt, anchor.PreviousSequence), anchor.Signature);
        }

        if (!verified)
        {
            logger?.LogCritical("External audit chain anchor signature INVALID at sequence {Sequence}.", anchor.Sequence);
            invalid = true;
            return null;
        }

        return anchor;
    }

    public static AuditPurgeCheckpoint? TryLoadVerifiedPurgeCheckpoint(IAuditChainAnchorStore? store, byte[]? hmacKey, ILogger? logger, out bool invalid) =>
        TryLoadVerifiedPurgeCheckpoint(store, [hmacKey], logger, out invalid);

    /// <summary>Loads the purge checkpoint and accepts it when its HMAC verifies with one of <paramref name="hmacKeys"/> (active key first).</summary>
    public static AuditPurgeCheckpoint? TryLoadVerifiedPurgeCheckpoint(IAuditChainAnchorStore? store, IReadOnlyList<byte[]?> hmacKeys, ILogger? logger, out bool invalid) =>
        TryLoadVerifiedPurgeCheckpoint(store, hmacKeys, logger, out invalid, requireKeyMatch: true);

    private static AuditPurgeCheckpoint? TryLoadVerifiedPurgeCheckpoint(IAuditChainAnchorStore? store, IReadOnlyList<byte[]?> hmacKeys, ILogger? logger, out bool invalid, bool requireKeyMatch)
    {
        invalid = false;
        AuditPurgeCheckpoint? checkpoint;
        try
        {
            checkpoint = store?.LoadPurgeCheckpoint();
        }
        catch (Exception ex)
        {
            logger?.LogError(ex, "Failed to load audit purge checkpoint from external store.");
            invalid = true;
            return null;
        }

        if (checkpoint == null) return null;

        if (checkpoint.FirstSurvivingSequence < 1 || string.IsNullOrEmpty(checkpoint.SurvivingPrevHash) || string.IsNullOrEmpty(checkpoint.Signature) || checkpoint.PurgedCount < 0)
        {
            invalid = true;
            return null;
        }

        if (!requireKeyMatch)
        {
            return checkpoint;
        }

        if (!hmacKeys.Any(k => AuditChainEngine.VerifyPurgeCheckpointSignature(k, checkpoint)))
        {
            logger?.LogCritical("External audit purge checkpoint signature INVALID at sequence {Sequence}.", checkpoint.FirstSurvivingSequence);
            invalid = true;
            return null;
        }

        return checkpoint;
    }

    public static async Task<AuditPurgeCheckpoint?> GetLatestPurgeCheckpointAsync(
        DbConnection conn,
        string selectLatestSql,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = selectLatestSql;
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return ReadPurgeCheckpoint(reader, 0);
        }

        return null;
    }

    public static async Task SavePurgeCheckpointAsync(
        DbConnection conn,
        string insertSql,
        AuditPurgeCheckpoint checkpoint,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = insertSql;
        cmd.AddBound("@id", Guid.NewGuid().ToString("N"));
        cmd.AddBound("@firstSeq", checkpoint.FirstSurvivingSequence);
        cmd.AddBound("@prevHash", checkpoint.SurvivingPrevHash);
        cmd.AddBound("@purgedCount", checkpoint.PurgedCount);
        cmd.AddBound("@purgedThrough", UtcTimestamp.ToText(checkpoint.PurgedThroughUtc));
        cmd.AddBound("@createdAt", UtcTimestamp.ToText(checkpoint.CreatedAtUtc));
        cmd.AddBound("@sig", checkpoint.Signature);
        cmd.AddBound("@extSig", (object?)checkpoint.ExternalSignature ?? DBNull.Value);

        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public static async Task<(long MaxEligibleSequence, long FirstSurvivingSequence, string SurvivingPrevHash, long PurgeCount)?> PlanPurgePrefixAsync(
        DbConnection conn,
        AuditPurgePlanStatements statements,
        DateTimeOffset thresholdUtc,
        CancellationToken ct)
    {
        var thresholdIso = UtcTimestamp.ToText(thresholdUtc);

        // 1. Check oldest row
        await using (var minCmd = conn.CreateCommand())
        {
            minCmd.CommandText = statements.SelectOldestRowSql;
            await using var minReader = await minCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (!await minReader.ReadAsync(ct).ConfigureAwait(false))
            {
                return null;
            }

            var oldestOccurredAt = minReader.GetString(1);
            if (string.CompareOrdinal(oldestOccurredAt, thresholdIso) >= 0)
            {
                return null;
            }
        }

        // 2. Find first surviving entry (earliest entry with occurred_at >= thresholdIso)
        long survivingSeq;
        string survivingPrevHash;
        await using (var survCmd = conn.CreateCommand())
        {
            survCmd.CommandText = statements.SelectSurvivingRowSql;
            survCmd.AddBound("@threshold", thresholdIso);
            await using var survReader = await survCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await survReader.ReadAsync(ct).ConfigureAwait(false))
            {
                survivingSeq = survReader.GetInt64(0);
                survivingPrevHash = survReader.GetString(1);
            }
            else
            {
                await using var newestCmd = conn.CreateCommand();
                newestCmd.CommandText = statements.SelectNewestRowSql;
                await using var newestReader = await newestCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
                if (!await newestReader.ReadAsync(ct).ConfigureAwait(false))
                {
                    return null;
                }
                survivingSeq = newestReader.GetInt64(0);
                survivingPrevHash = newestReader.GetString(1);
            }
        }

        // 3. Find max eligible sequence (< survivingSeq)
        long maxEligibleSeq;
        await using (var maxCmd = conn.CreateCommand())
        {
            maxCmd.CommandText = statements.SelectMaxEligibleSeqSql;
            maxCmd.AddBound("@survivingSeq", survivingSeq);
            var maxObj = await maxCmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
            if (maxObj == null || maxObj is DBNull)
            {
                return null;
            }
            maxEligibleSeq = Convert.ToInt64(maxObj, CultureInfo.InvariantCulture);
        }

        long purgeCount = survivingSeq - 1;
        return (maxEligibleSeq, survivingSeq, survivingPrevHash, purgeCount);
    }

    public static async Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(
        DbConnection conn,
        string sql,
        int limit,
        CancellationToken ct)
    {
        var list = new List<AuditLogEntry>();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.AddBound("@lim", Math.Max(1, limit));

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadAuditEntry(reader));
        }

        return list;
    }

    public static async Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
        DbConnection conn,
        Func<string, string> sqlFormatter,
        string? targetTable,
        Sid? actorSid,
        DateTimeOffset? since,
        int limit,
        CancellationToken ct)
    {
        var list = new List<AuditLogEntry>();
        await using var cmd = conn.CreateCommand();

        var whereClauses = new List<string>();
        if (!string.IsNullOrWhiteSpace(targetTable))
        {
            whereClauses.Add("LOWER(target_table) = LOWER(@targetTable)");
            cmd.AddBound("@targetTable", targetTable);
        }
        if (actorSid != null)
        {
            whereClauses.Add("actor_sid = @actorSid");
            cmd.AddBound("@actorSid", actorSid.Value.Value);
        }
        if (since != null)
        {
            whereClauses.Add("occurred_at >= @since");
            cmd.AddBound("@since", UtcTimestamp.ToText(since.Value));
        }

        var whereSql = whereClauses.Count > 0 ? "WHERE " + string.Join(" AND ", whereClauses) : "";
        cmd.CommandText = sqlFormatter(whereSql);
        cmd.AddBound("@lim", Math.Max(1, limit));

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(ReadAuditEntry(reader));
        }

        return list;
    }

    public static async Task<AuditLogPage> QueryAuditLogPageAsync(
        DbConnection conn,
        Func<string, string> sqlFormatter,
        AuditLogPageQuery query,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(query);
        var size = query.EffectivePageSize;

        await using var cmd = conn.CreateCommand();
        var where = new List<string> { "seq IS NOT NULL" };
        if (!string.IsNullOrWhiteSpace(query.TargetTable))
        {
            where.Add("LOWER(target_table) = LOWER(@targetTable)");
            cmd.AddBound("@targetTable", query.TargetTable);
        }

        if (query.Actor is { } actor && !string.IsNullOrWhiteSpace(actor.Value))
        {
            where.Add("actor_sid = @actorSid");
            cmd.AddBound("@actorSid", actor.Value);
        }

        AddInFilter(cmd, where, "event_type", "@evt", query.EventTypes, lowerCase: false);
        AddInFilter(cmd, where, "LOWER(target_table)", "@obj", query.TargetTables, lowerCase: true);

        if (query.Since is { } since)
        {
            where.Add("occurred_at >= @since");
            cmd.AddBound("@since", UtcTimestamp.ToText(since));
        }

        if (query.BeforeSequence is { } before)
        {
            where.Add("seq < @before");
            cmd.AddBound("@before", before);
        }

        cmd.CommandText = sqlFormatter(string.Join(" AND ", where));
        cmd.AddBound("@lim", size + 1);

        var items = new List<AuditLogEntry>(size + 1);
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var entry = ReadAuditEntry(reader);
            entry.ChainSequence = reader.GetInt64(11);
            items.Add(entry);
        }

        return AuditPageSlicer.Slice(items, size);
    }

    // A null set is "no filter"; an empty or oversized set matches nothing (fail closed, never an unbounded statement).
    private static void AddInFilter(
        DbCommand cmd,
        List<string> where,
        string column,
        string parameterPrefix,
        IReadOnlyCollection<string>? values,
        bool lowerCase)
    {
        if (values is null)
        {
            return;
        }

        if (values.Count == 0 || values.Count > AuditLogPageQuery.MaxFilterValues)
        {
            where.Add("1 = 0");
            return;
        }

        var names = new List<string>(values.Count);
        var index = 0;
        foreach (var value in values)
        {
            var name = parameterPrefix + index++.ToString(CultureInfo.InvariantCulture);
            names.Add(name);
            cmd.AddBound(name, lowerCase ? value.ToLowerInvariant() : value);
        }

        where.Add(string.Concat(column, " IN (", string.Join(", ", names), ")")); // column is a caller-supplied constant; values are bound parameters
    }

    public static async Task<AuditChainRange?> GetAuditChainRangeAsync(
        DbConnection conn,
        string selectMinMaxSql,
        string selectCountSql,
        DateTimeOffset windowFrom,
        DateTimeOffset windowTo,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = selectMinMaxSql;
        cmd.AddBound("@from", UtcTimestamp.ToText(windowFrom));
        cmd.AddBound("@to", UtcTimestamp.ToText(windowTo));

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false) || reader.IsDBNull(0) || reader.IsDBNull(1))
        {
            return null;
        }

        var firstRowId = reader.GetInt64(0);
        var lastRowId = reader.GetInt64(1);
        await reader.CloseAsync().ConfigureAwait(false);

        await using var countCmd = conn.CreateCommand();
        countCmd.CommandText = selectCountSql;
        countCmd.AddBound("@a", firstRowId);
        countCmd.AddBound("@b", lastRowId);
        var count = Convert.ToInt64(await countCmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        return new AuditChainRange(firstRowId, lastRowId, count);
    }

    public static async Task<IReadOnlyList<AuditChainRecord>> GetAuditChainPageAsync(
        DbConnection conn,
        string sql,
        long afterRowId,
        long lastRowIdInclusive,
        int pageSize,
        CancellationToken ct)
    {
        var list = new List<AuditChainRecord>();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.AddBound("@after", afterRowId);
        cmd.AddBound("@last", lastRowIdInclusive);
        cmd.AddBound("@lim", Math.Clamp(pageSize, 1, 10000));

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            long? seq = reader.IsDBNull(1) ? null : reader.GetInt64(1);
            var entry = ReadAuditEntry(reader, 2);
            entry.ChainSequence = seq;
            list.Add(new AuditChainRecord(reader.GetInt64(0), seq, entry));
        }

        return list;
    }

    public static Task<AuditChainVerificationResult> VerifyAuditRowsAsync(
        DbDataReader reader,
        AuditPurgeCheckpoint? checkpoint,
        AuditChainAnchor? anchor,
        long knownSeq,
        string knownHash,
        byte[] hmacKey,
        Action<string> flagViolation,
        CancellationToken ct,
        AuditChainRebaseState? rebase = null) =>
        VerifyAuditRowsAsync(reader, checkpoint, anchor, knownSeq, knownHash, AuditHmacKeyRing.Single(hmacKey), flagViolation, ct, rebase);

    /// <summary>
    /// Verifies the chain rows (columns as <c>SelectVerifyScan</c>; an optional 13th column <c>key_id</c>). Each entry hash is checked with the
    /// key its key id names; no key id uses the legacy key and an unknown key id is a chain violation (fail closed). Keys follow their role
    /// order along the chain (retired, active, next) and a key never returns once another key followed it, so a retired key verifies only
    /// its own sequence range. An anchor or purge checkpoint signed with a retired key (<paramref name="anchorKey"/>,
    /// <paramref name="checkpointKey"/>) is accepted only when that key's range reaches its sequence, and the asymmetrically signed
    /// attestation an anchor carries (<see cref="AuditChainAnchor.Attested"/>) must match the chain at its sequence.
    /// </summary>
    public static async Task<AuditChainVerificationResult> VerifyAuditRowsAsync(
        DbDataReader reader,
        AuditPurgeCheckpoint? checkpoint,
        AuditChainAnchor? anchor,
        long knownSeq,
        string knownHash,
        AuditHmacKeyRing keys,
        Action<string> flagViolation,
        CancellationToken ct,
        AuditChainRebaseState? rebase = null,
        AuditHmacKey? anchorKey = null,
        AuditHmacKey? checkpointKey = null)
    {
        bool hasKeyIdColumn = reader.FieldCount > 12 && string.Equals(reader.GetName(12), "key_id", StringComparison.OrdinalIgnoreCase);
        var expectedPrevHash = checkpoint != null ? checkpoint.SurvivingPrevHash : AuditGenesisHash;
        long position = checkpoint != null ? checkpoint.FirstSurvivingSequence - 1 : 0;
        string? hashAtKnownSeq = null;
        bool readAnyRows = false;

        // After the single-domain conversion the entries up to the legacy audit head use the legacy layout: they were verified by the
        // conversion and are checked here only for sequence, stored links and the verified head. The genesis entry links to a keyed digest
        // over the verified heads instead of its predecessor.
        long legacyThroughSeq = rebase?.LegacyAuditSeq ?? 0;
        bool genesisSeen = false;
        bool scannedBefore = false;

        // A purge publishes its checkpoint before it deletes: rows below the checkpoint that are not deleted yet (purge in progress, or
        // interrupted) form a contiguous prefix at the start of the scan. They are verified like any other rows (links, hashes, keys) and
        // must end in the link the signed checkpoint carries; rows above the checkpoint are checked exactly as before.
        bool inPrefix = false;

        var bindings = new AuditChainBindings(anchor, anchorKey, checkpoint, checkpointKey, legacyThroughSeq);
        if (bindings.AtEntry(position, expectedPrevHash) is { } boundaryViolation)
        {
            flagViolation(boundaryViolation);
            return new AuditChainVerificationResult(false, position, expectedPrevHash);
        }

        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            var readAnyRowsBefore = readAnyRows;
            readAnyRows = true;
            position++;

            var (id, occurredAt, eventType, actorSid, targetTable, targetColumn, decision, traceId, detailsJson, prevHash, entryHash, sequence, keyId) =
                ReadVerifyRow(reader, hasKeyIdColumn);

            if (StartsPurgePrefix(checkpoint, readAnyRowsBefore, sequence))
            {
                // The first undeleted row starts the prefix; its own link is the trusted start of the prefix chain.
                inPrefix = true;
                position = sequence!.Value;
                expectedPrevHash = prevHash;
            }

            if (CheckRowSequence(sequence, position, id, inPrefix ? null : checkpoint) is { } sequenceViolation)
            {
                flagViolation(sequenceViolation);
                return new AuditChainVerificationResult(false, position, expectedPrevHash);
            }

            if (rebase != null && position == rebase.GenesisSeq)
            {
                if (!string.Equals(eventType, AuditEventTypes.AuditChainRebased, StringComparison.Ordinal))
                {
                    flagViolation($"The audit chain rebase genesis at position {position} is not a {AuditEventTypes.AuditChainRebased} entry.");
                    return new AuditChainVerificationResult(false, position, expectedPrevHash);
                }

                expectedPrevHash = GenesisPrevHash(rebase, keys, position, expectedPrevHash, scannedBefore || position - 1 <= legacyThroughSeq);
                genesisSeen = true;
            }

            if (!FixedTimeEqualsString(prevHash, expectedPrevHash))
            {
                flagViolation($"Broken prev_hash chain at position {position} (id {id}). Expected {expectedPrevHash}, got {prevHash}.");
                return new AuditChainVerificationResult(false, position, expectedPrevHash);
            }

            if (position <= legacyThroughSeq)
            {
                if (position == legacyThroughSeq && !FixedTimeEqualsString(entryHash, rebase!.LegacyAuditHash))
                {
                    flagViolation($"The legacy audit head at position {position} does not match the head verified at migration.");
                    return new AuditChainVerificationResult(false, position, expectedPrevHash);
                }
            }
            else
            {
                if (!keys.TryResolveEntry(keyId, out var rowKey))
                {
                    flagViolation($"Unknown audit HMAC key id at position {position} (id {id}). Investigate tampering or a missing retired key.");
                    return new AuditChainVerificationResult(false, position, expectedPrevHash);
                }

                if (bindings.EnterKey(rowKey, position, id) is { } keyViolation)
                {
                    flagViolation(keyViolation);
                    return new AuditChainVerificationResult(false, position, expectedPrevHash);
                }

                var computedHash = ComputeAuditEntryHash(
                    rowKey.Key, sequence, id, prevHash, occurredAt, eventType, actorSid, targetTable, targetColumn, decision, traceId, detailsJson);

                if (!FixedTimeEqualsString(entryHash, computedHash))
                {
                    flagViolation($"Invalid entry_hash at position {position} (id {id}). Hash does not match row payload.");
                    return new AuditChainVerificationResult(false, position, expectedPrevHash);
                }
            }

            if (bindings.AtEntry(position, entryHash) is { } anchorViolation)
            {
                flagViolation(anchorViolation);
                return new AuditChainVerificationResult(false, position, expectedPrevHash);
            }

            if (inPrefix && position == checkpoint!.FirstSurvivingSequence - 1)
            {
                if (!FixedTimeEqualsString(entryHash, checkpoint.SurvivingPrevHash))
                {
                    flagViolation($"Audit entries below the purge checkpoint do not end in the signed checkpoint link at sequence {position}.");
                    return new AuditChainVerificationResult(false, position, expectedPrevHash);
                }

                inPrefix = false;
            }

            if (position == knownSeq)
            {
                hashAtKnownSeq = entryHash;
            }

            expectedPrevHash = entryHash;
            scannedBefore = true;
        }

        if (CheckScanEnd(rebase, genesisSeen, checkpoint, readAnyRows, position, bindings, knownSeq, knownHash, hashAtKnownSeq) is { } endViolation)
        {
            flagViolation(endViolation);
            return new AuditChainVerificationResult(false, position, expectedPrevHash);
        }

        return new AuditChainVerificationResult(true, position, expectedPrevHash, Math.Min(legacyThroughSeq, position));
    }

    public const long AuditChainAdvisoryLockKey = 0x41555448_41554454L; // "AUTH" "AUDT"
    public const string AuditChainLockResource = "autheris:audit-chain";
    public const int AuditChainLockTimeoutMs = 30000;

    public static async Task AcquireAuditChainLockAsync(DbConnection conn, DbTransaction tx, IGovernanceSqlDialect dialect, CancellationToken ct)
    {
        if (dialect is PostgreSqlGovernanceDialect)
        {
            await using var lockCmd = conn.CreateCommand();
            lockCmd.Transaction = tx;
            lockCmd.CommandText = "SELECT pg_advisory_xact_lock(@k)";
            lockCmd.AddBound("@k", AuditChainAdvisoryLockKey, System.Data.DbType.Int64);
            await lockCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await using var lockCmd = conn.CreateCommand();
            lockCmd.Transaction = tx;
            lockCmd.CommandText = "sp_getapplock";
            lockCmd.CommandType = System.Data.CommandType.StoredProcedure;
            lockCmd.AddBound("@Resource", AuditChainLockResource, System.Data.DbType.String);
            lockCmd.AddBound("@LockMode", "Exclusive", System.Data.DbType.String);
            lockCmd.AddBound("@LockOwner", "Transaction", System.Data.DbType.String);
            lockCmd.AddBound("@LockTimeout", AuditChainLockTimeoutMs, System.Data.DbType.Int32);
            var pRet = lockCmd.CreateParameter();
            pRet.ParameterName = "@ret";
            pRet.DbType = System.Data.DbType.Int32;
            pRet.Direction = System.Data.ParameterDirection.ReturnValue;
            lockCmd.Parameters.Add(pRet);
            await lockCmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            var lockResult = pRet.Value is int rc ? rc : -999;
            if (lockResult < 0)
            {
                throw new AuditChainLockException(lockResult);
            }
        }
    }

    public static bool IsTransientWriteConflict(Exception ex, IGovernanceSqlDialect dialect)
    {
        if (ex is DbException dbEx && (dialect.IsTransient(dbEx) || dialect.IsUniqueViolation(dbEx)))
        {
            return true;
        }

        if (ex is AuditChainLockException lockEx && (lockEx.Code == -1 || lockEx.Code == -3))
        {
            return true;
        }

        return false;
    }

    public static async Task InsertAuditRowsAsync(
        DbConnection conn,
        DbTransaction? tx,
        IGovernanceSqlDialect dialect,
        IReadOnlyList<AuditInsertRow> rows,
        CancellationToken ct)
    {
        string tableName = dialect is SqlServerGovernanceDialect ? "dbo.AUDIT_LOG_ENTRIES" : "AUDIT_LOG_ENTRIES";
        for (int offset = 0; offset < rows.Count; offset += AuditBatchInsertSql.MaxRowsPerStatement)
        {
            int count = Math.Min(AuditBatchInsertSql.MaxRowsPerStatement, rows.Count - offset);
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = AuditBatchInsertSql.Build(count, tableName);
            for (int k = 0; k < count; k++)
            {
                var r = rows[offset + k];
                cmd.AddBound(string.Concat("@id", k), r.Id, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@occ", k), r.OccurredAt, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@event", k), (object?)r.EventType ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@actor", k), (object?)r.ActorSid ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@target", k), (object?)r.TargetTable ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@col", k), (object?)r.TargetColumn ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@dec", k), (object?)r.Decision ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@trace", k), (object?)r.TraceId ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@det", k), (object?)r.DetailsJson ?? DBNull.Value, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@prev", k), r.PrevHash, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@hash", k), r.EntryHash, System.Data.DbType.String);
                cmd.AddBound(string.Concat("@seq", k), r.Seq, System.Data.DbType.Int64);
                cmd.AddBound(string.Concat("@kid", k), (object?)r.KeyId ?? DBNull.Value, System.Data.DbType.String);
            }

            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
    }

    public static async Task<bool> WriteToDeadLetterAsync(
        DbConnection conn,
        IGovernanceSqlDialect dialect,
        IReadOnlyList<AuditLogEntry> batch,
        string errorReason,
        ILogger? logger,
        CancellationToken ct)
    {
        try
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = dialect is SqlServerGovernanceDialect
                ? "INSERT INTO dbo.AUDIT_DEAD_LETTER (id, batch_json, error_message, failed_at) VALUES (@id, @batch, @err, @failed)"
                : "INSERT INTO AUDIT_DEAD_LETTER (id, batch_json, error_message, failed_at) VALUES (@id, @batch, @err, @failed)";
            cmd.AddBound("@id", Guid.NewGuid().ToString("N"), System.Data.DbType.String);
            cmd.AddBound("@batch", AuditDeadLetterSerializer.SerializeBatch(batch), System.Data.DbType.String);
            cmd.AddBound("@err", errorReason, System.Data.DbType.String);
            cmd.AddBound("@failed", UtcTimestamp.Now(), System.Data.DbType.DateTimeOffset);
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            return true;
        }
        catch (Exception dlEx)
        {
            LogDeadLetterFailure(dlEx, batch.Count, logger);
            return false;
        }
    }

    /// <summary>
    /// Appends stored dead letters to the chain, oldest first. Each batch is claimed by deleting its row in the transaction that appends it, so
    /// two replicas never append the same batch. A batch the store refuses for its content stays stored and does not hold up the others; any
    /// other failure ends the run.
    /// </summary>
    public static async Task<int> ReplayDeadLettersAsync(
        DbConnection conn,
        IGovernanceSqlDialect dialect,
        int maxBatches,
        Func<DbTransaction, IReadOnlyList<AuditLogEntry>, CancellationToken, Task> appendAndCommitAsync,
        ILogger? logger,
        CancellationToken ct)
    {
        var stored = new List<(string Id, string BatchJson)>();
        await using (var selectCmd = conn.CreateCommand())
        {
            selectCmd.CommandText = dialect is SqlServerGovernanceDialect
                ? "SELECT TOP (@lim) id, batch_json FROM dbo.AUDIT_DEAD_LETTER ORDER BY failed_at ASC, id ASC"
                : "SELECT id, batch_json FROM AUDIT_DEAD_LETTER ORDER BY failed_at ASC, id ASC LIMIT @lim";
            selectCmd.AddBound("@lim", maxBatches, System.Data.DbType.Int32);
            await using var reader = await selectCmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                stored.Add((reader.GetString(0), reader.GetString(1)));
            }
        }

        int replayed = 0;
        foreach (var (id, batchJson) in stored)
        {
            await using var tx = await conn.BeginTransactionAsync(System.Data.IsolationLevel.ReadCommitted, ct).ConfigureAwait(false);
            try
            {
                await using var claim = conn.CreateCommand();
                claim.Transaction = tx;
                claim.CommandText = dialect is SqlServerGovernanceDialect
                    ? "DELETE FROM dbo.AUDIT_DEAD_LETTER WHERE id = @id"
                    : "DELETE FROM AUDIT_DEAD_LETTER WHERE id = @id";
                claim.AddBound("@id", id, System.Data.DbType.String);
                if (await claim.ExecuteNonQueryAsync(ct).ConfigureAwait(false) == 0)
                {
                    await tx.RollbackAsync(CancellationToken.None).ConfigureAwait(false);
                    continue;
                }

                await appendAndCommitAsync(tx, AuditDeadLetterSerializer.PrepareReplayBatch(AuditDeadLetterSerializer.DeserializeBatch(batchJson)), ct).ConfigureAwait(false);
                replayed++;
            }
            catch (Exception ex) when (ex is System.Text.Json.JsonException || (ex is DbException db && IsRefusedForItsContent(db)))
            {
                await TransactionRollback.RollbackAsync(tx).ConfigureAwait(false);
                logger?.LogError("Audit dead letter {Id} cannot be appended to the chain ({Reason}); it stays stored.", id, AuditDeadLetterSerializer.FormatSafeReason(ex));
            }
        }

        return replayed;
    }

    /// <summary>The store works and rejects the row itself: a value (class 22) or a constraint (class 23).</summary>
    private static bool IsRefusedForItsContent(DbException ex) =>
        ex.SqlState is { Length: 5 } state && (state.StartsWith("22", StringComparison.Ordinal) || state.StartsWith("23", StringComparison.Ordinal))
        || Autheris.Application.Common.DataAccessErrorClassifier.Classify(ex) == Autheris.Application.Common.DataAccessErrorKind.StatementRejected;

    public static void LogDeadLetterReplayFailed(Exception ex, ILogger? logger) =>
        logger?.LogWarning("Audit dead letters could not be replayed ({Reason}); the next attempt follows.", AuditDeadLetterSerializer.FormatSafeReason(ex));

    /// <summary>
    /// Deletes one batch of the purgeable audit prefix through the definer-rights routine <c>autheris_audit_purge_batch</c> of the base schema.
    /// The runtime connection holds no DELETE right on the audit table: the routine runs in the owner context, deletes only rows below the
    /// latest signed purge checkpoint (which must match the live chain) and fails closed without one.
    /// </summary>
    public static async Task<int> ExecutePurgeBatchAsync(
        DbConnection conn,
        IGovernanceSqlDialect dialect,
        long maxSequenceInclusive,
        int batchSize,
        CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = dialect is SqlServerGovernanceDialect
            ? "EXEC dbo.autheris_audit_purge_batch @maxSeq = @maxSeq, @batchSize = @batchSize;"
            : "SELECT autheris_audit_purge_batch(@maxSeq, @batchSize)";
        cmd.AddBound("@maxSeq", maxSequenceInclusive, System.Data.DbType.Int64);
        cmd.AddBound("@batchSize", batchSize, System.Data.DbType.Int32);
        var result = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return result is null or DBNull ? 0 : Convert.ToInt32(result, CultureInfo.InvariantCulture);
    }

    public static void LogAuditWriteConflict(Exception ex, int attempt, int max, ILogger? logger)
    {
        logger?.LogWarning(ex, "Audit chain write conflict (attempt {Attempt}/{Max}); retrying.", attempt, max);
    }

    public static void LogAnchorPersistError(Exception ex, long seq, ILogger? logger)
    {
        logger?.LogError(ex, "Failed to persist external audit chain anchor at seq {Sequence}.", seq);
    }

    public static void LogDeferredAuditCommittedWithoutFlush(int count, ILogger? logger)
    {
        logger?.LogCritical(
            "A governance transaction committed without appending its {Count} deferred audit entries; they are appended out of band and the change is not acknowledged.",
            count);
    }

    public static void LogChainViolation(string reason, ILogger? logger)
    {
        logger?.LogCritical("AUDIT CHAIN INTEGRITY VIOLATION: {Reason}", reason);
    }

    public static void LogChainRebased(long genesisSeq, int heads, ILogger? logger)
    {
        logger?.LogWarning("Audit chain rebased after the single-domain conversion: genesis entry at seq {Sequence} anchors {HeadCount} chain heads verified at migration.", genesisSeq, heads);
    }

    public static void LogLegacyEntriesVerifiedAtMigration(long legacyThroughSeq, ILogger? logger)
    {
        logger?.LogInformation("Audit entries up to seq {Sequence} are legacy entries, verified at migration; the chain is verified from the rebase genesis on.", legacyThroughSeq);
    }

    public static void LogPipelineRecovered(ILogger? logger)
    {
        logger?.LogInformation("AU-05: Audit pipeline recovered successfully. Fault flag cleared.");
    }

    public static void LogBatchFlushError(Exception ex, int count, int attempt, int max, ILogger? logger)
    {
        logger?.LogError(ex, "Failed to flush audit batch of {Count} entries (attempt {Attempt}/{MaxRetries})", count, attempt, max);
    }

    public static void LogFatalBatchFailure(Exception ex, int count, ILogger? logger)
    {
        logger?.LogCritical(ex, "FATAL: Audit batch of {Count} entries failed permanently after 3 attempts. Setting audit pipeline to faulted (fail-closed). Diverting to dead-letter queue.", count);
    }

    public static void LogPipelineFaulted(string? table, ILogger? logger)
    {
        logger?.LogError("Audit pipeline is faulted; failing closed on Tier-B audit event for table {Table}.", table);
    }

    public static void LogChannelSaturated(string? table, ILogger? logger)
    {
        logger?.LogError("Audit channel saturated; failing closed on Tier-B audit event for table {Table}.", table);
    }

    public static void LogFaultEventError(Exception ex, ILogger? logger)
    {
        logger?.LogError(ex, "Failed to write the AUDIT_PIPELINE_FAULT event for the latched audit chain violation.");
    }

    public static void LogInMemoryAnchorWarning(ILogger? logger)
    {
        logger?.LogWarning("Audit chain anchor is only held in memory (no tamper protection across restarts); configure Audit:ChainAnchorPath on a separate, shared volume or WORM store.");
    }

    public static void LogSeedAnchorError(Exception ex, long seq, ILogger? logger)
    {
        logger?.LogError(ex, "Failed to seed initial external anchor for existing audit chain at seq {Sequence}.", seq);
    }

    public static void LogShutdownDrainError(Exception ex, int count, ILogger? logger)
    {
        logger?.LogError(ex, "Failed to flush audit batch of {Count} entries during shutdown drain; diverting to dead-letter queue.", count);
    }

    public static void LogDisposalDrainError(Exception ex, ILogger? logger)
    {
        logger?.LogError(ex, "Error while draining audit channel during disposal.");
    }

    public static void LogDeadLetterFailure(Exception ex, int count, ILogger? logger)
    {
        logger?.LogCritical(ex, "Failed to persist or dead-letter {Count} audit entries; entries lost.", count);
    }
}

public sealed class AuditChainLockException(int code) : Exception($"sp_getapplock failed for '{AuditSqlCore.AuditChainLockResource}' (return code {code}).")
{
    public int Code { get; } = code;
}

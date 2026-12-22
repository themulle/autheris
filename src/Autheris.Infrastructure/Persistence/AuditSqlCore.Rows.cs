namespace Autheris.Infrastructure.Persistence;

using Autheris.Application.Audit;
using Autheris.Domain.Audit;

/// <summary>Per-row steps of the chain scan.</summary>
internal static partial class AuditSqlCore
{
    /// <summary>
    /// The link of the rebase genesis entry: the heads digest takes the entry before the genesis when entries were written between the
    /// legacy head and the genesis (<paramref name="predecessorScanned"/>); when that entry was purged, the signed purge checkpoint already
    /// carries the genesis link.
    /// </summary>
    private static string GenesisPrevHash(AuditChainRebaseState rebase, AuditHmacKeyRing keys, long position, string expectedPrevHash, bool predecessorScanned) =>
        predecessorScanned
            ? AuditChainRebase.ComputeGenesisPrevHash(keys.LegacyKey, AuditChainRebase.GenesisHeads(rebase.Heads, position - 1, expectedPrevHash))
            : expectedPrevHash;

    /// <summary>SEC H-17: every row carries a gap-free sequence number equal to its ordinal position, never inside the purged prefix.</summary>
    private static string? CheckRowSequence(long? sequence, long position, string id, AuditPurgeCheckpoint? checkpoint)
    {
        if (!sequence.HasValue)
        {
            return $"Unsequenced audit row at position {position} (id {id}). Investigate tampering.";
        }

        if (checkpoint != null && sequence.Value < checkpoint.FirstSurvivingSequence)
        {
            return $"Audit entry found before purge checkpoint sequence: got seq {sequence.Value}, checkpoint first sequence is {checkpoint.FirstSurvivingSequence}.";
        }

        return sequence.Value != position ? $"Audit entry sequence gap/divergence: expected seq {position}, got {sequence.Value}." : null;
    }

    private readonly record struct VerifyRow(
        string Id,
        DateTimeOffset OccurredAt,
        string EventType,
        string ActorSid,
        string TargetTable,
        string? TargetColumn,
        string Decision,
        string TraceId,
        string DetailsJson,
        string PrevHash,
        string EntryHash,
        long? Sequence,
        string? KeyId);

    /// <summary>Reads one chain row in the column order of <c>SelectVerifyScan</c> (the key id is the optional 13th column).</summary>
    private static VerifyRow ReadVerifyRow(System.Data.Common.DbDataReader reader, bool hasKeyIdColumn) => new(
        reader.GetString(0),
        DateTimeOffset.Parse(reader.GetString(1)),
        reader.GetString(2),
        reader.GetString(3),
        reader.GetString(4),
        reader.IsDBNull(5) ? null : reader.GetString(5),
        reader.GetString(6),
        reader.GetString(7),
        reader.GetString(8),
        reader.GetString(9),
        reader.GetString(10),
        reader.IsDBNull(11) ? null : reader.GetInt64(11),
        hasKeyIdColumn && !reader.IsDBNull(12) ? reader.GetString(12) : null);

    /// <summary>True for the first row of a scan when it lies below the purge checkpoint: rows a purge has not deleted yet.</summary>
    private static bool StartsPurgePrefix(AuditPurgeCheckpoint? checkpoint, bool readAnyRowsBefore, long? sequence) =>
        !readAnyRowsBefore && checkpoint != null && sequence is >= 1 && sequence < checkpoint.FirstSurvivingSequence;

    /// <summary>The checks after the last row of a chain scan: the rebase genesis, the surviving rows, the anchors and the known tail. Null when all hold.</summary>
    private static string? CheckScanEnd(
        AuditChainRebaseState? rebase,
        bool genesisSeen,
        AuditPurgeCheckpoint? checkpoint,
        bool readAnyRows,
        long position,
        AuditChainBindings bindings,
        long knownSeq,
        string knownHash,
        string? hashAtKnownSeq)
    {
        if (rebase != null && !genesisSeen && (rebase.GenesisSeq is null || checkpoint == null || checkpoint.FirstSurvivingSequence <= rebase.GenesisSeq))
        {
            return "The audit chain rebase genesis entry is missing.";
        }

        if (checkpoint != null && (!readAnyRows || position < checkpoint.FirstSurvivingSequence))
        {
            return $"Audit chain missing surviving rows: checkpoint expected seq {checkpoint.FirstSurvivingSequence} but DB has none.";
        }

        if (bindings.AtEnd(position) is { } endViolation)
        {
            return endViolation;
        }

        return knownSeq > 0 && knownSeq >= (checkpoint?.FirstSurvivingSequence ?? 1) && (position < knownSeq || !FixedTimeEqualsString(hashAtKnownSeq, knownHash))
            ? $"Tail divergence: last known (seq {knownSeq}, hash {knownHash}) vs scanned chain (seq {position}, hash at known seq {hashAtKnownSeq ?? "n/a"})."
            : null;
    }

    /// <summary>
    /// The one external save of a purge checkpoint: it is written to the anchor store (idempotent for an identical checkpoint) and the
    /// checkpoint the store holds, which may carry its external signature, is the one to persist in the database.
    /// </summary>
    public static AuditPurgeCheckpoint AnchorPurgeCheckpoint(IAuditChainAnchorStore? store, AuditPurgeCheckpoint checkpoint)
    {
        if (store == null)
        {
            return checkpoint;
        }

        store.SavePurgeCheckpoint(checkpoint);
        return store.LoadPurgeCheckpoint() is { } anchored && AuditPurgeCheckpointRules.IsSameCheckpoint(anchored, checkpoint)
            ? anchored
            : checkpoint;
    }
}

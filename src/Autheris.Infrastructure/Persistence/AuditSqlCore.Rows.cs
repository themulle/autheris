namespace Autheris.Infrastructure.Persistence;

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
}

namespace Autheris.Infrastructure.Persistence;

using System;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Microsoft.Extensions.Logging;

/// <summary>Anchor and purge checkpoint loads that report which key of the ring signed them (audit keys bound to their sequence range).</summary>
internal static partial class AuditSqlCore
{
    /// <summary>
    /// Loads the anchor and accepts it when its HMAC verifies with a key of <paramref name="keys"/> (active key first);
    /// <paramref name="signedBy"/> is that key, so the chain scan can check that the key was valid at the anchor's sequence.
    /// </summary>
    public static AuditChainAnchor? TryLoadVerifiedAnchor(IAuditChainAnchorStore? store, AuditHmacKeyRing keys, ILogger? logger, out bool invalid, out AuditHmacKey? signedBy)
    {
        signedBy = null;
        var anchor = TryLoadVerifiedAnchor(store, Array.Empty<byte[]>(), logger, out invalid, requireKeyMatch: false);
        if (anchor == null)
        {
            return null;
        }

        foreach (var entry in keys.Entries)
        {
            if (FixedTimeEqualsString(ComputeAnchorSignature(entry.AnchorKey, anchor.Sequence, anchor.EntryHash, anchor.UpdatedAt, anchor.PreviousSequence), anchor.Signature))
            {
                signedBy = entry;
                return anchor;
            }
        }

        logger?.LogCritical("External audit chain anchor signature INVALID at sequence {Sequence}.", anchor.Sequence);
        invalid = true;
        return null;
    }

    /// <summary>Loads the purge checkpoint and accepts it when its HMAC verifies with a key of <paramref name="keys"/>; <paramref name="signedBy"/> is that key.</summary>
    public static AuditPurgeCheckpoint? TryLoadVerifiedPurgeCheckpoint(IAuditChainAnchorStore? store, AuditHmacKeyRing keys, ILogger? logger, out bool invalid, out AuditHmacKey? signedBy)
    {
        signedBy = null;
        var checkpoint = TryLoadVerifiedPurgeCheckpoint(store, Array.Empty<byte[]?>(), logger, out invalid, requireKeyMatch: false);
        if (checkpoint == null)
        {
            return null;
        }

        foreach (var entry in keys.Entries)
        {
            if (AuditChainEngine.VerifyPurgeCheckpointSignature(entry.Key, checkpoint))
            {
                signedBy = entry;
                return checkpoint;
            }
        }

        logger?.LogCritical("External audit purge checkpoint signature INVALID at sequence {Sequence}.", checkpoint.FirstSurvivingSequence);
        invalid = true;
        return null;
    }

    public static void LogAdoptedNextAuditKey(string keyId, ILogger? logger)
    {
        logger?.LogWarning("The audit chain tail carries the next audit HMAC key id '{KeyId}'; this replica now writes with that key. Complete the key rotation (make it the active key) on every replica.", keyId);
    }
}

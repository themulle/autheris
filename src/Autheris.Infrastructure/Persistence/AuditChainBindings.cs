namespace Autheris.Infrastructure.Persistence;

using System.Collections.Generic;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;

/// <summary>
/// The external bindings of one chain scan (<c>AuditSqlCore.VerifyAuditRowsAsync</c>):
/// the HMAC anchor and the externally signed anchor it carries must match the chain at their sequences, the row keys follow their role
/// order and never return once another key followed them, and an anchor or purge checkpoint signed with a retired key is accepted only
/// while that key's range of the chain reaches its sequence. Every method returns a violation text or null.
/// </summary>
internal sealed class AuditChainBindings(
    AuditChainAnchor? anchor,
    AuditHmacKey? anchorKey,
    AuditPurgeCheckpoint? checkpoint,
    AuditHmacKey? checkpointKey,
    long legacyThroughSeq)
{
    private readonly AuditChainAnchor? _attested = anchor?.Attested;
    private bool _anchorMatched;

    // An attestation inside the purged prefix is covered by the signed purge checkpoint.
    private bool _attestedMatched = anchor?.Attested is not { } attested ||
                                    (checkpoint != null && attested.Sequence < checkpoint.FirstSurvivingSequence - 1);

    // The key of the current run and the last sequence of every key whose run ended.
    private AuditHmacKey? _currentKey;
    private Dictionary<AuditHmacKey, long>? _keyRunEnd;

    /// <summary>Checks the anchor and the attested anchor at <paramref name="position"/> (the entry hash there, or the checkpoint link).</summary>
    public string? AtEntry(long position, string entryHash)
    {
        if (anchor != null && anchor.Sequence == position)
        {
            _anchorMatched = AuditSqlCore.FixedTimeEqualsString(entryHash, anchor.EntryHash);
            if (!_anchorMatched)
            {
                return $"Anchor mismatch at sequence {position}. DB entry hash does not match signed anchor.";
            }
        }

        if (_attested != null && _attested.Sequence == position)
        {
            _attestedMatched = AuditSqlCore.FixedTimeEqualsString(entryHash, _attested.EntryHash);
            if (!_attestedMatched)
            {
                return $"Attested anchor mismatch at sequence {position}. DB entry hash does not match the externally signed anchor.";
            }
        }

        return null;
    }

    /// <summary>Tracks the key of the row at <paramref name="position"/>: an older role or a key whose run ended is a violation.</summary>
    public string? EnterKey(AuditHmacKey rowKey, long position, string id)
    {
        if (ReferenceEquals(rowKey, _currentKey))
        {
            return null;
        }

        if (_currentKey != null)
        {
            _keyRunEnd ??= new Dictionary<AuditHmacKey, long>(ReferenceEqualityComparer.Instance);
            if (rowKey.Role < _currentKey.Role || _keyRunEnd.ContainsKey(rowKey))
            {
                return $"Audit HMAC key '{rowKey.Id ?? AuditHmacKeyRing.LegacyKeyId}' at position {position} (id {id}) is used after a newer key took over. Investigate tampering.";
            }

            _keyRunEnd[_currentKey] = position - 1;
        }

        _currentKey = rowKey;
        return null;
    }

    /// <summary>The checks after the last row at <paramref name="position"/>.</summary>
    public string? AtEnd(long position)
    {
        if (anchor != null && anchor.Sequence >= 0 && (anchor.Sequence > position || !_anchorMatched))
        {
            return $"External signed anchor claims seq {anchor.Sequence}, but DB chain ended at position {position}.";
        }

        if (!_attestedMatched)
        {
            return $"The externally signed anchor at sequence {_attested!.Sequence} is not part of the chain (DB chain ended at position {position}).";
        }

        if (_currentKey != null)
        {
            (_keyRunEnd ??= new Dictionary<AuditHmacKey, long>(ReferenceEqualityComparer.Instance))[_currentKey] = position;
        }

        if (anchor != null && !IsKeyValidAt(anchorKey, anchor.Sequence))
        {
            return $"The audit chain anchor at sequence {anchor.Sequence} is signed with a retired audit HMAC key outside that key's sequence range. Investigate tampering.";
        }

        if (checkpoint != null && !IsKeyValidAt(checkpointKey, checkpoint.FirstSurvivingSequence))
        {
            return $"The audit purge checkpoint at sequence {checkpoint.FirstSurvivingSequence} is signed with a retired audit HMAC key outside that key's sequence range. Investigate tampering.";
        }

        return null;
    }

    /// <summary>
    /// True when <paramref name="key"/> may sign at <paramref name="sequence"/>: the active and next keys always may, a retired key only
    /// while its range of the chain reaches that sequence. Positions in the legacy prefix of a chain rebase carry no key.
    /// </summary>
    private bool IsKeyValidAt(AuditHmacKey? key, long sequence) =>
        key is null || key.Role != AuditHmacKeyRole.Retired || sequence <= legacyThroughSeq ||
        (_keyRunEnd != null && _keyRunEnd.TryGetValue(key, out var runEnd) && runEnd >= sequence);
}

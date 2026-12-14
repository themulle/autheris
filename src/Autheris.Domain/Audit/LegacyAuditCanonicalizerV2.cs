using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Autheris.Domain.Audit;

/// <summary>
/// The audit entry hash layout used before the single-domain conversion (sequenced <c>v2|seq|...</c>, unsequenced without prefix, with the
/// trailing tenant field). It is used only by the conversion step to verify the legacy chain before the tenant column is dropped; no entry is
/// ever written with it. The current layout is <see cref="AuditCanonicalizer"/>.
/// </summary>
public static class LegacyAuditCanonicalizerV2
{
    /// <summary>Builds the legacy canonical payload exactly as entries written before the conversion were hashed.</summary>
    public static string BuildCanonicalPayload(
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
        string? detailsJson,
        string? tenantId)
    {
        var payload = string.Create(
            CultureInfo.InvariantCulture,
            $"{id}|{prevHash}|{occurredAt:O}|{AuditCanonicalizer.CanonicalizeField(eventType)}|{AuditCanonicalizer.CanonicalizeField(actorSid)}|{AuditCanonicalizer.CanonicalizeField(targetTable)}|{AuditCanonicalizer.CanonicalizeField(targetColumn)}|{AuditCanonicalizer.CanonicalizeField(decision)}|{AuditCanonicalizer.CanonicalizeField(traceId)}|{AuditCanonicalizer.CanonicalizeField(detailsJson)}|{AuditCanonicalizer.CanonicalizeField(tenantId)}");
        return sequence.HasValue
            ? string.Create(CultureInfo.InvariantCulture, $"v2|{sequence.Value}|{payload}")
            : payload;
    }

    /// <summary>
    /// Computes the legacy entry hash: HMAC-SHA-256 with a non-empty key, SHA-256 otherwise (the legacy engine rule). Upper-case hex.
    /// The timestamp is normalized to UTC as the legacy writer and verifier did.
    /// </summary>
    public static string ComputeEntryHash(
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
        string? detailsJson,
        string? tenantId)
    {
        ArgumentNullException.ThrowIfNull(id);
        ArgumentNullException.ThrowIfNull(prevHash);
        var bytes = Encoding.UTF8.GetBytes(BuildCanonicalPayload(
            sequence, id, prevHash, occurredAt.ToUniversalTime(), eventType, actorSid, targetTable, targetColumn, decision, traceId, detailsJson, tenantId));
        return hmacKey is { Length: > 0 }
            ? Convert.ToHexString(HMACSHA256.HashData(hmacKey, bytes))
            : Convert.ToHexString(SHA256.HashData(bytes));
    }
}

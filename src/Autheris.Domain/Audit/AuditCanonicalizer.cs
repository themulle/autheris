using Autheris.Domain.Model;

namespace Autheris.Domain.Audit;

/// <summary>
/// AU-10: Provider-neutral audit core for consistent escaping (\n, \r, \t, |)
/// and consistent HMAC-SHA256 entry hashing across PostgreSQL and SQL Server.
/// </summary>
public static class AuditCanonicalizer
{
    /// <summary>
    /// Escapes newlines (\n), carriage returns (\r), tabs (\t), backslashes (\) and delimiter pipes (|)
    /// to guarantee field separation and tamper resistance across database providers.
    /// </summary>
    public static string CanonicalizeField(string? value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;

        return value.Replace("\\", "\\\\", StringComparison.Ordinal)
                    .Replace("\n", "\\n", StringComparison.Ordinal)
                    .Replace("\r", "\\r", StringComparison.Ordinal)
                    .Replace("\t", "\\t", StringComparison.Ordinal)
                    .Replace("|", "\\p", StringComparison.Ordinal);
    }

    /// <summary>
    /// Computes the HMAC-SHA256 audit entry hash for an AuditLogEntry.
    /// </summary>
    public static string ComputeEntryHash(byte[] hmacKey, long? sequence, string prevHash, AuditLogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        ArgumentNullException.ThrowIfNull(entry);
        return ComputeEntryHash(
            hmacKey,
            sequence,
            entry.Id.ToString(),
            prevHash,
            entry.OccurredAt,
            entry.EventType,
            entry.ActorSid.Value,
            entry.TargetTable,
            entry.TargetColumn,
            entry.Decision,
            entry.TraceId,
            entry.DetailsJson);
    }

    /// <summary>
    /// Builds the canonical v3 audit payload string (sequenced <c>v3|seq|...</c> or unsequenced <c>v3u|...</c>). The v3 layout has no tenant field; entries written before the tenant removal are anchored by the chain rebase genesis entry.
    /// </summary>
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
        string? detailsJson)
    {
        var payload = $"{id}|{prevHash}|{occurredAt:O}|{CanonicalizeField(eventType)}|{CanonicalizeField(actorSid)}|{CanonicalizeField(targetTable)}|{CanonicalizeField(targetColumn)}|{CanonicalizeField(decision)}|{CanonicalizeField(traceId)}|{CanonicalizeField(detailsJson)}";
        payload = sequence.HasValue ? $"v3|{sequence.Value}|{payload}" : $"v3u|{payload}";

        return payload;
    }

    /// <summary>
    /// Computes the HMAC-SHA256 entry hash over individual canonicalized fields.
    /// Uses the v3 payload layout (see <see cref="BuildCanonicalPayload"/>).
    /// </summary>
    public static string ComputeEntryHash(
        byte[] hmacKey,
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
        ArgumentNullException.ThrowIfNull(hmacKey);

        return HashCanonicalPayload(hmacKey, sequence, id, prevHash, occurredAt, eventType, actorSid, targetTable, targetColumn, decision, traceId, detailsJson);
    }

    /// <summary>
    /// Hashes the canonical payload (see <see cref="BuildCanonicalPayload"/>) without building the payload string: SHA-256 when
    /// <paramref name="hmacKey"/> is null, HMAC-SHA-256 otherwise (an empty key is still a key). Upper-case hex; the digest bytes are identical to hashing the UTF-8
    /// bytes of <see cref="BuildCanonicalPayload"/>.
    /// </summary>
    internal static string HashCanonicalPayload(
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
        int estimate = 96 + id.Length + prevHash.Length
            + 2 * ((eventType?.Length ?? 0) + (actorSid?.Length ?? 0) + (targetTable?.Length ?? 0) + (targetColumn?.Length ?? 0)
                + (decision?.Length ?? 0) + (traceId?.Length ?? 0) + (detailsJson?.Length ?? 0));
        var writer = new CanonicalPayloadWriter(estimate);
        try
        {
            if (sequence.HasValue)
            {
                writer.Append("v3|");
                writer.AppendLong(sequence.Value);
                writer.Append('|');
            }
            else
            {
                writer.Append("v3u|");
            }

            writer.Append(id);
            writer.Append('|');
            writer.Append(prevHash);
            writer.Append('|');
            writer.AppendRoundTrip(occurredAt);
            writer.Append('|');
            writer.AppendCanonical(eventType);
            writer.Append('|');
            writer.AppendCanonical(actorSid);
            writer.Append('|');
            writer.AppendCanonical(targetTable);
            writer.Append('|');
            writer.AppendCanonical(targetColumn);
            writer.Append('|');
            writer.AppendCanonical(decision);
            writer.Append('|');
            writer.AppendCanonical(traceId);
            writer.Append('|');
            writer.AppendCanonical(detailsJson);
            return writer.HashToHex(hmacKey);
        }
        finally
        {
            writer.Dispose();
        }
    }

    /// <summary>
    /// Returns lowercase representation of the entry hash.
    /// </summary>
    public static string ComputeEntryHashLower(
        byte[] hmacKey,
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
        string? detailsJson) =>
        ComputeEntryHash(hmacKey, sequence, id, prevHash, occurredAt, eventType, actorSid, targetTable, targetColumn, decision, traceId, detailsJson).ToLowerInvariant();
}

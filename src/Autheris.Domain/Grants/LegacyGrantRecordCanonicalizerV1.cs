namespace Autheris.Domain.Grants;

using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Autheris.Domain.Model;

/// <summary>
/// The grant record canonical layout used before the single-domain conversion (no layout marker, with the <c>tenant_id</c> member). It is used
/// only by the conversion step to verify the legacy grant-record chains before the tenant column is dropped; no record is ever written with
/// it. The current layout is <see cref="GrantRecordCanonicalizer"/>.
/// </summary>
public static class LegacyGrantRecordCanonicalizerV1
{
    private static readonly JsonWriterOptions CompactWriterOptions = new()
    {
        Indented = false,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>The legacy canonical UTF-8 JSON of <paramref name="record"/> stored under <paramref name="tenantId"/>.</summary>
    public static byte[] CanonicalizeUtf8(GrantRecord record, string tenantId)
    {
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(tenantId);

        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, CompactWriterOptions))
        {
            writer.WriteStartObject();
            WriteOptionalGuid(writer, "consent_id", record.ConsentId);
            writer.WriteString("decided_at", GrantRecordCanonicalizer.FormatUtcIso8601(record.DecidedAt));
            writer.WriteString("decision_json", NormalizeEmbeddedJson(record.DecisionJson));
            writer.WriteString("grant_source", record.GrantSource.ToSqlString());
            writer.WriteString("grantee_ref", record.GranteeRef);
            writer.WriteString("grantee_type", record.GranteeType);
            writer.WriteString("id", record.Id.ToString("D"));
            writer.WriteString("object_id", record.ObjectId);
            writer.WriteString("prev_hash", record.PrevHash);
            WriteOptionalGuid(writer, "profile_assignment_id", record.ProfileAssignmentId);
            writer.WriteString("record_type", GrantRecordCanonicalizer.ToSqlString(record.RecordType));
            writer.WriteString("recorded_at", GrantRecordCanonicalizer.FormatUtcIso8601(record.RecordedAt));
            WriteOptionalGuid(writer, "request_id", record.RequestId);
            writer.WriteString("requested_by", record.RequestedBy);
            writer.WriteString("scope_json", NormalizeEmbeddedJson(record.ScopeJson));
            writer.WriteNumber("seq", record.Seq);
            writer.WriteString("tenant_id", tenantId);
            WriteOptionalTimestamp(writer, "valid_from", record.ValidFrom);
            WriteOptionalTimestamp(writer, "valid_until", record.ValidUntil);
            writer.WriteEndObject();
        }

        return buffer.ToArray();
    }

    /// <summary>The legacy record hash: lower-case hex SHA-256 over <c>prev_hash|canonical</c>, as the legacy chain computed it.</summary>
    public static string ComputeRecordHash(GrantRecord record, string tenantId)
    {
        ArgumentNullException.ThrowIfNull(record);
        var canonical = Encoding.UTF8.GetString(CanonicalizeUtf8(record, tenantId));
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(string.Concat(record.PrevHash, "|", canonical))));
    }

    private static string NormalizeEmbeddedJson(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "{}";
        }

        try
        {
            return GrantRecordCanonicalizer.CanonicalizeJson(value);
        }
        catch (JsonException)
        {
            return value;
        }
    }

    private static void WriteOptionalGuid(Utf8JsonWriter writer, string propertyName, Guid? value)
    {
        if (value.HasValue)
        {
            writer.WriteString(propertyName, value.Value.ToString("D"));
        }
        else
        {
            writer.WriteNull(propertyName);
        }
    }

    private static void WriteOptionalTimestamp(Utf8JsonWriter writer, string propertyName, DateTimeOffset? value)
    {
        if (value.HasValue)
        {
            writer.WriteString(propertyName, GrantRecordCanonicalizer.FormatUtcIso8601(value.Value));
        }
        else
        {
            writer.WriteNull(propertyName);
        }
    }
}

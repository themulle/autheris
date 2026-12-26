namespace Autheris.Application.Sql.Materialization;

using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Security;
using Autheris.Application.Sql.Services;

internal sealed record WebSqlMaterializationHandlePayload(
    [property: JsonPropertyName("v")] int Version,
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("exp")] long AbsoluteExpiresUnixSeconds);

/// <summary>
/// Mints and verifies opaque, HMAC-SHA256 signed materialization handles bound to <c>userSid</c>.
/// Verification uses constant-time comparison and never reveals why a foreign or tampered handle failed.
/// </summary>
public sealed class WebSqlMaterializationHandleCodec
{
    public const int MaxHandleLength = 512;
    public const string HkdfInfo = "autheris/websql-materialization-handle/v1";
    private static readonly byte[] MacLabel = "autheris-wsql-mat/v2"u8.ToArray();

    private readonly CompiledSqlAuditDigester _auditDigester;

    public WebSqlMaterializationHandleCodec(CompiledSqlAuditDigester auditDigester)
    {
        _auditDigester = auditDigester ?? throw new ArgumentNullException(nameof(auditDigester));
    }

    public string Encode(string materializationId, DateTimeOffset absoluteExpiresAt, string userSid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(materializationId);
        ArgumentException.ThrowIfNullOrWhiteSpace(userSid);

        var payload = new WebSqlMaterializationHandlePayload(1, materializationId, absoluteExpiresAt.ToUnixTimeSeconds());
        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        var payloadEncoded = Base64Url.EncodeToString(payloadBytes);
        var mac = ComputeMac(payloadBytes, userSid);
        var macEncoded = Base64Url.EncodeToString(mac);
        return GatewayMintedValues.Mark(payloadEncoded + "." + macEncoded);
    }

    public bool TryDecode(
        string? handle,
        string? userSid,
        out string materializationId,
        out DateTimeOffset absoluteExpiresAt)
    {
        materializationId = string.Empty;
        absoluteExpiresAt = default;

        if (string.IsNullOrWhiteSpace(handle) ||
            handle.Length > MaxHandleLength ||
            string.IsNullOrWhiteSpace(userSid))
        {
            return false;
        }

        int dot = handle.IndexOf('.', StringComparison.Ordinal);
        if (dot <= 0 || dot >= handle.Length - 1 || handle.IndexOf('.', dot + 1, StringComparison.Ordinal) >= 0)
        {
            return false;
        }

        byte[] payloadBytes;
        byte[] suppliedMac;
        try
        {
            payloadBytes = Base64Url.DecodeFromChars(handle.AsSpan(0, dot));
            suppliedMac = Base64Url.DecodeFromChars(handle.AsSpan(dot + 1));
        }
        catch (FormatException)
        {
            return false;
        }

        if (suppliedMac.Length != 32)
        {
            return false;
        }

        var expectedMac = ComputeMac(payloadBytes, userSid);
        if (!CryptographicOperations.FixedTimeEquals(suppliedMac, expectedMac))
        {
            return false;
        }

        WebSqlMaterializationHandlePayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<WebSqlMaterializationHandlePayload>(payloadBytes);
        }
        catch (JsonException)
        {
            return false;
        }

        if (payload is null || payload.Version != 1 || string.IsNullOrWhiteSpace(payload.Id) || payload.Id.Length > 64)
        {
            return false;
        }

        // The signature proves that the gateway minted the handle: the status answer links back to it.
        GatewayMintedValues.Mark(handle);
        materializationId = payload.Id;
        absoluteExpiresAt = DateTimeOffset.FromUnixTimeSeconds(payload.AbsoluteExpiresUnixSeconds);
        return true;
    }

    private byte[] ComputeMac(byte[] payloadBytes, string userSid)
    {
        var key = _auditDigester.DerivePurposeKey(HkdfInfo);
        using var hmac = new HMACSHA256(key);
        using var ms = new System.IO.MemoryStream(MacLabel.Length + payloadBytes.Length + userSid.Length + 8);
        ms.Write(MacLabel);
        ms.WriteByte(0);
        ms.Write(payloadBytes);
        ms.WriteByte(0);
        var sidBytes = Encoding.UTF8.GetBytes(userSid);
        ms.Write(sidBytes);
        return hmac.ComputeHash(ms.ToArray());
    }
}

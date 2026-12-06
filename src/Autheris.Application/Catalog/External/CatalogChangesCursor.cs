namespace Autheris.Application.Catalog.External;

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Autheris.Application.Common.Paging;

/// <summary>
/// Sealed scan position of the catalog change feed. The position can be a sequence the caller may not see, so it is
/// encrypted and authenticated (AES-GCM) and bound to tenant, caller scope and route through the associated data.
/// The plaintext never leaves the server.
/// </summary>
internal static class CatalogChangesCursor
{
    public const int MaxLength = 512;
    private const string Prefix = "s1.";
    private const string KeyPurpose = "autheris:catalog-changes-cursor:v1";
    private const string RouteId = "catalog.changes";
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int PlainLength = 32;
    private static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);
    private static readonly TimeSpan MaxFutureSkew = TimeSpan.FromMinutes(5);

    /// <summary>Seals four fixed-width 8-byte big-endian fields, so the cursor length never depends on a value.</summary>
    public static string Seal(byte[] masterKey, string tenant, string callerScope, long since, long position, long best, DateTimeOffset now)
    {
        var plain = new byte[PlainLength];
        BinaryPrimitives.WriteInt64BigEndian(plain.AsSpan(0, 8), now.ToUnixTimeSeconds());
        BinaryPrimitives.WriteInt64BigEndian(plain.AsSpan(8, 8), since);
        BinaryPrimitives.WriteInt64BigEndian(plain.AsSpan(16, 8), position);
        BinaryPrimitives.WriteInt64BigEndian(plain.AsSpan(24, 8), best);
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var cipher = new byte[plain.Length];
        var tag = new byte[TagLength];
        using var aes = new AesGcm(CursorSigningKeyResolver.DeriveSubKey(masterKey, KeyPurpose), TagLength);
        aes.Encrypt(nonce, plain, cipher, tag, AssociatedData(tenant, callerScope));

        var blob = new byte[NonceLength + TagLength + cipher.Length];
        nonce.CopyTo(blob, 0);
        tag.CopyTo(blob, NonceLength);
        cipher.CopyTo(blob, NonceLength + TagLength);
        return Prefix + Convert.ToBase64String(blob).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static bool TryUnseal(
        byte[] masterKey,
        string tenant,
        string callerScope,
        string? cursor,
        DateTimeOffset now,
        out long since,
        out long position,
        out long best)
    {
        since = 0;
        position = 0;
        best = 0;
        if (string.IsNullOrEmpty(cursor) || cursor.Length > MaxLength || !cursor.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var b64 = cursor[Prefix.Length..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(b64);
        }
        catch (FormatException)
        {
            return false;
        }

        if (blob.Length != NonceLength + TagLength + PlainLength)
        {
            return false;
        }

        var plain = new byte[PlainLength];
        try
        {
            using var aes = new AesGcm(CursorSigningKeyResolver.DeriveSubKey(masterKey, KeyPurpose), TagLength);
            aes.Decrypt(
                blob.AsSpan(0, NonceLength),
                blob.AsSpan(NonceLength + TagLength),
                blob.AsSpan(NonceLength, TagLength),
                plain,
                AssociatedData(tenant, callerScope));
        }
        catch (CryptographicException)
        {
            return false;
        }

        var iat = BinaryPrimitives.ReadInt64BigEndian(plain.AsSpan(0, 8));
        since = BinaryPrimitives.ReadInt64BigEndian(plain.AsSpan(8, 8));
        position = BinaryPrimitives.ReadInt64BigEndian(plain.AsSpan(16, 8));
        best = BinaryPrimitives.ReadInt64BigEndian(plain.AsSpan(24, 8));
        var nowSeconds = now.ToUnixTimeSeconds();
        if (since < 0 || position < 0 || best < 0 ||
            nowSeconds - iat > (long)MaxAge.TotalSeconds || iat - nowSeconds > (long)MaxFutureSkew.TotalSeconds)
        {
            since = 0;
            position = 0;
            best = 0;
            return false;
        }

        return true;
    }

    private static byte[] AssociatedData(string tenant, string callerScope) =>
        Encoding.UTF8.GetBytes(
            $"{RouteId.Length}:{RouteId}|{tenant.Length}:{tenant}|{callerScope.Length}:{callerScope}");
}

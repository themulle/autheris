namespace Autheris.Application.Catalog.External;

using System;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Common;

/// <summary>
/// Binding and key codec of the relations cursor. The signed envelope is the existing external catalog cursor; this type only
/// ties it to tenant, caller scope, subject object, direction, filter and grouping, and encodes the keyset position.
/// </summary>
internal static class ExternalCatalogRelationCursor
{
    private const char Separator = '\u001f';

    public static string ComputeBinding(
        TableIdentifier subject,
        string direction,
        string? q,
        string? groupBy,
        TenantId tenantId,
        ClaimsPrincipal user)
    {
        ArgumentNullException.ThrowIfNull(user);
        var sb = new StringBuilder("ecr1");
        AppendField(sb, subject.ToString().ToLowerInvariant());
        AppendField(sb, direction);
        AppendField(sb, q?.Trim().ToLowerInvariant());
        AppendField(sb, groupBy?.Trim().ToLowerInvariant());
        AppendField(sb, tenantId.Value);
        AppendField(sb, ExternalCatalogCursor.ComputeCallerScopeHash(user));
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Base64Url.EncodeToString(digest.AsSpan(0, 16));
    }

    public static string EncodeKey(RelationSortKey key) =>
        Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            string.Join(Separator, key.Rank.ToString(CultureInfo.InvariantCulture), key.DisplayKey, key.TableId, key.RelationId)));

    public static bool TryDecodeKey(string? encoded, out RelationSortKey key)
    {
        key = default;
        if (string.IsNullOrEmpty(encoded))
        {
            return false;
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(Base64Url.DecodeFromChars(encoded));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return false;
        }

        var parts = text.Split(Separator);
        if (parts.Length != 4
            || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var rank)
            || rank is < 0 or > 1
            || !IsHex32(parts[2])
            || (parts[3].Length != 0 && !IsHex32(parts[3])))
        {
            return false;
        }

        key = new RelationSortKey(rank, parts[1], parts[2], parts[3]);
        return true;
    }

    private static bool IsHex32(string value)
    {
        if (value.Length != 32)
        {
            return false;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiHexDigitLower(c))
            {
                return false;
            }
        }

        return true;
    }

    private static void AppendField(StringBuilder sb, string? value)
    {
        var v = value ?? string.Empty;
        sb.Append('|').Append(v.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(v);
    }
}

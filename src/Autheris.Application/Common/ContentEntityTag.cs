namespace Autheris.Application.Common;

using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

/// <summary>
/// Strong entity tag of a resource without a version column: the SHA-256 over its stored fields (each length-prefixed, so field
/// boundaries cannot shift), as 32 lowercase hex characters. Timestamps the store may round are left out by the callers.
/// </summary>
public static class ContentEntityTag
{
    public static string Of(params string?[] fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var builder = new StringBuilder();
        foreach (var field in fields)
        {
            if (field is null)
            {
                builder.Append("-1:");
                continue;
            }

            builder.Append(field.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(field);
        }

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(builder.ToString()));
        return Convert.ToHexStringLower(hash.AsSpan(0, 16));
    }

    public static string Format(int value) => value.ToString(CultureInfo.InvariantCulture);

    public static string? Format(DateTimeOffset? value) =>
        value?.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
}

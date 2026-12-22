namespace Autheris.Modules.DataProducts.Documents;

using System;

/// <summary>Links in documents are stored for people to follow and are never fetched by the gateway. Only safe schemes are accepted.</summary>
internal static class LinkValidator
{
    public const int MaxLength = 2048;

    /// <summary>Accepts an absolute <c>https</c> link without user information, or <c>mailto</c> when <paramref name="allowMailto"/> is set.</summary>
    public static string Check(string value, string path, bool allowMailto = false)
    {
        if (value.Length is 0 or > MaxLength || HasControlOrSpace(value) || !Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            throw ReadContext.Reject(DocumentRejection.InvalidValue, path);
        }

        var ok = uri.Scheme switch
        {
            "https" => uri.UserInfo.Length == 0 && uri.Host.Length > 0,
            "mailto" => allowMailto && value.Length > "mailto:".Length && !value.Contains('/', StringComparison.Ordinal),
            _ => false,
        };

        return ok ? value : throw ReadContext.Reject(DocumentRejection.InvalidValue, path);
    }

    private static bool HasControlOrSpace(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c))
            {
                return true;
            }
        }

        return false;
    }
}

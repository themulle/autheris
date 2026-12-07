namespace Autheris.Application.Common;

using System.Security.Cryptography;
using System.Text;

/// <summary>Pure matcher for a parsed <c>If-Match</c> list against the current strong entity tag of a resource.</summary>
public static class EntityTagMatch
{
    /// <summary>The wildcard member of an <c>If-Match</c> list.</summary>
    public const string Any = "*";

    /// <summary>
    /// A null list means the caller sent no precondition and always matches. <c>*</c> matches when the resource exists.
    /// Otherwise the list matches when one entry equals the current tag (ordinal, case-sensitive, constant time).
    /// </summary>
    public static bool Matches(IReadOnlyList<string>? expected, string? currentHash)
    {
        if (expected is null)
        {
            return true;
        }

        if (currentHash is null)
        {
            return false;
        }

        var current = Encoding.UTF8.GetBytes(currentHash);
        var matched = false;
        for (var i = 0; i < expected.Count; i++)
        {
            var candidate = expected[i];
            if (string.Equals(candidate, Any, StringComparison.Ordinal))
            {
                matched = true;
                continue;
            }

            var bytes = Encoding.UTF8.GetBytes(candidate);
            if (bytes.Length == current.Length && CryptographicOperations.FixedTimeEquals(bytes, current))
            {
                matched = true;
            }
        }

        return matched;
    }
}

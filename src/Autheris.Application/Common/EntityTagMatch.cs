namespace Autheris.Application.Common;

using System.Security.Cryptography;
using System.Text;

/// <summary>Pure matcher for a parsed <c>If-Match</c> list against the current strong entity tag of a resource.</summary>
public static class EntityTagMatch
{
    /// <summary>The wildcard member of an <c>If-Match</c> list.</summary>
    public const string Any = "*";

    /// <summary>
    /// The member an <c>If-None-Match: *</c> precondition is parsed into: it matches only a resource that does not exist. The entity tag grammar
    /// never produces this value, so no client tag can collide with it.
    /// </summary>
    public const string Absent = "!absent";

    /// <summary>The precondition list of <c>If-None-Match: *</c> (create only).</summary>
    public static readonly IReadOnlyList<string> CreateOnly = [Absent];

    /// <summary>
    /// A null list means the caller sent no precondition and always matches. <see cref="Absent"/> matches when the resource does not exist,
    /// <c>*</c> when it exists. Otherwise the list matches when one entry equals the current tag (ordinal, case-sensitive, constant time).
    /// </summary>
    public static bool Matches(IReadOnlyList<string>? expected, string? currentHash)
    {
        if (expected is null)
        {
            return true;
        }

        var current = currentHash is null ? null : Encoding.UTF8.GetBytes(currentHash);
        var matched = false;
        for (var i = 0; i < expected.Count; i++)
        {
            var candidate = expected[i];
            if (string.Equals(candidate, Absent, StringComparison.Ordinal))
            {
                matched |= current is null;
                continue;
            }

            if (current is null)
            {
                continue;
            }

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

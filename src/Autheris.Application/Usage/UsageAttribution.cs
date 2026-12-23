namespace Autheris.Application.Usage;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Autheris.Domain.Common;

public static class UsageAttribution
{
    /// <summary>The width of the <c>table_id</c> and <c>data_source</c> columns of the usage tables.</summary>
    public const int MaxIdentifierLength = 128;

    private const int IdentifierDigestHexLength = 16;

    /// <summary>
    /// An identifier that fits the usage columns. A longer value keeps a readable prefix and ends in a separator and a digest of the
    /// whole value, so two different long identifiers never share a series and a flush never fails on the column width.
    /// </summary>
    public static string BoundIdentifier(string value)
    {
        if (value.Length <= MaxIdentifierLength)
        {
            return value;
        }

        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..IdentifierDigestHexLength].ToLowerInvariant();
        var prefixLength = MaxIdentifierLength - IdentifierDigestHexLength - 1;
        // do not split a surrogate pair
        if (char.IsHighSurrogate(value[prefixLength - 1]))
        {
            prefixLength--;
        }

        return string.Concat(value.AsSpan(0, prefixLength), "~", digest);
    }

    public const string NoneGroupSetId = "none";
    public const string UnassignedBillingGroup = "unassigned";

    /// <summary>The only supported key of <c>Gateway:UsageAccounting:BillingGroups</c>: the ordered billing group SIDs of the domain.</summary>
    public const string BillingGroupsKey = "*";
    public const int DefaultMaxGroupsPerUser = 256;

    public static readonly IReadOnlyList<string> DefaultExcludedGroupSidPrefixes =
    [
        "S-1-1-",
        "S-1-2-",
        "S-1-3-",
        "S-1-5-32-",
        "S-1-5-11",
        "S-1-5-2",
        "S-1-5-4",
        "S-1-5-15",
        "S-1-5-64-",
        "S-1-16-",
        "S-1-18-"
    ];

    public static string ComputeUserKey(Sid userSid, bool pseudonymizeUsers = false, byte[]? hmacKey = null)
    {
        if (!pseudonymizeUsers)
        {
            return userSid.Value;
        }

        if (hmacKey == null || hmacKey.Length == 0)
        {
            throw new InvalidOperationException("Pseudonymization HMAC key is required when PseudonymizeUsers is enabled.");
        }

        using var hmac = new HMACSHA256(hmacKey);
        byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(userSid.Value));
        string hex = Convert.ToHexString(hash).ToLowerInvariant();
        return "h:" + hex[..32];
    }

    public static IReadOnlyList<Sid> NormalizeAndFilterGroups(
        IEnumerable<Sid>? groupSids,
        IReadOnlyCollection<string>? excludedPrefixes = null,
        IReadOnlyCollection<string>? includedPrefixes = null)
    {
        if (groupSids == null)
        {
            return Array.Empty<Sid>();
        }

        var effectiveExcluded = excludedPrefixes ?? DefaultExcludedGroupSidPrefixes;
        var candidates = new HashSet<Sid>();

        foreach (var sid in groupSids)
        {
            if (string.IsNullOrEmpty(sid.Value))
            {
                continue;
            }

            bool isExcluded = false;
            foreach (var prefix in effectiveExcluded)
            {
                if (MatchesSidPrefix(sid.Value, prefix))
                {
                    isExcluded = true;
                    break;
                }
            }

            if (isExcluded)
            {
                continue;
            }

            if (includedPrefixes != null && includedPrefixes.Count > 0)
            {
                bool isIncluded = false;
                foreach (var prefix in includedPrefixes)
                {
                    if (MatchesSidPrefix(sid.Value, prefix))
                    {
                        isIncluded = true;
                        break;
                    }
                }

                if (!isIncluded)
                {
                    continue;
                }
            }

            candidates.Add(sid);
        }

        if (candidates.Count == 0)
        {
            return Array.Empty<Sid>();
        }

        return candidates.OrderBy(s => s.Value, StringComparer.Ordinal).ToList();
    }

    public static (string GroupSetId, IReadOnlyList<Sid> FilteredGroups) FilterAndComputeGroupSet(
        IEnumerable<Sid>? groupSids,
        IReadOnlyCollection<string>? excludedPrefixes = null,
        IReadOnlyCollection<string>? includedPrefixes = null,
        int maxGroupsPerUser = DefaultMaxGroupsPerUser,
        IReadOnlyCollection<Sid>? prioritizedGroups = null)
    {
        var sorted = NormalizeAndFilterGroups(groupSids, excludedPrefixes, includedPrefixes);
        return ComputeGroupSetFromNormalized(sorted, maxGroupsPerUser, prioritizedGroups);
    }

    internal static (string GroupSetId, IReadOnlyList<Sid> FilteredGroups) ComputeGroupSetFromNormalized(
        IReadOnlyList<Sid> sorted,
        int maxGroupsPerUser = DefaultMaxGroupsPerUser,
        IReadOnlyCollection<Sid>? prioritizedGroups = null)
    {
        if (sorted.Count == 0)
        {
            return (NoneGroupSetId, Array.Empty<Sid>());
        }

        IReadOnlyList<Sid> retained = sorted;
        if (sorted.Count > maxGroupsPerUser)
        {
            UsageDiagnostics.GroupsTruncatedCounter.Add(1);
            if (prioritizedGroups is { Count: > 0 })
            {
                var prioritized = new List<Sid>(Math.Min(maxGroupsPerUser, prioritizedGroups.Count));
                var others = new List<Sid>(maxGroupsPerUser);
                foreach (var sid in sorted)
                {
                    if (prioritizedGroups.Contains(sid))
                    {
                        if (prioritized.Count < maxGroupsPerUser)
                        {
                            prioritized.Add(sid);
                        }
                    }
                    else if (prioritized.Count + others.Count < maxGroupsPerUser)
                    {
                        others.Add(sid);
                    }
                }

                var remaining = maxGroupsPerUser - prioritized.Count;
                if (remaining > 0 && others.Count > remaining)
                {
                    others.RemoveRange(remaining, others.Count - remaining);
                }

                if (remaining > 0)
                {
                    prioritized.AddRange(others);
                }

                prioritized.Sort(static (a, b) => string.Compare(a.Value, b.Value, StringComparison.Ordinal));
                retained = prioritized;
            }
            else
            {
                retained = sorted.Take(maxGroupsPerUser).ToList();
            }
        }

        string payload = string.Join('\n', retained.Select(s => s.Value));
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
        string hex = Convert.ToHexString(hash).ToLowerInvariant();
        string groupSetId = hex[..32];

        return (groupSetId, retained);
    }

    public static string ResolveBillingGroup(
        IReadOnlyCollection<Sid>? userGroupSids,
        IReadOnlyDictionary<string, List<string>>? billingGroups)
    {
        if (billingGroups == null || billingGroups.Count == 0 || userGroupSids == null || userGroupSids.Count == 0)
        {
            return UnassignedBillingGroup;
        }

        if (!billingGroups.TryGetValue(BillingGroupsKey, out var configured) || configured == null || configured.Count == 0)
        {
            return UnassignedBillingGroup;
        }

        var userSidSet = new HashSet<Sid>(userGroupSids);

        foreach (var sid in configured)
        {
            if (!string.IsNullOrEmpty(sid) && userSidSet.Contains(new Sid(sid)))
            {
                return sid;
            }
        }

        return UnassignedBillingGroup;
    }

    public static UsageOutcome MapStatusCodeToOutcome(int statusCode, string? problemCode = null)
    {
        if (statusCode is >= 200 and < 400)
        {
            return UsageOutcome.Allow;
        }

        if (statusCode == 403)
        {
            return UsageOutcome.DenyAccess;
        }

        if (statusCode == 429)
        {
            if (string.Equals(problemCode, "USAGE_QUOTA_EXCEEDED", StringComparison.OrdinalIgnoreCase))
            {
                return UsageOutcome.DenyQuota;
            }

            return UsageOutcome.DenyRateLimit;
        }

        if (statusCode is >= 400 and < 500)
        {
            return UsageOutcome.DenyOther;
        }

        if (statusCode >= 500)
        {
            return UsageOutcome.Error;
        }

        return UsageOutcome.Allow;
    }

    private static bool MatchesSidPrefix(string sidValue, string prefix)
    {
        if (prefix.EndsWith('-', StringComparison.Ordinal))
        {
            return sidValue.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }

        return sidValue.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
               sidValue.StartsWith(prefix + "-", StringComparison.OrdinalIgnoreCase);
    }
}

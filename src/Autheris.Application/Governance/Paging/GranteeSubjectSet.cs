namespace Autheris.Application.Governance.Paging;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;

/// <summary>
/// The one subject set a "my grants" read uses on every channel: the caller's own SID followed by the identity-pipeline group SIDs,
/// sorted case-insensitively, deduplicated and capped at <see cref="ConsentPageQuery.MaxGranteeFilterCount"/>. Group SIDs never come
/// from a request parameter; the sort makes truncation repeatable across requests.
/// </summary>
public static class GranteeSubjectSet
{
    /// <param name="truncated">True when groups were dropped because the cap was reached.</param>
    public static IReadOnlyList<string> Build(Sid userSid, IEnumerable<Sid>? groupSids, out bool truncated)
    {
        truncated = false;
        var list = new List<string>(ConsentPageQuery.MaxGranteeFilterCount) { userSid.Value };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { userSid.Value };
        if (groupSids is null)
        {
            return list;
        }

        foreach (var group in groupSids
                     .Where(static g => !string.IsNullOrWhiteSpace(g.Value))
                     .OrderBy(static g => g.Value, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(static g => g.Value, StringComparer.Ordinal))
        {
            if (!seen.Add(group.Value))
            {
                continue;
            }

            if (list.Count >= ConsentPageQuery.MaxGranteeFilterCount)
            {
                truncated = true;
                break;
            }

            list.Add(group.Value);
        }

        return list;
    }
}

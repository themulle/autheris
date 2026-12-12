namespace Autheris.Application.Identity;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;

/// <summary>
/// Checks an authenticated principal against the subject locks written by deprovisioning. A lock row is keyed by the realm's
/// canonical user key, so the lookup derives that key with <see cref="RealmUserKeyResolver"/>, the resolver the identity pipeline
/// uses, and therefore sees the same value whatever claim mapping the authentication handler applied (literal object identifier and
/// subject claims, or their mapped claim types). The default key chain and the user SID, with and without the realm qualifier the
/// pipeline adds, are checked as well, so every key form an administrator may have locked matches.
/// </summary>
public static class SubjectLockLookup
{
    /// <summary>Returns the distinct, non-empty lock keys to check for <paramref name="principal"/>.</summary>
    public static IReadOnlyList<string> CandidateKeys(ClaimsPrincipal principal, IdentityRealm? realm, string realmId)
    {
        ArgumentNullException.ThrowIfNull(principal);

        var keys = new List<string>(4);
        Add(keys, RealmUserKeyResolver.Resolve(principal, realm));
        // The default key chain (object identifier, then subject, in literal and mapped spelling) for realms with a custom key claim.
        Add(keys, RealmUserKeyResolver.Resolve(principal, null));

        var sid = principal.GetUserSid()?.Value;
        Add(keys, sid);
        if (!string.IsNullOrWhiteSpace(sid) && !string.IsNullOrWhiteSpace(realmId))
        {
            var prefix = realmId + "|";
            var trimmed = sid.Trim();
            if (trimmed.Length > prefix.Length && trimmed.StartsWith(prefix, StringComparison.Ordinal))
            {
                Add(keys, trimmed[prefix.Length..]);
            }
        }

        return keys;
    }

    /// <summary>
    /// Returns true when any of <paramref name="candidateKeys"/> (from <see cref="CandidateKeys"/>) is locked in
    /// <paramref name="tenantId"/> and <paramref name="realmId"/>. Store failures propagate so that callers fail closed.
    /// </summary>
    public static async Task<bool> IsLockedAsync(
        IIdentityStoreRepository store,
        TenantId tenantId,
        string realmId,
        IReadOnlyList<string> candidateKeys,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(candidateKeys);
        foreach (var key in candidateKeys)
        {
            if (await store.IsSubjectLockedAsync(tenantId, realmId, key, ct).ConfigureAwait(false))
            {
                return true;
            }
        }

        return false;
    }

    private static void Add(List<string> keys, string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return;
        }

        var trimmed = value.Trim();
        if (!keys.Contains(trimmed))
        {
            keys.Add(trimmed);
        }
    }
}

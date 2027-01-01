namespace Autheris.Application.Streaming.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Events.Services;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

/// <summary>
/// The creator of a change subscription as the identity store knows him now: his groups and roles, or the reason why nothing is delivered for him.
/// The verdict is kept for <see cref="CdcWebhooksOptions.CreatorGroupCacheSeconds"/>.
/// </summary>
internal sealed class CdcCreatorIdentityResolver(TimeProvider time, ILogger logger)
{
    /// <summary>Drop reasons that a later attempt can overcome: a store or a role provider did not answer.</summary>
    public static bool IsTemporary(string? dropReason) => dropReason is "identity_store_unavailable" or "groups_unresolved" or "roles_unresolved";

    private const int MaxCachedCreatorVerdicts = 4096;

    private readonly ConcurrentDictionary<string, IdentityVerdictCacheEntry> _identityVerdictCache = new(StringComparer.Ordinal);

    private sealed record IdentityVerdictCacheEntry(DateTimeOffset ExpiresAt, IReadOnlyList<string> Groups, IReadOnlyList<string> Roles);

    public async ValueTask<(ClaimsPrincipal? Principal, string? DropReason)> ResolveAsync(
        CloudEventWebhookSubscription subscription,
        IServiceProvider serviceProvider,
        CdcWebhooksOptions options,
        ClaimsPrincipal snapshotPrincipal,
        CancellationToken ct)
    {
        var identityStore = serviceProvider.GetService<Autheris.Domain.Interfaces.IIdentityStoreRepository>();
        if (identityStore == null || string.IsNullOrWhiteSpace(subscription.CreatedBySid))
        {
            return (snapshotPrincipal, null);
        }

        var ttlSeconds = Math.Max(0, options.CreatorGroupCacheSeconds);
        var now = time.GetUtcNow();
        var cacheKey = subscription.CreatedBySid;
        if (ttlSeconds > 0 && _identityVerdictCache.TryGetValue(cacheKey, out var cached) && cached.ExpiresAt > now)
        {
            return (CdcSubscriptionPrincipal.BuildPrincipal(subscription, cached.Groups, cached.Roles, time, options), null);
        }

        var realmRegistry = serviceProvider.GetService<Autheris.Application.Identity.IIdentityRealmRegistry>();
        var roleResolver = serviceProvider.GetService<Autheris.Application.Identity.IRoleResolver>();
        var realmsById = new Dictionary<string, Autheris.Domain.Identity.IdentityRealm>(StringComparer.OrdinalIgnoreCase);
        var candidateRealms = new List<string> { "default" };
        if (realmRegistry != null)
        {
            foreach (var r in realmRegistry.GetAllRealms())
            {
                realmsById.TryAdd(r.RealmId, r);
                candidateRealms.Add(r.RealmId);
            }
        }

        Autheris.Domain.Identity.ScimUser? activeUser = null;
        string? activeRealm = null;

        try
        {
            foreach (var realm in candidateRealms.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (await identityStore.IsSubjectLockedAsync(realm, subscription.CreatedBySid, ct).ConfigureAwait(false))
                {
                    return (null, "subject_locked");
                }

                var user = await identityStore.GetUserAsync(realm, subscription.CreatedBySid, ct).ConfigureAwait(false)
                    ?? await identityStore.GetUserByObjectSidAsync(realm, subscription.CreatedBySid, ct).ConfigureAwait(false);
                if (user != null)
                {
                    if (!string.IsNullOrWhiteSpace(user.Id) &&
                        !string.Equals(user.Id, subscription.CreatedBySid, StringComparison.Ordinal) &&
                        await identityStore.IsSubjectLockedAsync(realm, user.Id, ct).ConfigureAwait(false))
                    {
                        return (null, "subject_locked");
                    }

                    if (!user.Active)
                    {
                        return (null, "subject_inactive");
                    }

                    if (activeUser is null)
                    {
                        activeUser = user;
                        activeRealm = realm;
                    }
                }
            }

            if (activeUser is null || activeRealm is null)
            {
                return (null, "subject_unknown");
            }

            var userKey = string.IsNullOrWhiteSpace(activeUser.UserKey) ? subscription.CreatedBySid : activeUser.UserKey;
            realmsById.TryGetValue(activeRealm, out var activeRealmObj);
            var liveGroups = await ResolveCreatorGroupsAsync(
                activeRealm, activeRealmObj, userKey, identityStore, ct).ConfigureAwait(false);
            if (liveGroups is null)
            {
                return (null, "groups_unresolved");
            }

            IReadOnlyList<string> liveRoles;
            if (roleResolver is not null && activeRealmObj is not null)
            {
                var resolvedIdentity = new Autheris.Domain.Identity.ResolvedIdentity(
                    userKey,
                    activeUser.ResolvedUserPrincipalName,
                    activeUser.DisplayName,
                    activeUser.Email,
                    activeRealm,
                    []);

                var roleResolution = await roleResolver.ResolveAsync(resolvedIdentity, activeRealmObj, ct).ConfigureAwait(false);

                if (roleResolution is null || roleResolution.IsDegraded)
                {
                    return (null, "roles_unresolved");
                }

                liveRoles = roleResolution.Roles.Where(static r => !string.IsNullOrWhiteSpace(r)).ToArray();
            }
            else
            {
                // Live identity resolution never preserves frozen snapshot roles. Without a role resolver, or when the creator's
                // realm is not a configured realm (no provider can contribute roles), the delivery principal gets no roles
                // (least privilege) instead of the delivery being dropped.
                liveRoles = Array.Empty<string>();
            }

            if (ttlSeconds > 0)
            {
                CacheCreatorVerdict(cacheKey, now, ttlSeconds, liveGroups, liveRoles);
            }

            return (CdcSubscriptionPrincipal.BuildPrincipal(subscription, liveGroups, liveRoles, time, options), null);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            logger.LogWarning(
                ex,
                "CDC creator live identity lookup failed; dropping event fail-closed ({ErrorType}).",
                ex.GetType().Name);
            return (null, "identity_store_unavailable");
        }
    }

    private void CacheCreatorVerdict(
        string cacheKey,
        DateTimeOffset now,
        int ttlSeconds,
        IReadOnlyList<string> liveGroups,
        IReadOnlyList<string> liveRoles)
    {
        if (_identityVerdictCache.Count >= MaxCachedCreatorVerdicts)
        {
            foreach (var (k, v) in _identityVerdictCache)
            {
                if (v.ExpiresAt <= now)
                {
                    _identityVerdictCache.TryRemove(k, out _);
                }
            }

            if (_identityVerdictCache.Count >= MaxCachedCreatorVerdicts)
            {
                _identityVerdictCache.Clear();
            }
        }

        _identityVerdictCache[cacheKey] = new IdentityVerdictCacheEntry(now.AddSeconds(ttlSeconds), liveGroups, liveRoles);
    }

    private static async ValueTask<IReadOnlyList<string>?> ResolveCreatorGroupsAsync(
        string realmId,
        Autheris.Domain.Identity.IdentityRealm? realm,
        string userKey,
        Autheris.Domain.Interfaces.IIdentityStoreRepository identityStore,
        CancellationToken ct)
    {
        var effective = await identityStore.GetEffectiveGroupSidsForUserAsync(
            realmId, userKey, maxDepth: 16, ct: ct).ConfigureAwait(false);
        if (effective is null)
        {
            // Unimplemented test fake: never fall back to frozen snapshot groups.
            return Array.Empty<string>();
        }

        if (effective.MaxDepthExceeded || effective.HasNonCanonicalSid ||
            !TryProjectCreatorGroups(effective, realm, realmId, out var projected))
        {
            return null;
        }

        return projected.ToArray();
    }

    private static bool TryProjectCreatorGroups(
        Autheris.Domain.Interfaces.EffectiveScimGroupsResult effective,
        Autheris.Domain.Identity.IdentityRealm? realm,
        string realmId,
        out HashSet<string> result)
    {
        result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (realm is not null)
        {
            if (SidFormat.UsesWorkforceAdSids(realm.Kind))
            {
                foreach (var rawSid in effective.GroupObjectSids)
                {
                    if (!SidFormat.IsGroupSid(rawSid)
                        || (SidFormat.IsEntraCloudSid(rawSid) && !SidFormat.HasTenantBoundEntraIssuers(realm))
                        || (SidFormat.IsRealmGroupKey(rawSid) && !SidFormat.MatchesRealmGroupKey(rawSid, realm.Id)))
                    {
                        return false;
                    }

                    result.Add(rawSid);
                }

                return true;
            }

            foreach (var rawSid in effective.GroupObjectSids)
            {
                if (SidFormat.IsCanonical(rawSid) || !SidFormat.MatchesRealmGroupKey(rawSid, realm.Id))
                {
                    return false;
                }

                result.Add(rawSid);
            }

            if (effective.GroupIds is not null)
            {
                foreach (var groupId in effective.GroupIds)
                {
                    if (string.IsNullOrWhiteSpace(groupId))
                    {
                        return false;
                    }

                    result.Add(SidFormat.FormatRealmGroupKey(realm.Id, groupId));
                }
            }

            return true;
        }

        foreach (var raw in effective.GroupObjectSids)
        {
            if (!SidFormat.IsValidGroupIdentifierForRealm(raw, null, realmId))
            {
                return false;
            }

            result.Add(raw);
        }

        if (effective.GroupIds is not null)
        {
            foreach (var groupId in effective.GroupIds)
            {
                if (!SidFormat.TryFormatRealmGroupKey(realmId, groupId, out var qualified))
                {
                    return false;
                }

                result.Add(qualified);
            }
        }

        return true;
    }
}

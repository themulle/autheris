namespace Autheris.Application.Identity.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Identity.Caching;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

public interface IIdentityDeprovisioningService
{
    Task DeprovisionAndLockSubjectAsync(
        string realmId,
        string userKey,
        string reason,
        string source,
        CancellationToken ct = default);

    Task DeprovisionAsync(
        string realmId,
        string userKey,
        string reason,
        Sid initiatorSid,
        CancellationToken ct = default) =>
        DeprovisionAndLockSubjectAsync(realmId, userKey, reason, initiatorSid.Value, ct);
}

public sealed class IdentityDeprovisioningService : IIdentityDeprovisioningService
{
    private readonly IIdentityStoreRepository _storeRepository;
    private readonly ITokenRevocationService? _tokenRevocationService;
    private readonly IRedisLockPubSubChannel? _pubSubChannel;
    private readonly IRoleResolverCache? _roleResolverCache;
    private readonly IAuditWriter? _auditWriter;
    private readonly Autheris.Application.Events.Interfaces.ICloudEventSubscriptionStore? _subscriptionStore;
    private readonly IGovernanceChangeNotifier? _governanceChangeNotifier;
    private readonly IGrantRevocationService _grantRevocationService;
    private readonly ILogger<IdentityDeprovisioningService>? _logger;
    private readonly TimeProvider _timeProvider;
    private readonly Autheris.Application.Governance.Ownership.DeputyRelationService? _deputyRelations;

    public IdentityDeprovisioningService(
        IIdentityStoreRepository storeRepository,
        IGrantRevocationService grantRevocationService,
        ITokenRevocationService? tokenRevocationService = null,
        IRedisLockPubSubChannel? pubSubChannel = null,
        IRoleResolverCache? roleResolverCache = null,
        IAuditWriter? auditWriter = null,
        Autheris.Application.Events.Interfaces.ICloudEventSubscriptionStore? subscriptionStore = null,
        IGovernanceChangeNotifier? governanceChangeNotifier = null,
        TimeProvider? timeProvider = null,
        ILogger<IdentityDeprovisioningService>? logger = null,
        Autheris.Application.Governance.Ownership.DeputyRelationService? deputyRelations = null)
    {
        _storeRepository = storeRepository ?? throw new ArgumentNullException(nameof(storeRepository));
        _tokenRevocationService = tokenRevocationService;
        _pubSubChannel = pubSubChannel;
        _roleResolverCache = roleResolverCache;
        _auditWriter = auditWriter;
        _subscriptionStore = subscriptionStore;
        _governanceChangeNotifier = governanceChangeNotifier;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _grantRevocationService = grantRevocationService ?? throw new ArgumentNullException(nameof(grantRevocationService));
        _logger = logger;
        _deputyRelations = deputyRelations;
    }

    /// <summary>Deprovisions and locks the subject and revokes its tokens.</summary>
    public Task DeprovisionAndLockSubjectAsync(
        string realmId,
        string userKey,
        string reason,
        string source,
        CancellationToken ct = default) =>
        DeprovisionCoreAsync(realmId, userKey, reason, source, ct);

    private async Task DeprovisionCoreAsync(
        string realmId,
        string userKey,
        string reason,
        string source,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(realmId);
        ArgumentException.ThrowIfNullOrWhiteSpace(userKey);

        var now = _timeProvider.GetUtcNow();

        // 1. Add lock entry
        var lockEntry = new ScimLock(realmId, userKey, reason, source, now);
        await _storeRepository.AddLockAsync(lockEntry, ct).ConfigureAwait(false);

        // Load correlated user attributes before deactivation/deletion so all identity forms can be revoked.
        var user = await _storeRepository.GetUserAsync(realmId, userKey, ct).ConfigureAwait(false);

        // Bare identifiers are revoked only when no other realm holds them; the realm-qualified forms always belong to this realm.
        var ownBare = await OwnBareIdentifiersAsync(realmId, userKey, user, ct).ConfigureAwait(false);

        // 2. Deactivate user in store
        await _storeRepository.DeactivateUserAsync(realmId, userKey, ct).ConfigureAwait(false);

        // 3. Invalidate tokens
        if (_tokenRevocationService != null)
        {
            foreach (var key in RevocationKeys(realmId, userKey, user, ownBare))
            {
                await _tokenRevocationService.RevokeAsync(key, now.AddDays(7), ct).ConfigureAwait(false);
            }
        }

        // 4. Broadcast over Redis pub/sub
        if (_pubSubChannel != null)
        {
            var msg = new LockPubSubMessage(realmId, userKey, reason, now);
            await _pubSubChannel.PublishLockAsync(msg, ct).ConfigureAwait(false);
        }

        // 5. Invalidate role cache and broadcast identity change
        _roleResolverCache?.Invalidate(realmId, userKey);
        if (_governanceChangeNotifier != null)
        {
            await _governanceChangeNotifier.NotifyAsync(
                GovernanceChangeEvent.ForIdentity(realmId, now, subjectKey: userKey),
                ct).ConfigureAwait(false);
        }

        // 5b. GHSA-wvwx-q6jg-44wv: webhook subscription cleanup
        if (_subscriptionStore != null)
        {
            try
            {
                var subs = await _subscriptionStore.ListSubscriptionsAsync(ct).ConfigureAwait(false);
                foreach (var sub in subs)
                {
                    if (string.Equals(sub.CreatedBySid, userKey, StringComparison.OrdinalIgnoreCase))
                    {
                        await _subscriptionStore.RemoveSubscriptionAsync(sub.Id, ct).ConfigureAwait(false);
                    }
                }
            }
            catch
            {
                // Non-fatal if subscription store is unavailable
            }
        }

        // 6. Emit Tier-A WORM audit event
        if (_auditWriter != null)
        {
            var details = JsonSerializer.Serialize(new
            {
                realm_id = realmId,
                user_key = userKey,
                reason = reason,
                source = source,
                locked_at = now
            });

            var entry = new AuditLogEntry
            {
                EventType = "SECURITY_DEPROVISION_LOCKED",
                ActorSid = new Sid(source),
                TargetTable = "IDENTITY_USERS",
                Decision = "ALLOW",
                DetailsJson = details
            };

            await _auditWriter.RecordRequiredAsync(entry, ct).ConfigureAwait(false);
        }

        // 7. Revoke every data, unmask and catalog grant and withdraw pending requests. The lock and deactivation above stay
        // in force; an incomplete run fails the call so the deprovisioning is retried idempotently.
        var revocation = new GrantRevocationResult(0, 0, 0, 0, false);
        foreach (var form in SubjectForms(realmId, userKey, user, ownBare))
        {
            // Issue #1126: deprovisioning ends every deputy relation in which the user is the deputy or the principal (audited per
            // relation; a failure fails the call so the deprovisioning is retried idempotently).
            if (_deputyRelations is not null)
            {
                await _deputyRelations.EndAllForSubjectAsync(form, reason, ct).ConfigureAwait(false);
            }

            var partial = await _grantRevocationService.RevokeAllForSubjectAsync(form, reason, ct).ConfigureAwait(false);
            revocation = new GrantRevocationResult(
                revocation.GrantsRevoked + partial.GrantsRevoked,
                revocation.CatalogGrantsRevoked + partial.CatalogGrantsRevoked,
                revocation.RequestsWithdrawn + partial.RequestsWithdrawn,
                revocation.Failed + partial.Failed,
                revocation.Truncated || partial.Truncated);
        }

        if (!revocation.Complete)
        {
            throw new GrantRevocationIncompleteException(revocation);
        }
    }

    /// <summary>
    /// The bare identifiers of the user (key, object SID, Entra object id, external id) that no other realm holds. An identifier that
    /// contains the realm separator is never bare: it could name an identity of another realm.
    /// </summary>
    private async Task<HashSet<string>> OwnBareIdentifiersAsync(string realmId, string userKey, ScimUser? user, CancellationToken ct)
    {
        var own = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var candidate in new[] { userKey, user?.ObjectSid, user?.EntraObjectId, user?.ExternalId })
        {
            var trimmed = candidate?.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.Contains('|', StringComparison.Ordinal) || own.Contains(trimmed))
            {
                continue;
            }

            if (await _storeRepository.UserKeyExistsInOtherRealmAsync(realmId, trimmed, ct).ConfigureAwait(false))
            {
                _logger?.LogWarning(
                    "A bare subject form of a deprovisioned user is held by another realm; only the realm-qualified grants of realm {Realm} are revoked for it.",
                    LogSanitizer.Sanitize(realmId));
                continue;
            }

            own.Add(trimmed);
        }

        return own;
    }

    /// <summary>Revocation keys: the realm-qualified forms and the bare identifiers this realm owns.</summary>
    private static List<string> RevocationKeys(string realmId, string userKey, ScimUser? user, HashSet<string> ownBare)
    {
        var subjects = new List<string>(8);
        foreach (var form in Forms(realmId, userKey, user, ownBare))
        {
            if (!subjects.Contains(form, StringComparer.OrdinalIgnoreCase))
            {
                subjects.Add(form);
            }
        }

        return subjects;
    }

    private static Sid[] SubjectForms(string realmId, string userKey, ScimUser? user, HashSet<string> ownBare) =>
        Forms(realmId, userKey, user, ownBare).Distinct(StringComparer.Ordinal).Select(f => new Sid(f)).ToArray();

    private static IEnumerable<string> Forms(string realmId, string userKey, ScimUser? user, HashSet<string> ownBare)
    {
        var key = userKey.Trim();
        if (ownBare.Contains(key))
        {
            yield return key;
        }

        yield return $"{realmId}|{key}";

        if (user is null)
        {
            yield break;
        }

        if (user.ObjectSid?.Trim() is { Length: > 0 } sid && ownBare.Contains(sid))
        {
            yield return sid;
        }

        if (user.EntraObjectId?.Trim() is { Length: > 0 } oid && !oid.Contains('|', StringComparison.Ordinal))
        {
            if (ownBare.Contains(oid))
            {
                yield return oid;
            }

            yield return $"{realmId}|{oid}";
        }

        if (user.ExternalId?.Trim() is { Length: > 0 } external && ownBare.Contains(external))
        {
            yield return external;
        }
    }
}

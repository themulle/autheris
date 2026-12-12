namespace Autheris.Application.Identity.Services;

using System;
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
        TenantId tenantId,
        string realmId,
        string userKey,
        string reason,
        string source,
        CancellationToken ct = default);

    Task DeprovisionAsync(
        TenantId tenantId,
        string realmId,
        string userKey,
        string reason,
        Sid initiatorSid,
        CancellationToken ct = default) =>
        DeprovisionAndLockSubjectAsync(tenantId, realmId, userKey, reason, initiatorSid.Value, ct);

    /// <summary>
    /// Administrative deprovisioning. The token revocation is bound to <paramref name="tenantId"/> unless
    /// <paramref name="initiatorIsClusterAdmin"/> is set: only a canonical ClusterAdmin revokes a subject's tokens in every tenant,
    /// the same rule the token revocation endpoint applies.
    /// </summary>
    Task DeprovisionAsync(
        TenantId tenantId,
        string realmId,
        string userKey,
        string reason,
        Sid initiatorSid,
        bool initiatorIsClusterAdmin,
        CancellationToken ct = default) =>
        DeprovisionAndLockSubjectAsync(tenantId, realmId, userKey, reason, initiatorSid.Value, ct);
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

    /// <summary>
    /// Deprovisions and locks the subject. Its tokens are revoked for <paramref name="tenantId"/> only (tenant-scoped revocation
    /// keys), so a tenant administrator or a tenant SCIM client never affects tokens of another tenant or of a canonical ClusterAdmin.
    /// </summary>
    public Task DeprovisionAndLockSubjectAsync(
        TenantId tenantId,
        string realmId,
        string userKey,
        string reason,
        string source,
        CancellationToken ct = default) =>
        DeprovisionCoreAsync(tenantId, realmId, userKey, reason, source, revokeGlobally: false, ct);

    public Task DeprovisionAsync(
        TenantId tenantId,
        string realmId,
        string userKey,
        string reason,
        Sid initiatorSid,
        bool initiatorIsClusterAdmin,
        CancellationToken ct = default) =>
        DeprovisionCoreAsync(tenantId, realmId, userKey, reason, initiatorSid.Value, revokeGlobally: initiatorIsClusterAdmin, ct);

    private async Task DeprovisionCoreAsync(
        TenantId tenantId,
        string realmId,
        string userKey,
        string reason,
        string source,
        bool revokeGlobally,
        CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(realmId);
        ArgumentException.ThrowIfNullOrWhiteSpace(userKey);

        var now = _timeProvider.GetUtcNow();

        // 1. Add lock entry
        var lockEntry = new ScimLock(tenantId, realmId, userKey, reason, source, now);
        await _storeRepository.AddLockAsync(lockEntry, ct).ConfigureAwait(false);

        // Load correlated user attributes before deactivation/deletion so all identity forms can be revoked.
        var user = await _storeRepository.GetUserAsync(tenantId, realmId, userKey, ct).ConfigureAwait(false);

        // 2. Deactivate user in store
        await _storeRepository.DeactivateUserAsync(tenantId, realmId, userKey, ct).ConfigureAwait(false);

        // 3. Invalidate tokens
        if (_tokenRevocationService != null)
        {
            foreach (var key in RevocationKeys(tenantId, realmId, userKey, user, revokeGlobally))
            {
                await _tokenRevocationService.RevokeAsync(key, now.AddDays(7), ct).ConfigureAwait(false);
            }
        }

        // 4. Broadcast over Redis pub/sub
        if (_pubSubChannel != null)
        {
            var msg = new LockPubSubMessage(tenantId.Value, realmId, userKey, reason, now);
            await _pubSubChannel.PublishLockAsync(msg, ct).ConfigureAwait(false);
        }

        // 5. Invalidate role cache and broadcast identity change
        _roleResolverCache?.Invalidate(realmId, userKey);
        if (_governanceChangeNotifier != null)
        {
            await _governanceChangeNotifier.NotifyAsync(
                GovernanceChangeEvent.ForIdentity(tenantId.Value, realmId, now, subjectKey: userKey),
                ct).ConfigureAwait(false);
        }

        // 5b. GHSA-wvwx-q6jg-44wv: webhook subscription cleanup
        if (_subscriptionStore != null)
        {
            try
            {
                var subs = await _subscriptionStore.ListSubscriptionsAsync(tenantId.Value, ct).ConfigureAwait(false);
                foreach (var sub in subs)
                {
                    if (string.Equals(sub.CreatedBySid, userKey, StringComparison.OrdinalIgnoreCase))
                    {
                        await _subscriptionStore.RemoveSubscriptionAsync(tenantId.Value, sub.Id, ct).ConfigureAwait(false);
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
                TenantId = tenantId,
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
        foreach (var form in await SubjectFormsAsync(tenantId, realmId, userKey, user, ct).ConfigureAwait(false))
        {
            // Issue #1126: deprovisioning ends every deputy relation in which the user is the deputy or the principal (audited per
            // relation; a failure fails the call so the deprovisioning is retried idempotently).
            if (_deputyRelations is not null)
            {
                await _deputyRelations.EndAllForSubjectAsync(tenantId, form, reason, ct).ConfigureAwait(false);
            }

            var partial = await _grantRevocationService.RevokeAllForSubjectAsync(tenantId, form, reason, ct).ConfigureAwait(false);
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
    /// Revocation keys for the bare user key, the realm-qualified form the identity pipeline stamps as the user SID, and the
    /// correlated object identifiers of the loaded SCIM user. Unless a canonical ClusterAdmin initiated the deprovisioning, every
    /// key is tenant-scoped, so it matches only tokens of <paramref name="tenantId"/> and never a canonical ClusterAdmin.
    /// </summary>
    private static List<string> RevocationKeys(TenantId tenantId, string realmId, string userKey, ScimUser? user, bool revokeGlobally)
    {
        var subjects = new List<string>(4);
        void Add(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return;
            }

            var trimmed = value.Trim();
            if (!subjects.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
            {
                subjects.Add(trimmed);
            }
        }

        Add(userKey);
        Add($"{realmId}|{userKey.Trim()}");
        if (user is not null)
        {
            Add(user.ObjectSid);
            Add(user.EntraObjectId);
        }

        if (revokeGlobally)
        {
            return subjects;
        }

        var scoped = new List<string>(subjects.Count);
        foreach (var subject in subjects)
        {
            scoped.Add(TokenRevocationKeys.TenantScoped(tenantId, subject));
        }

        return scoped;
    }

    /// <summary>
    /// The realm-qualified subject form always belongs to this realm. The bare form is revoked only when no other realm of the
    /// tenant holds the same user key, so a deprovisioning never revokes the grants of an unrelated user of another realm.
    /// Correlated identifiers from the loaded SCIM user are included and deduplicated.
    /// </summary>
    private async Task<Sid[]> SubjectFormsAsync(
        TenantId tenantId,
        string realmId,
        string userKey,
        ScimUser? user,
        CancellationToken ct)
    {
        var qualified = new Sid($"{realmId}|{userKey}");
        var bareAmbiguous = await _storeRepository.UserKeyExistsInOtherRealmAsync(tenantId, realmId, userKey, ct).ConfigureAwait(false);
        if (bareAmbiguous)
        {
            _logger?.LogWarning(
                "Bare subject form of a deprovisioned user key is ambiguous across realms of tenant {Tenant}; only the realm-qualified grants of realm {Realm} are revoked.",
                LogSanitizer.Sanitize(tenantId.Value), LogSanitizer.Sanitize(realmId));
        }

        var forms = new List<Sid>();
        var seen = new HashSet<Sid>();
        void AddIfDistinct(string? candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate))
            {
                return;
            }

            var sid = new Sid(candidate.Trim());
            if (seen.Add(sid))
            {
                forms.Add(sid);
            }
        }

        if (!bareAmbiguous)
        {
            AddIfDistinct(userKey);
        }

        if (seen.Add(qualified))
        {
            forms.Add(qualified);
        }

        if (user is not null)
        {
            AddIfDistinct(user.ObjectSid);

            if (!string.IsNullOrWhiteSpace(user.EntraObjectId))
            {
                var entraObjectId = user.EntraObjectId.Trim();
                AddIfDistinct($"{realmId}|{entraObjectId}");
                if (!bareAmbiguous || !string.Equals(entraObjectId, userKey, StringComparison.OrdinalIgnoreCase))
                {
                    AddIfDistinct(entraObjectId);
                }
            }

            if (!string.IsNullOrWhiteSpace(user.ExternalId))
            {
                var externalId = user.ExternalId.Trim();
                if (!bareAmbiguous || !string.Equals(externalId, userKey, StringComparison.OrdinalIgnoreCase))
                {
                    AddIfDistinct(externalId);
                }
            }
        }

        return forms.ToArray();
    }
}

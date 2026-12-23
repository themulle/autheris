namespace Autheris.Application.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// The one implementation that keeps explicit, auditable owner grant records equal to the stored container owner of an object
/// (a table of a governance domain or a data product). Every sync converges the object to the stored owner: it revokes the owner grants of
/// every other group and, for the owner, creates the grant that is missing. A grant that was revoked on purpose is not created again by a
/// repair; an ownership change always creates it.
/// </summary>
public sealed class OwnerGrantSynchronizer(
    IConsentRepository consents,
    ITableMetadataRepository? tables = null,
    IGrantPolicy? grantPolicy = null,
    TimeProvider? timeProvider = null)
{
    public const string OwnershipChangedReason = "OWNER_GRANT_SUPERSEDED";
    public const string OwnershipRemovedReason = "OWNERSHIP_REMOVED";
    public const string DomainDeletedReason = "DOMAIN_DELETED";
    public const string ProductRetiredReason = "PRODUCT_RETIRED";

    /// <summary>Upper bound of consent pages scanned per reconcile; exhausting it fails closed.</summary>
    public const int MaxReconcilePages = 20;

    /// <summary>Open-ended UTC upper bound compatible with PostgreSQL and SQL Server.</summary>
    public static readonly DateTimeOffset OwnerGrantValidTo = new(9999, 12, 31, 23, 59, 59, TimeSpan.Zero);

    private readonly IConsentRepository _consents = consents ?? throw new ArgumentNullException(nameof(consents));
    private readonly ITableMetadataRepository? _tables = tables;
    private readonly IGrantPolicy _grantPolicy = grantPolicy ?? new GrantPolicy();
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public static bool SameOwner(Sid? left, Sid? right)
    {
        if (left is null && right is null)
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        return string.Equals(left.Value.Value, right.Value.Value, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Converges the owner grants of a data product (view or stored procedure) to <paramref name="newOwner"/> after a creation, owner group
    /// change or retirement. <paramref name="previousOwner"/> is informational: every other owner grant of the object is revoked.
    /// </summary>
    public async Task SyncProductOwnerChangeAsync(
        DataProduct product,
        Sid? previousOwner,
        Sid? newOwner,
        Sid actor,
        string? revokeReason = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        var objectId = ProductSource.ObjectOf(product.Schema, product.Name);
        var tableGuid = Guid.Empty;
        if (newOwner is not null && _tables is not null)
        {
            var meta = await _tables.GetTableMetadataAsync(objectId, ct).ConfigureAwait(false);
            if (meta is not null)
            {
                tableGuid = meta.Table.Id;
            }
        }

        await ConvergeObjectAsync(
            tableGuid,
            objectId,
            newOwner,
            actor,
            BuildProductGrantDescription(product.Schema, product.Name),
            revokeReason ?? (newOwner is null ? OwnershipRemovedReason : OwnershipChangedReason),
            OwnerGrantCreation.Always,
            progress: null,
            ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Converges one object to <paramref name="owner"/> (null: no owner): revokes every active owner grant of another group and creates the
    /// owner's grant when it is missing. Failures and an exhausted scan budget propagate.
    /// </summary>
    /// <returns>The number of grants revoked or created.</returns>
    public async Task<int> ConvergeObjectAsync(
        Guid tableId,
        TableIdentifier tableIdentifier,
        Sid? owner,
        Sid actor,
        string description,
        string revokeReason,
        OwnerGrantCreation creation,
        OwnerGrantReconcileProgress? progress,
        CancellationToken ct)
    {
        var changed = await RevokeStaleOwnerGrantsAsync(tableIdentifier, owner, actor, revokeReason, progress, ct).ConfigureAwait(false);
        if (owner is not { } targetOwner)
        {
            return changed;
        }

        var now = _time.GetUtcNow().ToUniversalTime();
        var policyDecision = _grantPolicy.Evaluate(new GrantRequest(
            GranteeType: GranteeType.Group,
            GranteeRef: targetOwner.Value,
            Kind: GrantKind.Owner,
            ValidTo: null,
            Now: now,
            Effect: ConsentEffect.Allow));
        GrantPolicyViolationException.ThrowIfDenied(policyDecision);

        var existing = await _consents.GetActiveConsentsForSubjectsAsync(
            [targetOwner], tableIdentifier, now, ct).ConfigureAwait(false) ?? [];
        if (existing.Any(g => IsActiveOwnerGrantFor(g, targetOwner)))
        {
            return changed;
        }

        if (creation == OwnerGrantCreation.UnlessRevokedOnPurpose
            && await WasRevokedOnPurposeAsync(tableIdentifier, targetOwner, ct).ConfigureAwait(false))
        {
            return changed;
        }

        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TableId = tableId,
            TableIdentifier = tableIdentifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.Group,
            GranteeSid = targetOwner,
            CreatedBySid = actor,
            ValidFrom = now,
            ValidTo = OwnerGrantValidTo,
            GrantSource = ConsentGrantSource.Owner,
            GrantKind = PermissionGrantKind.Data,
            ColumnSetMode = ColumnSetMode.Explicit,
            ColumnRules = [],
            Description = description
        };

        await _consents.CreateConsentAsync(consent, ct).ConfigureAwait(false);
        return changed + 1;
    }

    /// <summary>True when an owner grant of <paramref name="owner"/> on the object was revoked for a reason other than an ownership change.</summary>
    private async Task<bool> WasRevokedOnPurposeAsync(TableIdentifier objectId, Sid owner, CancellationToken ct)
    {
        Guid? after = null;
        for (var pageNo = 0; pageNo < MaxReconcilePages; pageNo++)
        {
            var page = await _consents.GetConsentPageAsync(
                new ConsentPageQuery(
                    Table: objectId,
                    GranteeType: GranteeType.Group,
                    Grantee: owner.Value,
                    IncludeInactive: true,
                    AfterId: after,
                    PageSize: ConsentPageQuery.MaxPageSize,
                    GrantKind: PermissionGrantKind.Data),
                ct).ConfigureAwait(false);
            if (page is null)
            {
                return false;
            }

            foreach (var grant in page.Items)
            {
                if (grant.IsRevoked
                    && grant.GrantSource == ConsentGrantSource.Owner
                    && grant.TableIdentifier == objectId
                    && SameOwner(grant.GranteeSid, owner)
                    && !IsOwnershipReason(grant.RevokeReason))
                {
                    return true;
                }
            }

            if (page.NextAfterId is not { } next)
            {
                return false;
            }

            after = next;
        }

        // An incomplete scan cannot show that the grant was removed on purpose; the grant is not created (fail closed).
        return true;
    }

    private static bool IsOwnershipReason(string? reason) =>
        reason is OwnershipChangedReason or OwnershipRemovedReason or DomainDeletedReason or ProductRetiredReason;

    /// <summary>
    /// Revokes every active owner grant on <paramref name="objectId"/> whose grantee is not <paramref name="currentOwner"/>
    /// (all of them when it is null). Revoke-only: never creates grants. Failures and an exhausted scan budget propagate.
    /// </summary>
    /// <returns>The number of grants revoked.</returns>
    public async Task<int> RevokeStaleOwnerGrantsAsync(
        TableIdentifier objectId,
        Sid? currentOwner,
        Sid actor,
        string revokeReason,
        OwnerGrantReconcileProgress? progress = null,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(revokeReason);
        var revoked = 0;
        Guid? after = null;
        for (var pageNo = 0; pageNo < MaxReconcilePages; pageNo++)
        {
            var page = await _consents.GetConsentPageAsync(
                new ConsentPageQuery(
                    Table: objectId,
                    GranteeType: GranteeType.Group,
                    IncludeInactive: false,
                    AfterId: after,
                    PageSize: ConsentPageQuery.MaxPageSize,
                    GrantKind: PermissionGrantKind.Data),
                ct).ConfigureAwait(false);
            if (page is null)
            {
                return revoked;
            }

            foreach (var grant in page.Items)
            {
                if (!IsActiveOwnerGrant(grant)
                    || grant.TableIdentifier != objectId
                    || (currentOwner is { } keep && SameOwner(grant.GranteeSid, keep)))
                {
                    continue;
                }

                if (await _consents.RevokeSystemConsentByIdAsync(
grant.Id, actor, revokeReason, SystemRevocationKind.Revoked, ct: ct).ConfigureAwait(false))
                {
                    revoked++;
                    if (progress is not null)
                    {
                        progress.Revoked = revoked;
                    }
                }
            }

            if (page.NextAfterId is not { } next)
            {
                return revoked;
            }

            after = next;
        }

        throw new InvalidOperationException("Owner grant reconcile scan budget exhausted before all consents of the object were inspected.");
    }

    /// <summary>
    /// Converges the owner grants of a data product to its stored state: a retired product keeps none, otherwise only the stored owner
    /// group holds one (created when missing, unless it was revoked on purpose).
    /// </summary>
    /// <returns>The number of grants revoked or created.</returns>
    public async Task<int> ReconcileProductOwnerGrantsAsync(
        DataProduct product,
        Sid actor,
        OwnerGrantReconcileProgress? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        var retired = product.Status == DataProductStatus.Retired;
        var desired = retired ? null : product.OwnerGroupSid;
        var reason = retired ? ProductRetiredReason : desired is null ? OwnershipRemovedReason : OwnershipChangedReason;
        var objectId = ProductSource.ObjectOf(product.Schema, product.Name);
        var tableGuid = Guid.Empty;
        if (desired is not null && _tables is not null)
        {
            var meta = await _tables.GetTableMetadataAsync(objectId, ct).ConfigureAwait(false);
            if (meta is not null)
            {
                tableGuid = meta.Table.Id;
            }
        }

        return await ConvergeObjectAsync(
            tableGuid,
            objectId,
            desired,
            actor,
            BuildProductGrantDescription(product.Schema, product.Name),
            reason,
            OwnerGrantCreation.UnlessRevokedOnPurpose,
            progress,
            ct).ConfigureAwait(false);
    }

    private static bool IsActiveOwnerGrant(Consent grant) =>
        !grant.IsRevoked
        && !grant.IsPatternGrant
        && grant.GrantSource == ConsentGrantSource.Owner
        && grant.GrantKind == PermissionGrantKind.Data
        && grant.Effect == ConsentEffect.Allow
        && grant.GranteeType == GranteeType.Group
        && grant.GranteeSid is { } sid
        && !string.IsNullOrWhiteSpace(sid.Value);

    private static bool IsActiveOwnerGrantFor(Consent grant, Sid ownerGroupSid) =>
        IsActiveOwnerGrant(grant)
        && string.Equals(grant.GranteeSid!.Value.Value, ownerGroupSid.Value, StringComparison.OrdinalIgnoreCase);

    public static string BuildDomainGrantDescription(string domainName) =>
        $"Automatic owner grant for governance domain '{domainName}'.";

    private static string BuildProductGrantDescription(string schema, string name) =>
        $"Automatic owner grant for data product '{schema}.{name}'.";
}

/// <summary>Whether a sync creates the owner's missing grant also when an earlier grant of that owner was revoked on purpose.</summary>
public enum OwnerGrantCreation
{
    /// <summary>An ownership change: the new owner always receives its grant.</summary>
    Always = 0,

    /// <summary>A repair of an unchanged owner: a grant that an administrator revoked is not created again.</summary>
    UnlessRevokedOnPurpose = 1
}

/// <summary>Progress out-parameter of a reconcile: the revoked count so far, so callers can react to a partial sweep.</summary>
public sealed class OwnerGrantReconcileProgress
{
    public int Revoked { get; internal set; }
}

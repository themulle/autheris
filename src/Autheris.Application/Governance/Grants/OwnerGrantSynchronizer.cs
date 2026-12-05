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
/// Synchronizes explicit, auditable owner grant records when container ownership changes on governance domains
/// (table assignments, domain owner group changes, domain deletions) or data products (creation, owner group
/// changes, retirement). Revoked owner grants are never recreated unless ownership changes. A sync converges to the stored
/// owner and also revokes stale owner grants of earlier owners on the same object.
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
    /// Synchronizes owner grant records for tables assigned to <paramref name="targetDomain"/>.
    /// Tables whose effective owner group did not change are left untouched so revoked grants are never recreated.
    /// </summary>
    public async Task SyncTableAssignmentsAsync(
        TenantId tenant,
        GovernanceDomain targetDomain,
        IReadOnlyList<TableMetadata> tables,
        IReadOnlyDictionary<Guid, ContainerDefaults>? previousContainers,
        Sid actor,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(targetDomain);
        ArgumentNullException.ThrowIfNull(tables);
        if (tables.Count == 0)
        {
            return;
        }

        var targetOwner = targetDomain.IsSystemUnassigned ? null : targetDomain.OwnerGroupSid;
        var description = BuildDomainGrantDescription(targetDomain.Name);
        foreach (var meta in tables)
        {
            var previousOwner = previousContainers is not null && previousContainers.TryGetValue(meta.Table.Id, out var prev)
                ? prev.OwnerGroupSid
                : null;
            if (SameOwner(previousOwner, targetOwner))
            {
                continue;
            }

            var revokeReason = targetOwner is null ? OwnershipRemovedReason : OwnershipChangedReason;
            await SyncObjectOwnerAsync(
                tenant,
                meta.Table.Id,
                meta.Identifier,
                previousOwner,
                targetOwner,
                actor,
                description,
                revokeReason,
                ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Synchronizes owner grant records across all tables assigned to a governance domain when its owner group
    /// changes or the domain is deleted.
    /// </summary>
    public async Task SyncDomainOwnerChangeAsync(
        TenantId tenant,
        string domainName,
        Sid? previousOwner,
        Sid? newOwner,
        IReadOnlyList<TableIdentifier> domainTables,
        Sid actor,
        string? revokeReason = null,
        CancellationToken ct = default)
    {
        if (SameOwner(previousOwner, newOwner) || domainTables is null || domainTables.Count == 0)
        {
            return;
        }

        var effectiveRevokeReason = revokeReason ?? (newOwner is null ? OwnershipRemovedReason : OwnershipChangedReason);
        var description = BuildDomainGrantDescription(domainName);
        foreach (var tableId in domainTables)
        {
            var resolvedTableGuid = Guid.Empty;
            if (newOwner is not null && _tables is not null)
            {
                var meta = await _tables.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
                if (meta is not null)
                {
                    resolvedTableGuid = meta.Table.Id;
                }
            }

            await SyncObjectOwnerAsync(
                tenant,
                resolvedTableGuid,
                tableId,
                previousOwner,
                newOwner,
                actor,
                description,
                effectiveRevokeReason,
                ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Synchronizes the owner grant record for a data product (view or stored procedure) on creation,
    /// owner group change, or retirement.
    /// </summary>
    public async Task SyncProductOwnerChangeAsync(
        TenantId tenant,
        DataProduct product,
        Sid? previousOwner,
        Sid? newOwner,
        Sid actor,
        string? revokeReason = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        if (SameOwner(previousOwner, newOwner))
        {
            return;
        }

        var objectId = ProductSource.ObjectOf(tenant, product.Schema, product.Name);
        var tableGuid = Guid.Empty;
        if (newOwner is not null && _tables is not null)
        {
            var meta = await _tables.GetTableMetadataAsync(objectId, ct).ConfigureAwait(false);
            if (meta is not null)
            {
                tableGuid = meta.Table.Id;
            }
        }

        var effectiveRevokeReason = revokeReason ?? (newOwner is null ? OwnershipRemovedReason : OwnershipChangedReason);
        var description = BuildProductGrantDescription(product.Schema, product.Name);
        await SyncObjectOwnerAsync(
            tenant,
            tableGuid,
            objectId,
            previousOwner,
            newOwner,
            actor,
            description,
            effectiveRevokeReason,
            ct).ConfigureAwait(false);
    }

    private async Task SyncObjectOwnerAsync(
        TenantId tenant,
        Guid tableId,
        TableIdentifier tableIdentifier,
        Sid? previousOwner,
        Sid? newOwner,
        Sid actor,
        string description,
        string revokeReason,
        CancellationToken ct)
    {
        var now = _time.GetUtcNow().ToUniversalTime();

        if (previousOwner is { } oldOwner)
        {
            var existingOld = await _consents.GetActiveConsentsForSubjectsAsync(
                [oldOwner], tableIdentifier, now, tenant, ct).ConfigureAwait(false) ?? [];
            foreach (var grant in existingOld)
            {
                if (IsActiveOwnerGrantFor(grant, tenant, oldOwner))
                {
                    await _consents.RevokeSystemConsentByIdAsync(
                        tenant,
                        grant.Id,
                        actor,
                        revokeReason,
                        SystemRevocationKind.Revoked,
                        ct: ct).ConfigureAwait(false);
                }
            }
        }

        await RevokeStaleOwnerGrantsAsync(tenant, tableIdentifier, newOwner, actor, revokeReason, ct: ct).ConfigureAwait(false);

        if (newOwner is { } targetOwner)
        {
            var policyDecision = _grantPolicy.Evaluate(new GrantRequest(
                GranteeType: GranteeType.Group,
                GranteeRef: targetOwner.Value,
                Kind: GrantKind.Owner,
                ValidTo: null,
                Now: now,
                Effect: ConsentEffect.Allow));
            GrantPolicyViolationException.ThrowIfDenied(policyDecision);

            var existingNew = await _consents.GetActiveConsentsForSubjectsAsync(
                [targetOwner], tableIdentifier, now, tenant, ct).ConfigureAwait(false) ?? [];
            if (existingNew.Any(g => IsActiveOwnerGrantFor(g, tenant, targetOwner)))
            {
                return;
            }

            var consent = new Consent
            {
                Id = Guid.NewGuid(),
                TableId = tableId,
                TableIdentifier = tableIdentifier,
                TenantId = tenant,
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
        }
    }

    /// <summary>
    /// Revokes every active owner grant on <paramref name="objectId"/> whose grantee is not <paramref name="currentOwner"/>
    /// (all of them when it is null). Revoke-only: never creates grants. Failures and an exhausted scan budget propagate.
    /// </summary>
    /// <returns>The number of grants revoked.</returns>
    public async Task<int> RevokeStaleOwnerGrantsAsync(
        TenantId tenant,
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
                    tenant,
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
                if (!IsActiveOwnerGrant(grant, tenant)
                    || grant.TableIdentifier != objectId
                    || (currentOwner is { } keep && SameOwner(grant.GranteeSid, keep)))
                {
                    continue;
                }

                if (await _consents.RevokeSystemConsentByIdAsync(
                        tenant, grant.Id, actor, revokeReason, SystemRevocationKind.Revoked, ct: ct).ConfigureAwait(false))
                {
                    revoked++;
                    if (progress is not null)
                    {
                        progress.Revoked = revoked;
                    }
                }
            }

            if (page.NextAfterId is not { } next || next == Guid.Empty)
            {
                return revoked;
            }

            after = next;
        }

        throw new InvalidOperationException("Owner grant reconcile scan budget exhausted before all consents of the object were inspected.");
    }

    /// <summary>
    /// Converges the owner grants of a data product to its stored state: a retired product keeps none, otherwise only the
    /// stored owner group may hold one. Revoke-only.
    /// </summary>
    /// <returns>The number of grants revoked.</returns>
    public Task<int> ReconcileProductOwnerGrantsAsync(
        TenantId tenant,
        DataProduct product,
        Sid actor,
        OwnerGrantReconcileProgress? progress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(product);
        var retired = product.Status == DataProductStatus.Retired;
        var desired = retired ? null : product.OwnerGroupSid;
        var reason = retired ? ProductRetiredReason : desired is null ? OwnershipRemovedReason : OwnershipChangedReason;
        return RevokeStaleOwnerGrantsAsync(
            tenant, ProductSource.ObjectOf(tenant, product.Schema, product.Name), desired, actor, reason, progress, ct);
    }

    private static bool IsActiveOwnerGrant(Consent grant, TenantId tenant) =>
        grant.TenantId == tenant
        && !grant.IsRevoked
        && !grant.IsPatternGrant
        && grant.GrantSource == ConsentGrantSource.Owner
        && grant.GrantKind == PermissionGrantKind.Data
        && grant.Effect == ConsentEffect.Allow
        && grant.GranteeType == GranteeType.Group
        && grant.GranteeSid is { } sid
        && !string.IsNullOrWhiteSpace(sid.Value);

    private static bool IsActiveOwnerGrantFor(Consent grant, TenantId tenant, Sid ownerGroupSid) =>
        IsActiveOwnerGrant(grant, tenant)
        && string.Equals(grant.GranteeSid!.Value.Value, ownerGroupSid.Value, StringComparison.OrdinalIgnoreCase);

    private static string BuildDomainGrantDescription(string domainName) =>
        $"Automatic owner grant for governance domain '{domainName}'.";

    private static string BuildProductGrantDescription(string schema, string name) =>
        $"Automatic owner grant for data product '{schema}.{name}'.";
}

/// <summary>Reports the revoked count of a reconcile while it runs so callers can react to a partial sweep.</summary>
public sealed class OwnerGrantReconcileProgress
{
    public int Revoked { get; set; }
}

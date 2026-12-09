namespace Autheris.Application.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Default <see cref="IGrantListService"/>. The view is resolved first (first match wins, degraded resolution is always the narrowest),
/// every 403 and 404 is decided before the consent store is touched, and the store query is built only from the verified caller,
/// never from a request value that widens it: the tenant is the request tenant and group SIDs come from the identity pipeline.
/// </summary>
public sealed class GrantListService(
    ITableMetadataRepository tables,
    ICatalogVisibilityService visibility,
    IContainerOwnership owners,
    PermissionInboxService inbox,
    IConsentRepository consents,
    TimeProvider? timeProvider = null,
    IIndividualGrantLimits? individualGrantLimits = null) : IGrantListService
{
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly ICatalogVisibilityService _visibility = visibility ?? throw new ArgumentNullException(nameof(visibility));
    private readonly IContainerOwnership _owners = owners ?? throw new ArgumentNullException(nameof(owners));
    private readonly PermissionInboxService _inbox = inbox ?? throw new ArgumentNullException(nameof(inbox));
    private readonly IConsentRepository _consents = consents ?? throw new ArgumentNullException(nameof(consents));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly IIndividualGrantLimits _grantLimits = individualGrantLimits ?? IndividualGrantLimits.Unbounded;

    public async Task<GrantListScope> AuthorizeAsync(GrantListCaller caller, GrantListFilter filter, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(filter);

        var context = caller.Context;
        if (context is null || !context.IsAuthenticated || context.TenantClaimInvalid
            || string.IsNullOrWhiteSpace(caller.Tenant.Value) || string.IsNullOrWhiteSpace(context.UserSid.Value))
        {
            return GrantListScope.Denied(GrantListOutcome.Forbidden);
        }

        try
        {
            // The object scope is decided first: an object the caller cannot see is "not found" for every view, before any role or
            // ownership lookup and before the grantee rule can answer with a 403.
            if (filter.ObjectId is not null && filter.DomainId is not null)
            {
                return GrantListScope.Denied(GrantListOutcome.NotFound);
            }

            if (filter.ObjectId is { } objectId
                && !(await VisibleObjectResolver.ResolveAsync(_tables, _visibility, context, caller.Tenant, objectId, ct).ConfigureAwait(false)).Found)
            {
                return GrantListScope.Denied(GrantListOutcome.NotFound);
            }

            var degraded = PermissionInboxService.IsDegraded(context);
            var view = await ResolveViewAsync(caller, filter, degraded, ct).ConfigureAwait(false);

            if (filter.DomainId is { } domainId && !await DomainScopeAllowedAsync(caller, view, domainId, ct).ConfigureAwait(false))
            {
                return GrantListScope.Denied(GrantListOutcome.NotFound);
            }

            string? grantee = null;
            IReadOnlyList<string>? grantees = null;
            var groupsTruncated = false;
            if (view == GrantListView.Self || filter.Mine)
            {
                // Own SID plus the pipeline groups only (never a group SID from the request). A degraded resolution has no groups.
                var subjects = GranteeSubjectSet.Build(context.UserSid, degraded ? null : context.GroupSids, out groupsTruncated);
                grantees = subjects;
                if (filter.GranteeId is { } requested)
                {
                    var match = FindSubject(subjects, requested.Value);
                    if (match is null)
                    {
                        return GrantListScope.Denied(GrantListOutcome.Forbidden);
                    }

                    grantees = [match];
                }
            }
            else
            {
                grantee = filter.GranteeId?.Value;
            }

            var query = new ConsentPageQuery(
                caller.Tenant,
                Table: filter.ObjectId,
                GranteeType: filter.GranteeType,
                Grantee: grantee,
                IncludeInactive: filter.State != GrantStateFilter.Active,
                GrantKind: filter.GrantKind,
                DomainId: filter.DomainId,
                Grantees: grantees);
            return new GrantListScope(
                GrantListOutcome.Ok,
                view,
                query,
                groupsTruncated,
                inactiveOnly: filter.State == GrantStateFilter.Inactive,
                clampedOnly: filter.ClampedOnly);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A lookup error never leaks its cause and never widens the answer.
            return GrantListScope.Denied(GrantListOutcome.NotFound);
        }
    }

    public async Task<ConsentPage> ReadAsync(GrantListScope scope, Guid? afterId, int limit, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (scope.Outcome != GrantListOutcome.Ok || scope.Query is null)
        {
            throw new InvalidOperationException("The grant list scope was not authorized.");
        }

        return await ConsentPageReader.ReadAsync(
            _consents,
            scope.Query with { AfterId = afterId, PageSize = limit },
            scope.ClampedOnly,
            _time.GetUtcNow(),
            _grantLimits,
            scope.InactiveOnly,
            ct).ConfigureAwait(false);
    }

    private async Task<GrantListView> ResolveViewAsync(GrantListCaller caller, GrantListFilter filter, bool degraded, CancellationToken ct)
    {
        // Degraded group or role resolution never confirms a role or ownership.
        if (degraded)
        {
            return GrantListView.Self;
        }

        var context = caller.Context;
        if (caller.IsCanonicalClusterAdmin || context.HasRole(GatewayRole.GovernanceAdmin) || context.HasRole(GatewayRole.TenantAdmin))
        {
            return GrantListView.Admin;
        }

        if (context.HasRole(GatewayRole.SecurityAuditor))
        {
            return GrantListView.Auditor;
        }

        if (caller.IsServicePrincipal && caller.HasConsentReadAppRole)
        {
            return GrantListView.ServicePrincipal;
        }

        if (caller.IsConsentReviewer)
        {
            return GrantListView.ConsentReviewer;
        }

        if (filter.ObjectId is { } table && await SafeAsync(
                () => _owners.IsAuthorizedApproverForTableInTenantAsync(table, context.UserSid, caller.Tenant, ct)).ConfigureAwait(false))
        {
            return GrantListView.TableOwner;
        }

        if (filter.DomainId is { } domain && await SafeAsync(
                () => _inbox.CanReadContainerGrantsAsync(context, caller.Tenant, new ContainerRef(ContainerKind.Domain, domain), ct)).ConfigureAwait(false))
        {
            return GrantListView.DomainOwner;
        }

        return GrantListView.Self;
    }

    /// <summary>A domain filter is allowed for the owner view of that domain and, when the domain exists, for the tenant-wide views.</summary>
    private async Task<bool> DomainScopeAllowedAsync(GrantListCaller caller, GrantListView view, Guid domainId, CancellationToken ct) =>
        view switch
        {
            GrantListView.DomainOwner => true,
            GrantListView.Admin or GrantListView.Auditor or GrantListView.ServicePrincipal or GrantListView.ConsentReviewer =>
                await SafeAsync(() => _inbox.DomainExistsAsync(caller.Tenant, domainId, ct)).ConfigureAwait(false),
            _ => false
        };

    private static string? FindSubject(IReadOnlyList<string> subjects, string requested)
    {
        foreach (var subject in subjects)
        {
            if (string.Equals(subject, requested, StringComparison.OrdinalIgnoreCase))
            {
                return subject;
            }
        }

        return null;
    }

    /// <summary>An ownership or authority lookup that fails confirms nothing.</summary>
    private static async Task<bool> SafeAsync(Func<Task<bool>> lookup)
    {
        try
        {
            return await lookup().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }
}

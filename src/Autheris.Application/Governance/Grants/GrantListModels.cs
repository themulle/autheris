namespace Autheris.Application.Governance.Grants;

using System;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The projection a caller gets from the grant list. Resolved from the caller and never chosen by the request. <c>default</c> is
/// <see cref="Self"/>, the narrowest view.
/// </summary>
public enum GrantListView
{
    Self = 0,
    TableOwner,
    DomainOwner,
    ConsentReviewer,
    ServicePrincipal,
    Auditor,
    Admin
}

public enum GrantStateFilter
{
    Active,
    Inactive,
    All
}

/// <summary>The parsed, syntactically valid filters of a grant list request. Authorization is decided by <see cref="IGrantListService"/>.</summary>
public sealed record GrantListFilter(
    TableIdentifier? ObjectId = null,
    Guid? DomainId = null,
    GranteeType? GranteeType = null,
    Sid? GranteeId = null,
    PermissionGrantKind? GrantKind = null,
    GrantStateFilter State = GrantStateFilter.Active,
    bool Mine = false,
    bool ClampedOnly = false);

/// <summary>The facts about the caller the view resolution needs; all of them come from the verified request, never from a parameter.</summary>
public sealed record GrantListCaller(
    SecurityPrincipalContext Context,
    TenantId Tenant,
    bool IsServicePrincipal,
    bool HasConsentReadAppRole,
    bool IsConsentReviewer,
    bool IsCanonicalClusterAdmin);

public enum GrantListOutcome
{
    Ok,
    Forbidden,
    NotFound
}

/// <summary>
/// The result of the authorization step. Only <see cref="IGrantListService.AuthorizeAsync"/> can produce an <see cref="GrantListOutcome.Ok"/>
/// scope (the constructor is internal and the members are read-only), so a read can never run for a request that was not authorized.
/// A denied scope carries no view and no query.
/// </summary>
public sealed record GrantListScope
{
    internal GrantListScope(GrantListOutcome outcome, GrantListView view, ConsentPageQuery? query, bool groupsTruncated, bool inactiveOnly, bool clampedOnly)
    {
        Outcome = outcome;
        View = view;
        Query = query;
        GroupsTruncated = groupsTruncated;
        InactiveOnly = inactiveOnly;
        ClampedOnly = clampedOnly;
    }

    public GrantListOutcome Outcome { get; }

    public GrantListView View { get; }

    /// <summary>The fully scoped store query without <c>AfterId</c> and without a page size; null unless the outcome is Ok.</summary>
    public ConsentPageQuery? Query { get; }

    /// <summary>Group SIDs were dropped from the subject set because it reached its cap.</summary>
    public bool GroupsTruncated { get; }

    internal bool InactiveOnly { get; }

    internal bool ClampedOnly { get; }

    internal static GrantListScope Denied(GrantListOutcome outcome) => new(outcome, GrantListView.Self, null, false, false, false);
}

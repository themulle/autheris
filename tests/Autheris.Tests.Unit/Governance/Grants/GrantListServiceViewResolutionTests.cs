namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using NSubstitute;
using Shouldly;
using Xunit;
using static GrantListHarness;

[Trait("Category", "Security")]
public sealed class GrantListServiceViewResolutionTests
{
    private static async Task<GrantListScope> ResolveAsync(GrantListHarness h, GrantListCaller caller, GrantListFilter? filter = null)
    {
        var scope = await h.AuthorizeAsync(caller, filter);
        scope.Outcome.ShouldBe(GrantListOutcome.Ok);
        return scope;
    }

    [Fact]
    public async Task Admin_role_resolves_admin_view() =>
        (await ResolveAsync(new GrantListHarness(), Caller(Context(role: "GovernanceAdmin")))).View.ShouldBe(GrantListView.Admin);

    [Fact]
    public async Task TenantAdmin_resolves_admin_view() =>
        (await ResolveAsync(new GrantListHarness(), Caller(Context(role: "TenantAdmin")))).View.ShouldBe(GrantListView.Admin);

    [Fact]
    public async Task Canonical_cluster_admin_resolves_admin_view() =>
        (await ResolveAsync(new GrantListHarness(), Caller(clusterAdmin: true))).View.ShouldBe(GrantListView.Admin);

    [Fact]
    public async Task Admin_view_requires_canonical_role_not_claim_header()
    {
        // A tenant selected by header and a "ClusterAdmin" tenant-scope role string confer nothing without the canonical flag or a real role.
        var context = Context() with
        {
            TenantSelectedByHeader = true,
            TenantHeaderSupplied = true,
            TenantRoles = new HashSet<string>(["ClusterAdmin"], StringComparer.OrdinalIgnoreCase)
        };

        (await ResolveAsync(new GrantListHarness(), Caller(context))).View.ShouldBe(GrantListView.Self);
    }

    [Fact]
    public async Task Auditor_resolves_auditor_view() =>
        (await ResolveAsync(new GrantListHarness(), Caller(Context(role: "SecurityAuditor")))).View.ShouldBe(GrantListView.Auditor);

    [Fact]
    public async Task ServicePrincipal_with_consent_read_resolves_sp_view() =>
        (await ResolveAsync(new GrantListHarness(), Caller(servicePrincipal: true, appRole: true))).View.ShouldBe(GrantListView.ServicePrincipal);

    [Fact]
    public async Task ServicePrincipal_without_app_role_resolves_self() =>
        (await ResolveAsync(new GrantListHarness(), Caller(servicePrincipal: true, appRole: false))).View.ShouldBe(GrantListView.Self);

    [Fact]
    public async Task ConsentReviewer_resolves_reviewer_view() =>
        (await ResolveAsync(new GrantListHarness(), Caller(reviewer: true))).View.ShouldBe(GrantListView.ConsentReviewer);

    [Fact]
    public async Task Table_approver_with_objectId_resolves_table_owner()
    {
        var h = new GrantListHarness().ApproverFor(Orders);

        (await ResolveAsync(h, Caller(), new GrantListFilter(ObjectId: Orders))).View.ShouldBe(GrantListView.TableOwner);
    }

    [Fact]
    public async Task Table_approver_without_objectId_resolves_self()
    {
        var h = new GrantListHarness().ApproverFor(Orders);

        (await ResolveAsync(h, Caller())).View.ShouldBe(GrantListView.Self);
        await h.Owners.DidNotReceiveWithAnyArgs().IsAuthorizedApproverForTableAsync(default, default, default);
    }

    [Fact]
    public async Task Approver_of_another_visible_table_resolves_self()
    {
        var h = new GrantListHarness().ApproverFor(Orders);

        (await ResolveAsync(h, Caller(), new GrantListFilter(ObjectId: Payroll))).View.ShouldBe(GrantListView.Self);
    }

    [Fact]
    public async Task Domain_owner_and_acting_deputy_resolve_domain_owner()
    {
        var filter = new GrantListFilter(DomainId: SalesDomain);
        var owner = Caller(Context("user:owner", groups: [SalesOwners]));
        (await ResolveAsync(new GrantListHarness(), owner, filter)).View.ShouldBe(GrantListView.DomainOwner);

        var relation = new DeputyRelation
        {
            Id = Guid.NewGuid(),
            TenantId = TenantA,
            Source = "hr",
            ExternalId = "x",
            PrincipalRef = "realm|bob",
            PrincipalKey = "realm|bob",
            DeputyRef = "realm|alice",
            DeputyKey = "realm|alice",
            ValidFrom = DateTimeOffset.UnixEpoch,
            ValidTo = DateTimeOffset.MaxValue,
            CreatedBy = new Sid("user:hr"),
            CreatedAt = DateTimeOffset.UnixEpoch
        };
        var deputies = new ActingDeputy(relation);

        (await ResolveAsync(new GrantListHarness(deputies), Caller(), filter)).View.ShouldBe(GrantListView.DomainOwner);
    }

    [Fact]
    public async Task Degraded_resolution_downgrades_admin_to_self()
    {
        var context = Context(role: "GovernanceAdmin", groupStatus: GroupResolutionStatus.Degraded);

        (await ResolveAsync(new GrantListHarness(), Caller(context, clusterAdmin: true))).View.ShouldBe(GrantListView.Self);
    }

    [Fact]
    public async Task Degraded_resolution_drops_groups()
    {
        var h = new GrantListHarness();
        var context = Context(groups: [new Sid("group:g1"), new Sid("group:g2")], groupStatus: GroupResolutionStatus.Degraded);

        var scope = await ResolveAsync(h, Caller(context));

        scope.Query!.Grantees.ShouldBe(["user:alice"]);
    }

    [Fact]
    public async Task Owner_lookup_failure_resolves_self()
    {
        var h = new GrantListHarness().ApproverFor(Orders);
        h.OwnerLookupThrows = true;

        (await ResolveAsync(h, Caller(), new GrantListFilter(ObjectId: Orders))).View.ShouldBe(GrantListView.Self);
    }

    [Fact]
    public async Task Plain_user_resolves_self() =>
        (await ResolveAsync(new GrantListHarness(), Caller())).View.ShouldBe(GrantListView.Self);

    [Fact]
    public void Default_view_is_the_narrowest() => default(GrantListView).ShouldBe(GrantListView.Self);
}

/// <summary>One active relation for every caller; the principal is an owner-group member and never a request subject.</summary>
file sealed class ActingDeputy(DeputyRelation relation) : IDeputyAuthority
{
    public ValueTask<IReadOnlyList<DeputyRelation>> GetActiveRelationsAsync(SecurityPrincipalContext? caller, TenantId tenant, CancellationToken ct = default) =>
        ValueTask.FromResult<IReadOnlyList<DeputyRelation>>([relation]);

    public ValueTask<bool> IsPrincipalOwnerMemberAsync(TenantId tenant, DeputyRelation relation, Sid ownerGroupSid, CancellationToken ct = default) =>
        ValueTask.FromResult(true);

    public ValueTask<bool> IsPrincipalSubjectAsync(TenantId tenant, DeputyRelation relation, string? subjectRef, CancellationToken ct = default) =>
        ValueTask.FromResult(false);
}

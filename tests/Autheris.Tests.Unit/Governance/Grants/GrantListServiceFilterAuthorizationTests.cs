namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using NSubstitute;
using Shouldly;
using Xunit;
using static GrantListHarness;

public sealed class GrantListServiceFilterAuthorizationTests
{
    private static Sid[] Groups(int count) => Enumerable.Range(0, count).Select(i => new Sid($"group:g{i:D4}")).ToArray();

    [Fact]
    [Trait("Category", "Security")]
    public async Task Self_foreign_grantee_is_forbidden_without_store_call()
    {
        var h = new GrantListHarness();

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(GranteeId: new Sid("user:bob")));

        scope.Outcome.ShouldBe(GrantListOutcome.Forbidden);
        scope.Query.ShouldBeNull();
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Self_query_holds_own_sid_and_pipeline_groups_only()
    {
        var h = new GrantListHarness();
        var caller = Caller(Context(groups: [new Sid("group:b"), new Sid("group:A")]));

        var scope = await h.AuthorizeAsync(caller, new GrantListFilter());

        scope.View.ShouldBe(GrantListView.Self);
        scope.Query!.Grantees.ShouldBe(["user:alice", "group:A", "group:b"]);
        scope.Query.Grantee.ShouldBeNull();
        scope.GroupsTruncated.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Self_degraded_query_holds_own_sid_only()
    {
        var h = new GrantListHarness();
        var caller = Caller(Context(groups: [new Sid("group:g")], groupStatus: GroupResolutionStatus.Degraded));

        var scope = await h.AuthorizeAsync(caller);

        scope.Query!.Grantees.ShouldBe(["user:alice"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Self_own_or_group_grantee_filter_narrows_to_that_sid()
    {
        var h = new GrantListHarness();
        var caller = Caller(Context(groups: [new Sid("group:G1")]));

        (await h.AuthorizeAsync(caller, new GrantListFilter(GranteeId: new Sid("USER:ALICE")))).Query!.Grantees.ShouldBe(["user:alice"]);
        (await h.AuthorizeAsync(caller, new GrantListFilter(GranteeId: new Sid("group:g1")))).Query!.Grantees.ShouldBe(["group:G1"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Groups_over_cap_set_groupsTruncated()
    {
        var h = new GrantListHarness();
        var scope = await h.AuthorizeAsync(Caller(Context(groups: Groups(300))));

        scope.GroupsTruncated.ShouldBeTrue();
        scope.Query!.Grantees!.Count.ShouldBe(ConsentPageQuery.MaxGranteeFilterCount);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mine_group_sids_capped_at_256_and_sorted()
    {
        var h = new GrantListHarness();
        var shuffled = Groups(300).Reverse().ToArray();

        var scope = await h.AuthorizeAsync(Caller(Context(role: "GovernanceAdmin", groups: shuffled)), new GrantListFilter(Mine: true));

        var grantees = scope.Query!.Grantees!;
        scope.View.ShouldBe(GrantListView.Admin);
        grantees.Count.ShouldBe(256);
        grantees[0].ShouldBe("user:alice");
        grantees.Skip(1).ShouldBe(Groups(255).Select(g => g.Value));
        scope.GroupsTruncated.ShouldBeTrue();
        scope.Query.Grantee.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Mine_with_foreign_grantee_is_forbidden()
    {
        var h = new GrantListHarness();

        var scope = await h.AuthorizeAsync(Caller(Context(role: "GovernanceAdmin")), new GrantListFilter(Mine: true, GranteeId: new Sid("user:bob")));

        scope.Outcome.ShouldBe(GrantListOutcome.Forbidden);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableOwner_query_is_pinned_to_owned_table()
    {
        var h = new GrantListHarness().ApproverFor(Orders);

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: Orders));

        scope.View.ShouldBe(GrantListView.TableOwner);
        scope.Query!.Table.ShouldBe(Orders);
        scope.Query.Grantees.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableOwner_grantee_filter_stays_pinned_to_owned_table()
    {
        var h = new GrantListHarness().ApproverFor(Orders);

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: Orders, GranteeId: new Sid("user:bob")));

        scope.Outcome.ShouldBe(GrantListOutcome.Ok);
        scope.Query!.Table.ShouldBe(Orders);
        scope.Query.Grantee.ShouldBe("user:bob");
        scope.Query.DomainId.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableOwner_foreign_objectId_is_not_found()
    {
        var h = new GrantListHarness().ApproverFor(Orders);

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: HiddenTable));

        scope.Outcome.ShouldBe(GrantListOutcome.NotFound);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Hidden_or_foreign_object_is_not_found_without_store_call()
    {
        var h = new GrantListHarness();

        foreach (var id in new[] { Missing, ForeignTenantTable, HiddenTable })
        {
            (await h.AuthorizeAsync(Caller(Context(role: "GovernanceAdmin")), new GrantListFilter(ObjectId: id))).Outcome.ShouldBe(GrantListOutcome.NotFound);
        }

        h.Consents.ReceivedCalls().ShouldBeEmpty();
        h.Queries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Missing_foreign_tenant_and_hidden_object_yield_identical_not_found()
    {
        var h = new GrantListHarness();

        var missing = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: Missing));
        var foreign = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: ForeignTenantTable));
        var hidden = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: HiddenTable));

        missing.Outcome.ShouldBe(GrantListOutcome.NotFound);
        foreign.ShouldBe(missing);
        hidden.ShouldBe(missing);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Forbidden_is_not_returned_for_hidden_object_with_foreign_grantee()
    {
        var h = new GrantListHarness();

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: HiddenTable, GranteeId: new Sid("user:bob")));

        scope.Outcome.ShouldBe(GrantListOutcome.NotFound);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Domain_without_authority_is_not_found_without_store_call()
    {
        var h = new GrantListHarness();

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(DomainId: SalesDomain));

        scope.Outcome.ShouldBe(GrantListOutcome.NotFound);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Self_domainId_without_authority_is_not_found_same_body_as_missing()
    {
        var h = new GrantListHarness();

        var unauthorized = await h.AuthorizeAsync(Caller(), new GrantListFilter(DomainId: SalesDomain));
        var missing = await h.AuthorizeAsync(Caller(), new GrantListFilter(DomainId: Guid.NewGuid()));
        var missingForAdmin = await h.AuthorizeAsync(Caller(Context(role: "GovernanceAdmin")), new GrantListFilter(DomainId: Guid.NewGuid()));

        unauthorized.Outcome.ShouldBe(GrantListOutcome.NotFound);
        missing.ShouldBe(unauthorized);
        missingForAdmin.ShouldBe(unauthorized);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Domain_owner_and_tenant_views_get_a_domain_scoped_query()
    {
        var h = new GrantListHarness();

        var owner = await h.AuthorizeAsync(Caller(Context("user:owner", groups: [SalesOwners])), new GrantListFilter(DomainId: SalesDomain, GranteeId: new Sid("user:bob")));
        var admin = await h.AuthorizeAsync(Caller(Context(role: "GovernanceAdmin")), new GrantListFilter(DomainId: SalesDomain));

        owner.View.ShouldBe(GrantListView.DomainOwner);
        owner.Query!.DomainId.ShouldBe(SalesDomain);
        owner.Query.Grantee.ShouldBe("user:bob");
        admin.View.ShouldBe(GrantListView.Admin);
        admin.Query!.DomainId.ShouldBe(SalesDomain);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Object_together_with_domain_is_not_found()
    {
        var h = new GrantListHarness();

        var scope = await h.AuthorizeAsync(Caller(Context(role: "GovernanceAdmin")), new GrantListFilter(ObjectId: Orders, DomainId: SalesDomain));

        scope.Outcome.ShouldBe(GrantListOutcome.NotFound);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Store_query_tenant_is_request_tenant()
    {
        var h = new GrantListHarness();
        var caller = Caller(Context(role: "GovernanceAdmin"));

        var scope = await h.AuthorizeAsync(caller, new GrantListFilter(GranteeId: new Sid("user:bob")));

        scope.Query!.Tenant.ShouldBe(TenantA);
        scope.Query.Grantee.ShouldBe("user:bob");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Authorize_makes_no_consent_repository_call_on_denial()
    {
        var h = new GrantListHarness();
        var anonymous = Caller(SecurityPrincipalContext.Anonymous());
        var filters = new[]
        {
            new GrantListFilter(GranteeId: new Sid("user:bob")),
            new GrantListFilter(ObjectId: HiddenTable),
            new GrantListFilter(DomainId: Guid.NewGuid())
        };

        foreach (var filter in filters)
        {
            (await h.AuthorizeAsync(Caller(), filter)).Outcome.ShouldNotBe(GrantListOutcome.Ok);
        }

        (await h.AuthorizeAsync(anonymous)).Outcome.ShouldBe(GrantListOutcome.Forbidden);
        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReadAsync_throws_for_a_denied_scope_and_never_reads()
    {
        var h = new GrantListHarness();
        var denied = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: HiddenTable));

        await Should.ThrowAsync<InvalidOperationException>(() => h.Service.ReadAsync(denied, null, 50));

        h.Consents.ReceivedCalls().ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReadAsync_keeps_the_authorized_scope_and_applies_cursor_and_limit()
    {
        var h = new GrantListHarness();
        var after = Guid.NewGuid();
        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(ObjectId: Orders, GrantKind: PermissionGrantKind.Unmask, State: GrantStateFilter.All));

        await h.Service.ReadAsync(scope, after, 25);

        var query = h.Queries.ShouldHaveSingleItem();
        query.AfterId.ShouldBe(after);
        query.PageSize.ShouldBe(25);
        query.Tenant.ShouldBe(TenantA);
        query.Table.ShouldBe(Orders);
        query.GrantKind.ShouldBe(PermissionGrantKind.Unmask);
        query.IncludeInactive.ShouldBeTrue();
        query.Grantees.ShouldBe(["user:alice"]);
    }

    [Theory]
    [InlineData(GrantStateFilter.Active, false)]
    [InlineData(GrantStateFilter.Inactive, true)]
    [InlineData(GrantStateFilter.All, true)]
    public async Task State_maps_to_include_inactive(GrantStateFilter state, bool includeInactive)
    {
        var h = new GrantListHarness();

        var scope = await h.AuthorizeAsync(Caller(), new GrantListFilter(State: state));

        scope.Query!.IncludeInactive.ShouldBe(includeInactive);
    }
}

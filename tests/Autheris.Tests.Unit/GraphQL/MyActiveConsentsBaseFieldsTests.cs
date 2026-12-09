using System;
using System.Linq;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Model;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.Governance.Grants;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// <c>myActiveConsents</c> is the own-grants view of the grant list on the GraphQL channel: the same subject set (own SID plus the
/// capped, sorted pipeline groups), the same base fields and no owner or audit field.
/// </summary>
public sealed class MyActiveConsentsBaseFieldsTests
{
    private const string UserSid = MyActiveConsentsHarness.UserSid;

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyActiveConsents_caps_subjects_at_256_like_rest()
    {
        var groups = Enumerable.Range(0, 300).Reverse().Select(static i => $"S-1-5-21-9000-{i:D4}").ToList();
        var h = new MyActiveConsentsHarness();

        var page = await h.RunAsync(MyActiveConsentsHarness.Principal(groups: groups));

        var graphQlSubjects = h.Grants.Queries.ShouldHaveSingleItem().Grantees!.ToList();
        graphQlSubjects.Count.ShouldBe(ConsentPageQuery.MaxGranteeFilterCount);
        graphQlSubjects[0].ShouldBe(UserSid);
        graphQlSubjects.Skip(1).ShouldBe(graphQlSubjects.Skip(1).OrderBy(static s => s, StringComparer.OrdinalIgnoreCase));
        graphQlSubjects.ShouldNotContain("S-1-5-21-9000-0299");
        page.GroupsTruncated.ShouldBeTrue();

        // The REST list builds the very same subject set for the same caller.
        var rest = new GrantListHarness();
        var scope = await rest.AuthorizeAsync(GrantListHarness.Caller(GrantListHarness.Context(UserSid, groups: groups.Select(static g => new Sid(g)))));
        scope.Query!.Grantees.ShouldBe(graphQlSubjects);
        scope.GroupsTruncated.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyActiveConsents_does_not_truncate_a_group_set_within_the_cap()
    {
        var h = new MyActiveConsentsHarness();

        var page = await h.RunAsync(MyActiveConsentsHarness.Principal(groups: ["S-1-5-21-9000-0002", "S-1-5-21-9000-0001"]));

        h.Grants.Queries.ShouldHaveSingleItem().Grantees.ShouldBe([UserSid, "S-1-5-21-9000-0001", "S-1-5-21-9000-0002"]);
        page.GroupsTruncated.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MyActiveConsents_has_no_owner_or_audit_fields()
    {
        var names = typeof(ConsentDto).GetProperties().Select(static p => p.Name).ToList();

        names.ShouldBe(
        [
            "Id", "TableIdentifier", "Effect", "GranteeType", "GranteeSid", "ValidFrom", "ValidTo", "Columns", "Description",
            "GrantKind", "EffectiveValidTo", "IsActive", "TargetColumns"
        ], ignoreOrder: true);
    }

    [Fact]
    public async Task MyActiveConsents_returns_the_base_fields_of_the_rest_list()
    {
        var unmask = MyActiveConsentsHarness.Grant(UserSid, PermissionGrantKind.Unmask);
        var h = new MyActiveConsentsHarness([unmask]);

        var page = await h.RunAsync();

        var dto = page.Items.ShouldHaveSingleItem();
        dto.GrantKind.ShouldBe("UNMASK");
        dto.TargetColumns.ShouldBe(["email"]);
        dto.IsActive.ShouldBeTrue();
        dto.EffectiveValidTo.ShouldBe(unmask.EffectiveValidTo(IndividualGrantLimits.Unbounded));
    }
}

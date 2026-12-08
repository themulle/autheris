namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

public sealed class ConsentApiIncludeGroupsTests
{
    private const string Tenant = "tenant-a";
    private static readonly Sid AliceSid = new("S-1-5-21-500-1001");
    private static readonly Sid BobSid = new("S-1-5-21-500-1002");
    private static readonly Sid AnalystsGroupSid = new("S-1-5-21-500-2001");
    private static readonly Sid OtherGroupSid = new("S-1-5-21-500-2002");
    private static readonly TableIdentifier OrdersTable = new("sales", "dbo", "orders");

    private static Consent SeedGrant(ConsentApiTestHarness harness, Sid granteeSid, GranteeType granteeType)
    {
        var consent = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = OrdersTable,
            Effect = ConsentEffect.Allow,
            GranteeType = granteeType,
            GranteeSid = granteeSid,
            ValidFrom = ConsentApiTestHarness.FixedNow.AddDays(-1),
            ValidTo = ConsentApiTestHarness.FixedNow.AddDays(30),
            IsRevoked = false,
            TenantId = new TenantId(Tenant)
        };
        harness.Store.Consents.Add(consent);
        return consent;
    }

    private static ClaimsPrincipal BuildPerson(Sid userSid, params Sid[] groups) =>
        ConsentApiTestHarness.BuildPrincipal(
            mode: "user",
            tenantId: Tenant,
            subjectOrClient: userSid.Value,
            roles: ["reader"],
            groupSids: groups.Select(static g => g.Value).ToArray());

    private static HashSet<Guid> ReadGrantIds(ExecutedEndpointResponse response)
    {
        response.StatusCode.ShouldBe(200);
        return response.ReadJson()
            .GetProperty("items")
            .EnumerateArray()
            .Select(static item => item.GetProperty("id").GetGuid())
            .ToHashSet();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Member_sees_own_and_group_grants_but_never_other_groups()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var userGrant = SeedGrant(harness, AliceSid, GranteeType.User);
        var groupGrant = SeedGrant(harness, AnalystsGroupSid, GranteeType.Group);
        var otherGroupGrant = SeedGrant(harness, OtherGroupSid, GranteeType.Group);

        var alice = BuildPerson(AliceSid, AnalystsGroupSid);

        // The own-grants view is the default and the same with mine=true: own SID plus the groups of the identity pipeline.
        var defaultIds = ReadGrantIds(await harness.ListGrantsAsync(alice));
        defaultIds.ShouldBe([userGrant.Id, groupGrant.Id], ignoreOrder: true);
        defaultIds.ShouldNotContain(otherGroupGrant.Id);

        var mineIds = ReadGrantIds(await harness.ListGrantsAsync(alice, ("mine", "true")));
        mineIds.ShouldBe(defaultIds);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Non_member_cannot_see_group_grant_even_with_mine_or_a_foreign_grantee()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var groupGrant = SeedGrant(harness, AnalystsGroupSid, GranteeType.Group);

        var bob = BuildPerson(BobSid, OtherGroupSid);

        ReadGrantIds(await harness.ListGrantsAsync(bob, ("mine", "true"))).ShouldNotContain(groupGrant.Id);
        ReadGrantIds(await harness.ListGrantsAsync(bob)).ShouldNotContain(groupGrant.Id);

        // A group the caller is not a member of is refused, never ignored.
        var foreign = await harness.ListGrantsAsync(bob, ("granteeRef.id", AnalystsGroupSid.Value));
        foreign.StatusCode.ShouldBe(403);
        foreign.Body.ShouldNotContain(groupGrant.Id.ToString());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GetGrantById_allows_group_member_and_hides_from_non_member()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var groupGrant = SeedGrant(harness, AnalystsGroupSid, GranteeType.Group);

        var alice = BuildPerson(AliceSid, AnalystsGroupSid);
        var bob = BuildPerson(BobSid, OtherGroupSid);

        var memberResponse = await harness.GetGrantByIdAsync(alice, groupGrant.Id);
        memberResponse.StatusCode.ShouldBe(200);
        memberResponse.ReadJson().GetProperty("id").GetGuid().ShouldBe(groupGrant.Id);

        var nonMemberResponse = await harness.GetGrantByIdAsync(bob, groupGrant.Id);
        nonMemberResponse.StatusCode.ShouldBe(404);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Group_member_cannot_revoke_group_grant()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var groupGrant = SeedGrant(harness, AnalystsGroupSid, GranteeType.Group);

        var alice = BuildPerson(AliceSid, AnalystsGroupSid);

        var revokeResponse = await harness.RevokeGrantAsync(alice, groupGrant.Id, "member attempt", idempotencyKey: "idem-1");
        revokeResponse.StatusCode.ShouldBe(403);
        harness.Store.Consents.Single(c => c.Id == groupGrant.Id).IsRevoked.ShouldBeFalse();
    }
}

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
    public async Task Member_sees_group_grant_only_when_includeGroups_is_true()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var userGrant = SeedGrant(harness, AliceSid, GranteeType.User);
        var groupGrant = SeedGrant(harness, AnalystsGroupSid, GranteeType.Group);
        var otherGroupGrant = SeedGrant(harness, OtherGroupSid, GranteeType.Group);

        var alice = BuildPerson(AliceSid, AnalystsGroupSid);

        // Default (includeGroups omitted): only direct user grants.
        var defaultIds = ReadGrantIds(await harness.ListGrantsAsync(alice));
        defaultIds.ShouldBe([userGrant.Id]);

        // Explicit includeGroups=false: still only direct user grants.
        var falseIds = ReadGrantIds(await harness.ListGrantsAsync(alice, includeGroups: false));
        falseIds.ShouldBe([userGrant.Id]);

        // includeGroups=true: direct user grants + grants of groups the caller belongs to, never other groups.
        var includedIds = ReadGrantIds(await harness.ListGrantsAsync(alice, includeGroups: true));
        includedIds.ShouldBe([userGrant.Id, groupGrant.Id], ignoreOrder: true);
        includedIds.ShouldNotContain(otherGroupGrant.Id);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Non_member_cannot_see_group_grant_even_with_includeGroups_or_grantee_param()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var groupGrant = SeedGrant(harness, AnalystsGroupSid, GranteeType.Group);

        var bob = BuildPerson(BobSid, OtherGroupSid);

        var withIncludeGroups = ReadGrantIds(await harness.ListGrantsAsync(bob, includeGroups: true));
        withIncludeGroups.ShouldNotContain(groupGrant.Id);

        var withGranteeParam = ReadGrantIds(await harness.ListGrantsAsync(bob, grantee: AnalystsGroupSid.Value));
        withGranteeParam.ShouldNotContain(groupGrant.Id);

        var withBoth = ReadGrantIds(await harness.ListGrantsAsync(bob, grantee: AnalystsGroupSid.Value, includeGroups: true));
        withBoth.ShouldNotContain(groupGrant.Id);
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

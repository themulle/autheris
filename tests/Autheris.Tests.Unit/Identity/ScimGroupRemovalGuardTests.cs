namespace Autheris.Tests.Unit.Identity;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Identity.Services;
using Autheris.Application.State;
using Autheris.Domain.Identity;
using Autheris.Domain.Options.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The removal guard of privileged groups never blocks an ordinary single removal; it quarantines only from five removals
/// within the mass-change window (counted per group across requests and replicas) together with the percentage.
/// </summary>
[Trait("Category", "Security")]
public sealed class ScimGroupRemovalGuardTests
{
    private const string Realm = "workforce";
    private const string GroupSid = "S-1-5-21-1000-2000-3000-2101";
    private const string OtherSid = "S-1-5-21-1000-2000-3000-2102";

    internal sealed class NoOpDeprovisioning : IIdentityDeprovisioningService
    {
        public Task DeprovisionAndLockSubjectAsync(string realmId, string userKey, string reason, string source, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class EmployeeGroups(params string[] sids) : IEmployeeGroupLookup
    {
        public IReadOnlyCollection<string> GetEmployeeGroupSids() => sids;
    }

    private sealed class Harness
    {
        public ScimDeprovisioningTests.SharedDeprovisionStore Store { get; } = new();
        public InMemoryAuditWriter Audit { get; } = new();
        public IDistributedClusterStateProvider Cluster { get; init; } = new InMemoryClusterStateProvider();
        public IOptionsMonitor<IdentityRealmsOptions> Options { get; init; } = new Autheris.Tests.Common.StaticOptionsMonitor<IdentityRealmsOptions>(new IdentityRealmsOptions());

        public ScimService NewReplica(params string[] privilegedSids)
        {
            var validator = new ScimGroupMembershipValidator(
                Audit,
                Cluster,
                Options,
                employeeGroupLookup: new EmployeeGroups(privilegedSids));
            var realm = new IdentityRealm(Realm, IdentityRealmKind.EntraWorkforce, issuers: ["https://issuer.example.org"]);
            return new ScimService(
                Store,
                new NoOpDeprovisioning(),
                membershipValidator: validator,
                realmRegistry: new FakeIdentityRealmRegistry(realm));
        }

        public void SeedGroup(string id, string sid, int members)
        {
            Store.SeedGroup(id, sid);
            for (var i = 1; i <= members; i++)
            {
                Store.SeedUser($"{id}-u{i}", Guid.NewGuid().ToString(), active: true);
                Store.Memberships.Add((id, $"{id}-u{i}"));
            }
        }

        public int MemberCount(string id) => Store.Memberships.Count(m => m.GroupId == id);
    }

    private static ScimPatchRequest Remove(params string[] userKeys) =>
        new([ScimSchemaUris.PatchOp], userKeys.Select(k => new ScimPatchOperation("remove", $"members[value eq \"{k}\"]", null)).ToList());

    [Fact]
    public async Task One_removal_from_a_small_privileged_group_is_applied()
    {
        var h = new Harness();
        h.SeedGroup("g1", GroupSid, members: 9);
        var svc = h.NewReplica(GroupSid);

        var result = await svc.PatchGroupAsync(Realm, "g1", Remove("g1-u1"));

        result.ShouldNotBeNull();
        h.MemberCount("g1").ShouldBe(8);
        h.Audit.Entries.ShouldNotContain(e => e.EventType == "SECURITY_MASS_MEMBERSHIP_REVOCATION_BLOCKED");
    }

    [Fact]
    public async Task Whole_small_privileged_group_below_the_minimum_is_applied()
    {
        var h = new Harness();
        h.SeedGroup("g1", GroupSid, members: 4);
        var svc = h.NewReplica(GroupSid);

        await svc.PatchGroupAsync(Realm, "g1", Remove("g1-u1", "g1-u2", "g1-u3", "g1-u4"));

        h.MemberCount("g1").ShouldBe(0);
    }

    [Fact]
    public async Task Many_single_removals_across_requests_are_quarantined_from_five()
    {
        var h = new Harness();
        h.SeedGroup("g1", GroupSid, members: 20);
        var svc = h.NewReplica(GroupSid);

        for (var i = 1; i <= 4; i++)
        {
            await svc.PatchGroupAsync(Realm, "g1", Remove($"g1-u{i}"));
        }

        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() => svc.PatchGroupAsync(Realm, "g1", Remove("g1-u5")));

        h.MemberCount("g1").ShouldBe(16);
        h.Audit.Entries.ShouldContain(e => e.EventType == "SECURITY_MASS_MEMBERSHIP_REVOCATION_BLOCKED");
        // The blocked change was not applied, so it is not counted: the same removal stays blocked and nothing is added up.
        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() => svc.PatchGroupAsync(Realm, "g1", Remove("g1-u5")));
    }

    [Fact]
    public async Task Removals_on_different_replicas_share_the_window()
    {
        var h = new Harness();
        h.SeedGroup("g1", GroupSid, members: 20);
        var replicaA = h.NewReplica(GroupSid);
        var replicaB = h.NewReplica(GroupSid);

        await replicaA.PatchGroupAsync(Realm, "g1", Remove("g1-u1", "g1-u2", "g1-u3"));
        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() =>
            replicaB.PatchGroupAsync(Realm, "g1", Remove("g1-u4", "g1-u5")));

        h.MemberCount("g1").ShouldBe(17);
    }

    [Fact]
    public async Task Five_removals_below_the_percentage_are_applied()
    {
        var h = new Harness();
        h.SeedGroup("g1", GroupSid, members: 100);
        var svc = h.NewReplica(GroupSid);

        await svc.PatchGroupAsync(Realm, "g1", Remove("g1-u1", "g1-u2", "g1-u3", "g1-u4", "g1-u5"));

        h.MemberCount("g1").ShouldBe(95);
    }

    [Fact]
    public async Task Mass_removal_from_a_group_that_is_not_privileged_is_applied()
    {
        var h = new Harness();
        h.SeedGroup("g1", OtherSid, members: 10);
        var svc = h.NewReplica(GroupSid);

        await svc.PatchGroupAsync(Realm, "g1", Remove("g1-u1", "g1-u2", "g1-u3", "g1-u4", "g1-u5", "g1-u6"));

        h.MemberCount("g1").ShouldBe(4);
    }

    [Fact]
    public async Task Deleting_a_privileged_group_with_many_members_is_quarantined_and_a_small_one_is_deleted()
    {
        var h = new Harness();
        h.SeedGroup("big", GroupSid, members: 6);
        h.SeedGroup("small", GroupSid + "0", members: 3);
        var svc = h.NewReplica(GroupSid, GroupSid + "0");

        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() => svc.DeleteGroupAsync(Realm, "big"));
        h.Store.Groups.ContainsKey("big").ShouldBeTrue();

        (await svc.DeleteGroupAsync(Realm, "small")).ShouldBeTrue();
        h.Store.Groups.ContainsKey("small").ShouldBeFalse();
    }

    [Fact]
    public async Task Changing_the_sid_of_a_privileged_group_counts_every_member_as_removed()
    {
        var h = new Harness();
        h.SeedGroup("g1", GroupSid, members: 6);
        var svc = h.NewReplica(GroupSid);

        var rename = new ScimPatchRequest(
            [ScimSchemaUris.PatchOp],
            [new ScimPatchOperation("replace", "objectSid", JsonSerializer.SerializeToElement(OtherSid))]);
        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() => svc.PatchGroupAsync(Realm, "g1", rename));
        h.Store.Groups["g1"].ObjectSid.ShouldBe(GroupSid);

        var put = new ScimGroup("g1", "g1", "g1", null, null, null, ObjectSid: OtherSid);
        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() => svc.UpdateGroupAsync(Realm, "g1", put));
        h.Store.Groups["g1"].ObjectSid.ShouldBe(GroupSid);
    }

    [Fact]
    public async Task Disabled_mass_change_protection_does_not_quarantine()
    {
        var options = new Autheris.Tests.Common.StaticOptionsMonitor<IdentityRealmsOptions>(
            new IdentityRealmsOptions { Scim = new ScimOptions { MassChangeProtection = { Enabled = false } } });
        var h = new Harness { Options = options };
        h.SeedGroup("g1", GroupSid, members: 10);

        await h.NewReplica(GroupSid).PatchGroupAsync(Realm, "g1", Remove("g1-u1", "g1-u2", "g1-u3", "g1-u4", "g1-u5", "g1-u6"));

        h.MemberCount("g1").ShouldBe(4);
    }

    [Fact]
    public async Task Unreachable_shared_counter_falls_back_to_the_single_request()
    {
        var h = new Harness { Cluster = new Autheris.Tests.Unit.Products.UnavailableCounterState(returnNull: true) };
        h.SeedGroup("g1", GroupSid, members: 20);
        var svc = h.NewReplica(GroupSid);

        await svc.PatchGroupAsync(Realm, "g1", Remove("g1-u1"));
        h.MemberCount("g1").ShouldBe(19);

        await Should.ThrowAsync<MassMembershipChangeQuarantineException>(() =>
            svc.PatchGroupAsync(Realm, "g1", Remove("g1-u2", "g1-u3", "g1-u4", "g1-u5", "g1-u6")));
        h.MemberCount("g1").ShouldBe(19);
    }
}

namespace Autheris.Tests.Unit.Identity;

using System;
using System.Collections.Generic;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Identity.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Tests.Unit.Security;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>SCIM identifiers of one realm cannot address identities of another realm; POST never overwrites an existing id.</summary>
[Trait("Category", "Security")]
public sealed class ScimRealmIsolationTests
{
    private static readonly System.Text.Json.JsonSerializerOptions Web = new(System.Text.Json.JsonSerializerDefaults.Web);
    private const string Workforce = "workforce";
    private const string Partner = "partner";
    private const string EmployeeSid = "S-1-5-21-1000-2000-3000-1001";
    private const string GroupSid = "S-1-5-21-1000-2000-3000-2101";

    private static ScimUser User(string? id, string? externalId = "ext", string? objectSid = null, bool active = true) =>
        new(id, externalId, "alice", "Alice", null, active, null, null, null, ObjectSid: objectSid);

    private static (ScimService Svc, ScimDeprovisioningTests.SharedDeprovisionStore Store) Create()
    {
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        var realms = new[]
        {
            new IdentityRealm(Workforce, IdentityRealmKind.EntraWorkforce, issuers: ["https://issuer.example.org"]),
            new IdentityRealm(Partner, IdentityRealmKind.GenericOidc, issuers: ["https://partner.example.org"])
        };
        var svc = new ScimService(
            store,
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance),
            realmRegistry: new FakeIdentityRealmRegistry(realms));
        return (svc, store);
    }

    [Theory]
    [InlineData("corp|alice")]
    [InlineData("|")]
    public async Task User_id_with_the_realm_separator_is_refused(string id)
    {
        var (svc, store) = Create();

        await Should.ThrowAsync<ValidationException>(() => svc.CreateUserAsync(Partner, User(id)));
        await Should.ThrowAsync<ValidationException>(() => svc.CreateUserAsync(Partner, User(null, externalId: id)));
        store.Users.ShouldBeEmpty();
    }

    [Fact]
    public async Task Group_id_with_the_realm_separator_is_refused()
    {
        var (svc, store) = Create();

        await Should.ThrowAsync<ValidationException>(() =>
            svc.CreateGroupAsync(Workforce, new ScimGroup("corp|admins", "e", "Admins", null, null, null, ObjectSid: GroupSid)));
        store.Groups.ShouldBeEmpty();
    }

    [Fact]
    public async Task Object_sid_is_refused_in_a_realm_that_cannot_own_it_and_accepted_in_a_workforce_realm()
    {
        var (svc, store) = Create();

        await Should.ThrowAsync<ValidationException>(() => svc.CreateUserAsync(Partner, User("p1", objectSid: EmployeeSid)));
        store.Users.ShouldBeEmpty();

        (await svc.CreateUserAsync(Workforce, User("w1", objectSid: EmployeeSid))).ObjectSid.ShouldBe(EmployeeSid);
    }

    [Fact]
    public async Task Object_sid_set_by_update_or_patch_is_checked_too()
    {
        var (svc, store) = Create();
        store.SeedUser("p1", Guid.NewGuid().ToString(), active: true);

        await Should.ThrowAsync<ValidationException>(() => svc.UpdateUserAsync(Partner, "p1", User("p1", objectSid: EmployeeSid)));
        var patch = System.Text.Json.JsonSerializer.Deserialize<ScimPatchRequest>(
            """{"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:autheris:2.0:User:objectSid","value":"S-1-5-21-1000-2000-3000-1001"}]}""",
            Web)!;
        await Should.ThrowAsync<ValidationException>(() => svc.PatchUserAsync(Partner, "p1", patch));
        store.Users["p1"].ObjectSid.ShouldBeNull();
    }

    [Fact]
    public async Task Deprovisioning_skips_the_bare_identifier_another_realm_holds()
    {
        var repo = Substitute.For<IIdentityStoreRepository>();
        repo.GetUserAsync(Workforce, "alice", Arg.Any<CancellationToken>())
            .Returns(User("alice", externalId: "ext-1", objectSid: EmployeeSid));
        repo.UserKeyExistsInOtherRealmAsync(Workforce, EmployeeSid, Arg.Any<CancellationToken>()).Returns(true);
        var revocation = new RecordingRevocation();
        var service = new IdentityDeprovisioningService(repo, revocation);

        await service.DeprovisionAndLockSubjectAsync(Workforce, "alice", "SCIM_DEPROVISION", "SCIM_DELETE");

        revocation.Subjects.ShouldContain(new Sid("workforce|alice"));
        revocation.Subjects.ShouldNotContain(new Sid(EmployeeSid));
        revocation.Subjects.ShouldContain(new Sid("alice"));
    }

    [Fact]
    public async Task Deprovisioning_never_revokes_a_bare_identifier_that_contains_the_separator()
    {
        var repo = new ScimDeprovisioningTests.SharedDeprovisionStore();
        repo.Users["corp|alice"] = User("corp|alice", externalId: "corp|alice");
        var revocation = new RecordingRevocation();
        var service = new IdentityDeprovisioningService(repo, revocation);

        await service.DeprovisionAndLockSubjectAsync(Partner, "corp|alice", "SCIM_DEPROVISION", "SCIM_DELETE");

        revocation.Subjects.ShouldBe([new Sid("partner|corp|alice")]);
    }

    [Fact]
    public async Task Post_on_an_existing_user_id_is_a_conflict_and_changes_nothing()
    {
        var (svc, store) = Create();
        store.SeedUser("u1", Guid.NewGuid().ToString(), active: true);
        var before = store.Users["u1"];

        var error = await Should.ThrowAsync<ScimUniquenessConflictException>(() =>
            svc.CreateUserAsync(Workforce, User("u1", active: false)));

        error.AttributeName.ShouldBe("id");
        store.Users["u1"].ShouldBe(before);
        store.Locks.ShouldBeEmpty();
    }

    [Fact]
    public async Task Post_on_an_existing_group_id_is_a_conflict_and_changes_nothing()
    {
        var (svc, store) = Create();
        store.SeedGroup("g1", GroupSid);
        store.Memberships.Add(("g1", "u1"));
        var before = store.Groups["g1"];

        var error = await Should.ThrowAsync<ScimUniquenessConflictException>(() =>
            svc.CreateGroupAsync(Workforce, new ScimGroup("g1", "e", "Other", [], null, null, ObjectSid: "S-1-5-21-1000-2000-3000-2999")));

        error.AttributeName.ShouldBe("id");
        store.Groups["g1"].ShouldBe(before);
        store.Memberships.ShouldContain(("g1", "u1"));
    }

    // ---- list paging ----

    [Fact]
    public async Task List_reports_the_real_total_and_clamps_count()
    {
        var repo = Substitute.For<IIdentityStoreRepository>();
        repo.CountUsersAsync(Workforce, Arg.Any<CancellationToken>()).Returns((int?)5000);
        repo.ListUsersAsync(Workforce, Arg.Any<int>(), Arg.Any<int>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(ci => (IReadOnlyList<ScimUser>)Enumerable.Range(0, ci.ArgAt<int>(2)).Select(i => User($"u{i}")).ToList());
        var svc = new ScimService(repo, new ScimGroupRemovalGuardTests.NoOpDeprovisioning());

        var page = await svc.ListUsersAsync(Workforce, startIndex: 1, count: 100_000);

        page.TotalResults.ShouldBe(5000);
        page.Resources.Count.ShouldBe(ScimService.MaxPageSize);
        page.ItemsPerPage.ShouldBe(ScimService.MaxPageSize);
        await repo.Received(1).ListUsersAsync(Workforce, 1, ScimService.MaxPageSize, Arg.Any<string?>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task List_with_count_zero_returns_only_the_total_and_negative_start_is_clamped()
    {
        var repo = Substitute.For<IIdentityStoreRepository>();
        repo.CountGroupsAsync(Workforce, Arg.Any<CancellationToken>()).Returns((int?)42);
        var svc = new ScimService(repo, new ScimGroupRemovalGuardTests.NoOpDeprovisioning());

        var page = await svc.ListGroupsAsync(Workforce, startIndex: -5, count: 0);

        page.TotalResults.ShouldBe(42);
        page.StartIndex.ShouldBe(1);
        page.Resources.ShouldBeEmpty();
        await repo.DidNotReceive().ListGroupsAsync(Arg.Any<string>(), Arg.Any<int>(), Arg.Any<int>(), Arg.Any<string?>(), Arg.Any<CancellationToken>());
    }

    private sealed class RecordingRevocation : IGrantRevocationService
    {
        public List<Sid> Subjects { get; } = [];

        public Task<GrantRevocationResult> RevokeAllForSubjectAsync(Sid subject, string reason, CancellationToken ct = default)
        {
            Subjects.Add(subject);
            return Task.FromResult(new GrantRevocationResult(0, 0, 0, 0, false));
        }
    }
}

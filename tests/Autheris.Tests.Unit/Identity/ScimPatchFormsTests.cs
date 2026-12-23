namespace Autheris.Tests.Unit.Identity;

using System;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Identity.Services;
using Autheris.Application.Identity.Validators;
using Autheris.Domain.Identity;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

/// <summary>PATCH forms of RFC 7644 as sent by Microsoft Entra ID and Okta: each is applied or answered with a scimType.</summary>
[Trait("Category", "Security")]
public sealed class ScimPatchFormsTests
{
    private const string Realm = "workforce";
    private const string GroupSid = "S-1-5-21-1000-2000-3000-2101";

    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private static ScimPatchRequest Patch(string json) =>
        JsonSerializer.Deserialize<ScimPatchRequest>(json, Web)!;

    private static (ScimService Svc, ScimDeprovisioningTests.SharedDeprovisionStore Store) Create(int members = 3)
    {
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.SeedGroup("g1", GroupSid);
        for (var i = 1; i <= members; i++)
        {
            store.SeedUser($"u{i}", Guid.NewGuid().ToString(), active: true);
            store.Memberships.Add(("g1", $"u{i}"));
        }

        store.SeedUser("u-new", Guid.NewGuid().ToString(), active: true);
        var realm = new IdentityRealm(Realm, IdentityRealmKind.EntraWorkforce, issuers: ["https://issuer.example.org"]);
        var svc = new ScimService(
            store,
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance),
            realmRegistry: new FakeIdentityRealmRegistry(realm));
        return (svc, store);
    }

    private static string[] Members(ScimDeprovisioningTests.SharedDeprovisionStore store) =>
        store.Memberships.Where(m => m.GroupId == "g1").Select(m => m.UserKey).Order().ToArray();

    // ---- group members ----

    [Fact]
    public async Task Entra_add_members_with_array_value()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"value":"u-new"}]}]}"""));
        Members(store).ShouldContain("u-new");
    }

    [Fact]
    public async Task Entra_remove_members_with_value_array()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"Remove","path":"members","value":[{"value":"u1"}]}]}"""));
        Members(store).ShouldBe(["u2", "u3"]);
    }

    [Fact]
    public async Task Okta_remove_with_member_filter_path()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"remove","path":"members[value eq \"u2\"]"}]}"""));
        Members(store).ShouldBe(["u1", "u3"]);
    }

    [Fact]
    public async Task Replace_with_path_members_replaces_the_whole_list()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"replace","path":"members","value":[{"value":"u1"},{"value":"u-new"}]}]}"""));
        Members(store).ShouldBe(["u-new", "u1"]);
    }

    [Fact]
    public async Task Replace_with_empty_members_removes_everyone()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"replace","path":"members","value":[]}]}"""));
        Members(store).ShouldBeEmpty();
    }

    [Fact]
    public async Task Remove_with_path_members_and_no_value_removes_everyone()
    {
        var (svc, store) = Create();
        store.Nesting.Add(("g1", "child"));
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"remove","path":"members"}]}"""));
        Members(store).ShouldBeEmpty();
        store.Nesting.ShouldBeEmpty();
    }

    [Fact]
    public async Task Pathless_object_value_with_members_is_applied()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"add","value":{"members":[{"value":"u-new"}]}}]}"""));
        Members(store).ShouldContain("u-new");

        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"replace","value":{"members":[{"value":"u1"}]}}]}"""));
        Members(store).ShouldBe(["u1"]);
    }

    [Fact]
    public async Task Single_member_object_instead_of_array_is_applied()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"add","path":"members","value":{"value":"u-new"}}]}"""));
        Members(store).ShouldContain("u-new");

        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"remove","path":"members","value":{"value":"u1"}}]}"""));
        Members(store).ShouldNotContain("u1");
    }

    [Fact]
    public async Task Display_name_and_external_id_are_replaced()
    {
        var (svc, store) = Create();
        await svc.PatchGroupAsync(Realm, "g1", Patch("""{"Operations":[{"op":"Replace","path":"displayName","value":"Renamed"},{"op":"Replace","path":"externalId","value":"ext-9"}]}"""));
        store.Groups["g1"].DisplayName.ShouldBe("Renamed");
        store.Groups["g1"].ExternalId.ShouldBe("ext-9");
    }

    [Theory]
    [InlineData("""{"Operations":[{"op":"replace","path":"description","value":"x"}]}""", ScimPatchErrorTypes.InvalidPath)]
    [InlineData("""{"Operations":[{"op":"move","path":"members","value":[{"value":"u1"}]}]}""", ScimPatchErrorTypes.InvalidSyntax)]
    [InlineData("""{"Operations":[{"op":"add","path":"members","value":"u1"}]}""", ScimPatchErrorTypes.InvalidValue)]
    [InlineData("""{"Operations":[{"op":"add","path":"members"}]}""", ScimPatchErrorTypes.InvalidValue)]
    [InlineData("""{"Operations":[{"op":"remove"}]}""", ScimPatchErrorTypes.NoTarget)]
    [InlineData("""{"Operations":[{"op":"add","path":"members[value eq \"u1\"]","value":[{"value":"u2"}]}]}""", ScimPatchErrorTypes.InvalidPath)]
    [InlineData("""{"Operations":[{"op":"remove","path":"members[type eq \"User\"]"}]}""", ScimPatchErrorTypes.InvalidPath)]
    [InlineData("""{"Operations":[{"op":"add","value":{"unknown":1}}]}""", ScimPatchErrorTypes.InvalidPath)]
    [InlineData("""{"Operations":[{"op":"replace","path":"displayName","value":""}]}""", ScimPatchErrorTypes.InvalidValue)]
    [InlineData("""{"Operations":[]}""", ScimPatchErrorTypes.InvalidSyntax)]
    public async Task Group_operation_that_cannot_be_applied_is_a_400_and_changes_nothing(string json, string scimType)
    {
        var (svc, store) = Create();

        var error = await Should.ThrowAsync<ScimPatchException>(() => svc.PatchGroupAsync(Realm, "g1", Patch(json)));

        error.ScimType.ShouldBe(scimType);
        Members(store).ShouldBe(["u1", "u2", "u3"]);
        store.Groups["g1"].DisplayName.ShouldBe("g1");
    }

    [Fact]
    public async Task One_unsupported_operation_rejects_the_whole_request()
    {
        var (svc, store) = Create();

        await Should.ThrowAsync<ScimPatchException>(() => svc.PatchGroupAsync(Realm, "g1", Patch(
            """{"Operations":[{"op":"remove","path":"members[value eq \"u1\"]"},{"op":"replace","path":"description","value":"x"}]}""")));

        Members(store).ShouldBe(["u1", "u2", "u3"]);
    }

    // ---- users ----

    private static async Task<ScimUser?> PatchUser(string json, bool active = true)
    {
        var (svc, store) = Create();
        store.Users["u1"] = store.Users["u1"] with { Active = active };
        return await svc.PatchUserAsync(Realm, "u1", Patch(json));
    }

    [Theory]
    [InlineData("""{"Operations":[{"op":"Replace","path":"active","value":"False"}]}""")]
    [InlineData("""{"Operations":[{"op":"replace","path":"active","value":false}]}""")]
    [InlineData("""{"Operations":[{"op":"replace","value":{"active":false}}]}""")]
    [InlineData("""{"Operations":[{"op":"replace","value":{"active":"False"}}]}""")]
    [InlineData("""{"Operations":[{"op":"Replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:active","value":"false"}]}""")]
    public async Task Every_form_of_active_false_deprovisions_the_user(string json)
    {
        var (svc, store) = Create();

        var result = await svc.PatchUserAsync(Realm, "u1", Patch(json));

        result!.Active.ShouldBeFalse();
        store.Locks.ShouldContain("u1");
    }

    [Fact]
    public async Task Okta_profile_update_with_read_only_attributes_is_applied()
    {
        var updated = await PatchUser("""{"Operations":[{"op":"replace","value":{"id":"u1","schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"displayName":"Alice B","userName":"alice.b","externalId":"00u-okta","emails":[{"value":"alice@example.org","primary":true,"type":"work"}]}}]}""");

        updated!.DisplayName.ShouldBe("Alice B");
        updated.UserName.ShouldBe("alice.b");
        updated.ExternalId.ShouldBe("00u-okta");
        updated.Email.ShouldBe("alice@example.org");
    }

    [Fact]
    public async Task Entra_email_filter_path_is_applied()
    {
        var updated = await PatchUser("""{"Operations":[{"op":"Replace","path":"emails[type eq \"work\"].value","value":"a@example.org"},{"op":"Replace","path":"displayName","value":"A"}]}""");

        updated!.Email.ShouldBe("a@example.org");
        updated.DisplayName.ShouldBe("A");
    }

    [Theory]
    [InlineData("""{"Operations":[{"op":"Replace","path":"bogusAttribute","value":"A"}]}""", ScimPatchErrorTypes.InvalidPath)]
    [InlineData("""{"Operations":[{"op":"Replace","path":"emails[type eq \"work\".value","value":"A"}]}""", ScimPatchErrorTypes.InvalidPath)]
    [InlineData("""{"Operations":[{"op":"Replace","path":"id","value":"A"}]}""", ScimPatchErrorTypes.Mutability)]
    [InlineData("""{"Operations":[{"op":"Remove","path":"groups"}]}""", ScimPatchErrorTypes.Mutability)]
    [InlineData("""{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}""", ScimPatchErrorTypes.InvalidValue)]
    [InlineData("""{"Operations":[{"op":"replace","path":"active"}]}""", ScimPatchErrorTypes.InvalidValue)]
    [InlineData("""{"Operations":[{"op":"remove","path":"active"}]}""", ScimPatchErrorTypes.Mutability)]
    [InlineData("""{"Operations":[{"op":"remove"}]}""", ScimPatchErrorTypes.NoTarget)]
    [InlineData("""{"Operations":[{"op":"copy","path":"active","value":true}]}""", ScimPatchErrorTypes.InvalidSyntax)]
    public async Task User_operation_that_cannot_be_applied_is_a_400(string json, string scimType)
    {
        var (svc, store) = Create();

        var error = await Should.ThrowAsync<ScimPatchException>(() => svc.PatchUserAsync(Realm, "u1", Patch(json)));

        error.ScimType.ShouldBe(scimType);
        store.Users["u1"].Active.ShouldBeTrue();
        store.Locks.ShouldBeEmpty();
    }

    // ---- attributes that are valid but not stored ----

    private const string EntraDeactivationWithUnstoredAttributes = """
        {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[
          {"op":"Replace","path":"name.givenName","value":"Alice"},
          {"op":"Replace","path":"name.familyName","value":"B"},
          {"op":"Replace","path":"name.formatted","value":"Alice B"},
          {"op":"Replace","path":"title","value":"Engineer"},
          {"op":"Add","path":"phoneNumbers[type eq \"work\"].value","value":"+49 1"},
          {"op":"Remove","path":"addresses[type eq \"work\"]"},
          {"op":"Replace","path":"preferredLanguage","value":"de"},
          {"op":"Replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"R&D"},
          {"op":"Replace","path":"urn:example:custom:2.0:User:badge","value":"7"},
          {"op":"Replace","path":"active","value":"False"}]}
        """;

    private const string OktaDeactivationWithUnstoredAttributes = """
        {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[
          {"op":"replace","value":{"active":false,"name":{"givenName":"Alice","familyName":"B"},"title":"Engineer",
            "phoneNumbers":[{"value":"+49 1","type":"work"}],"addresses":[],"preferredLanguage":"de",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"R&D"},
            "urn:example:custom:2.0:User":{"badge":"7"},"groups":[],"meta":{}}}]}
        """;

    [Theory]
    [InlineData(EntraDeactivationWithUnstoredAttributes)]
    [InlineData(OktaDeactivationWithUnstoredAttributes)]
    public async Task Unstored_attributes_do_not_block_a_deactivation_and_grants_are_revoked(string json)
    {
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.SeedUser("u1", Guid.NewGuid().ToString(), active: true);
        var revocation = new RecordingRevocation();
        var realm = new IdentityRealm(Realm, IdentityRealmKind.EntraWorkforce, issuers: ["https://issuer.example.org"]);
        var svc = new ScimService(
            store,
            new IdentityDeprovisioningService(store, revocation),
            realmRegistry: new FakeIdentityRealmRegistry(realm));

        var result = await svc.PatchUserAsync(Realm, "u1", Patch(json));

        result!.Active.ShouldBeFalse();
        store.Locks.ShouldContain("u1");
        revocation.Subjects.ShouldContain(new Autheris.Domain.Common.Sid("workforce|u1"));
    }

    [Fact]
    public async Task Unstored_attributes_are_skipped_and_the_supported_ones_are_applied()
    {
        var updated = await PatchUser("""{"Operations":[{"op":"Replace","path":"name.givenName","value":"A"},{"op":"Replace","path":"displayName","value":"Alice B"},{"op":"Remove","path":"title"}]}""");

        updated!.DisplayName.ShouldBe("Alice B");
    }

    [Fact]
    public async Task Group_patch_skips_extension_attributes_and_applies_the_members()
    {
        var (svc, store) = Create();

        await svc.PatchGroupAsync(Realm, "g1", Patch(
            """{"Operations":[{"op":"Replace","path":"urn:example:custom:2.0:Group:cost","value":"1"},{"op":"replace","value":{"urn:example:custom:2.0:Group":{"x":1}}},{"op":"remove","path":"members[value eq \"u1\"]"}]}"""));

        Members(store).ShouldBe(["u2", "u3"]);
    }

    private sealed class RecordingRevocation : Autheris.Application.Governance.Grants.IGrantRevocationService
    {
        public System.Collections.Generic.List<Autheris.Domain.Common.Sid> Subjects { get; } = [];

        public Task<Autheris.Application.Governance.Grants.GrantRevocationResult> RevokeAllForSubjectAsync(
            Autheris.Domain.Common.Sid subject, string reason, System.Threading.CancellationToken ct = default)
        {
            Subjects.Add(subject);
            return Task.FromResult(new Autheris.Application.Governance.Grants.GrantRevocationResult(1, 0, 0, 0, false));
        }
    }
}

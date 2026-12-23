namespace Autheris.Tests.Unit.Identity;

using System;
using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Identity.Services;
using Autheris.Domain.Identity;
using Autheris.Tests.Unit.Security;
using Shouldly;
using Xunit;

/// <summary>
/// A user stored before the identifier and objectSid rules existed can still be deactivated by PATCH and PUT: only the values a
/// request changes are validated.
/// </summary>
[Trait("Category", "Security")]
public sealed class ScimStoredValueDeactivationTests
{
    private const string Partner = "partner";
    private const string EmployeeSid = "S-1-5-21-1000-2000-3000-1001";
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private static (ScimService Svc, ScimDeprovisioningTests.SharedDeprovisionStore Store) Create(ScimUser stored)
    {
        var store = new ScimDeprovisioningTests.SharedDeprovisionStore();
        store.Users[stored.UserKey] = stored;
        var realm = new IdentityRealm(Partner, IdentityRealmKind.GenericOidc, issuers: ["https://partner.example.org"]);
        var svc = new ScimService(
            store,
            new IdentityDeprovisioningService(store, Autheris.Tests.Unit.TestSupport.NoOpGrantRevocation.Instance),
            realmRegistry: new FakeIdentityRealmRegistry(realm));
        return (svc, store);
    }

    private static ScimUser Legacy(string? externalId = "auth0|5f1", string? objectSid = null, string? entra = null) =>
        new("u1", externalId, "alice", "Alice", null, true, null, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow,
            ObjectSid: objectSid, EntraObjectId: entra);

    private static ScimPatchRequest Patch(string json) => JsonSerializer.Deserialize<ScimPatchRequest>(json, Web)!;

    [Fact]
    public async Task Patch_active_false_deactivates_a_user_whose_stored_external_id_has_the_separator()
    {
        var (svc, store) = Create(Legacy());

        var result = await svc.PatchUserAsync(Partner, "u1", Patch("""{"Operations":[{"op":"replace","path":"active","value":false}]}"""));

        result!.Active.ShouldBeFalse();
        store.Locks.ShouldContain("u1");
    }

    [Fact]
    public async Task Patch_active_false_deactivates_a_user_whose_stored_object_sid_the_realm_cannot_own()
    {
        var (svc, store) = Create(Legacy(externalId: "ext", objectSid: EmployeeSid));

        var result = await svc.PatchUserAsync(Partner, "u1", Patch("""{"Operations":[{"op":"Replace","path":"active","value":"False"}]}"""));

        result!.Active.ShouldBeFalse();
        store.Locks.ShouldContain("u1");
    }

    [Fact]
    public async Task Put_active_false_with_the_stored_values_deactivates_the_user()
    {
        var (svc, store) = Create(Legacy(objectSid: EmployeeSid, entra: "not-a-guid"));

        var result = await svc.UpdateUserAsync(Partner, "u1", Legacy(objectSid: EmployeeSid, entra: "not-a-guid") with { Active = false });

        result!.Active.ShouldBeFalse();
        store.Locks.ShouldContain("u1");
    }

    [Fact]
    public async Task A_value_the_request_changes_is_still_validated()
    {
        var (svc, store) = Create(Legacy());

        await Should.ThrowAsync<ValidationException>(() => svc.PatchUserAsync(
            Partner, "u1", Patch("""{"Operations":[{"op":"replace","path":"externalId","value":"other|1"},{"op":"replace","path":"active","value":false}]}""")));
        await Should.ThrowAsync<ValidationException>(() => svc.PatchUserAsync(
            Partner, "u1", Patch("""{"Operations":[{"op":"replace","path":"urn:ietf:params:scim:schemas:extension:autheris:2.0:User:objectSid","value":"S-1-5-21-1000-2000-3000-1002"}]}""")));
        await Should.ThrowAsync<ValidationException>(() => svc.UpdateUserAsync(
            Partner, "u1", Legacy(externalId: "other|1") with { Active = false }));

        store.Users["u1"].Active.ShouldBeTrue();
        store.Locks.ShouldBeEmpty();
    }
}

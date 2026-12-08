namespace Autheris.Tests.Unit.Governance.Grants;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Grants;
using Autheris.Application.Governance.Grants;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>The per-view field whitelist of the grant list: every view emits exactly its key set, never a field of a wider view.</summary>
[Collection("IndividualGrantLimits")]
public sealed class GrantProjectionTests : IDisposable
{
    // A legacy permanent individual grant is clamped at read time only while a limit is configured.
    public GrantProjectionTests() => IndividualGrantLimits.Configure(TimeSpan.FromDays(180), TimeSpan.FromDays(30), TimeSpan.FromDays(365));

    public void Dispose() => IndividualGrantLimits.Reset();

    private static readonly DateTimeOffset Now = new(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    private static readonly string[] BaseKeys =
        ["id", "objectId", "grantKind", "effect", "granteeRef", "validFrom", "validTo", "effectiveValidTo", "isActive", "targetColumns", "description"];

    private static readonly string[] OwnerKeys =
        ["approvedBy", "grantSource", "consentRequestId", "operations", "rowFilterIds", "renewalCount", "clamped", "message"];

    private static readonly string[] AuditKeys = ["revokedAt", "revokeReason", "grantRecordSeq", "profileAssignmentId"];

    private static readonly GrantProvisioningDto Provisioning = new("databricks:uc", "APPLIED", null, Now);

    /// <summary>A grant with every optional value set, so a missing key can only come from the projection.</summary>
    private static Consent FullGrant(PermissionGrantKind kind = PermissionGrantKind.Data) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = new TableIdentifier("sales", "dbo", "orders"),
        TenantId = new TenantId("tenant-a"),
        ConsentRequestId = Guid.NewGuid(),
        GranteeType = GranteeType.User,
        GranteeSid = new Sid("user:alice"),
        CreatedBySid = new Sid("user:approver"),
        ValidFrom = Now.AddDays(-10),
        ValidTo = DateTimeOffset.MaxValue,
        IsRevoked = true,
        RevokedAt = Now.AddDays(-1),
        RevokeReason = "left the project",
        RenewalCount = 2,
        GrantSource = ConsentGrantSource.Owner,
        GrantKind = kind,
        TargetColumns = ["email"],
        GrantRecordSeq = 42,
        ProfileAssignmentId = Guid.NewGuid(),
        Description = "quarterly reporting",
        ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }],
        RowFilters = [new ConsentRowFilter { ColumnName = "region", ValueJson = "[\"SECRET-EU\"]" }]
    };

    private static List<string> Keys(GrantListItem item) =>
        JsonDocument.Parse(JsonSerializer.Serialize(item, Web)).RootElement.EnumerateObject().Select(static p => p.Name).ToList();

    private static List<string> KeysFor(GrantListView view, Consent? grant = null) =>
        Keys(GrantProjection.Project(grant ?? FullGrant(), view, Now, 200, Provisioning));

    [Fact]
    public void Self_emits_exact_key_set() => KeysFor(GrantListView.Self).ShouldBe(BaseKeys, ignoreOrder: true);

    [Fact]
    public void TableOwner_emits_exact_key_set() => KeysFor(GrantListView.TableOwner).ShouldBe([.. BaseKeys, .. OwnerKeys], ignoreOrder: true);

    [Fact]
    public void DomainOwner_emits_exact_key_set() => KeysFor(GrantListView.DomainOwner).ShouldBe([.. BaseKeys, .. OwnerKeys], ignoreOrder: true);

    [Fact]
    public void ConsentReviewer_emits_exact_key_set() => KeysFor(GrantListView.ConsentReviewer).ShouldBe([.. BaseKeys, .. OwnerKeys], ignoreOrder: true);

    [Fact]
    [Trait("Category", "Security")]
    public void ServicePrincipal_view_exact_key_set() =>
        KeysFor(GrantListView.ServicePrincipal).ShouldBe([.. BaseKeys, "grantSource", "grantRecordSeq"], ignoreOrder: true);

    [Fact]
    public void ServicePrincipal_emits_exact_key_set() =>
        KeysFor(GrantListView.ServicePrincipal).ShouldBe([.. BaseKeys, "grantSource", "grantRecordSeq"], ignoreOrder: true);

    [Fact]
    public void Auditor_emits_exact_key_set() =>
        KeysFor(GrantListView.Auditor).ShouldBe([.. BaseKeys, .. OwnerKeys, .. AuditKeys], ignoreOrder: true);

    [Fact]
    public void Admin_emits_exact_key_set() =>
        KeysFor(GrantListView.Admin).ShouldBe([.. BaseKeys, .. OwnerKeys, .. AuditKeys, "provisioning"], ignoreOrder: true);

    [Fact]
    [Trait("Category", "Security")]
    public void Self_view_has_no_owner_or_audit_fields()
    {
        var keys = KeysFor(GrantListView.Self);

        keys.ShouldNotContain(k => OwnerKeys.Contains(k) || AuditKeys.Contains(k) || k == "provisioning");
        var json = JsonSerializer.Serialize(GrantProjection.Project(FullGrant(), GrantListView.Self, Now, 200, Provisioning), Web);
        json.ShouldNotContain("SECRET-EU");
        json.ShouldNotContain("user:approver");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Owner_view_has_no_audit_or_provisioning_fields()
    {
        foreach (var view in new[] { GrantListView.TableOwner, GrantListView.DomainOwner, GrantListView.ConsentReviewer })
        {
            KeysFor(view).ShouldNotContain(k => AuditKeys.Contains(k) || k == "provisioning", view.ToString());
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Auditor_view_has_no_provisioning() => KeysFor(GrantListView.Auditor).ShouldNotContain("provisioning");

    [Fact]
    [Trait("Category", "Security")]
    public void Provisioning_only_in_admin_view()
    {
        foreach (var view in Enum.GetValues<GrantListView>())
        {
            var hasProvisioning = KeysFor(view).Contains("provisioning");
            hasProvisioning.ShouldBe(view == GrantListView.Admin, view.ToString());
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Unknown_view_falls_back_to_base_set() => KeysFor((GrantListView)99).ShouldBe(BaseKeys, ignoreOrder: true);

    [Fact]
    [Trait("Category", "Security")]
    public void ServicePrincipal_has_no_approver_request_or_revocation_detail()
    {
        var keys = KeysFor(GrantListView.ServicePrincipal);

        keys.Intersect(new[] { "approvedBy", "consentRequestId", "message", "revokedAt", "revokeReason", "profileAssignmentId" }).ShouldBeEmpty();
    }

    [Fact]
    public void GrantKind_and_effect_are_upper_snake()
    {
        var unmask = GrantProjection.Project(FullGrant(PermissionGrantKind.Unmask), GrantListView.Self, Now, 200, null);
        var deny = GrantProjection.Project(new Consent
        {
            TableIdentifier = new TableIdentifier("sales", "dbo", "orders"),
            Effect = ConsentEffect.Deny,
            GranteeType = GranteeType.ServicePrincipal,
            GranteeSid = new Sid("sp:1"),
            ValidFrom = Now.AddDays(-1),
            ValidTo = Now.AddDays(1)
        }, GrantListView.Self, Now, 200, null);

        unmask.GrantKind.ShouldBe("UNMASK");
        deny.GrantKind.ShouldBe("DATA");
        deny.Effect.ShouldBe("DENY");
        deny.GranteeRef.Type.ShouldBe("SERVICE_PRINCIPAL");
    }

    [Fact]
    public void GranteeRef_is_object()
    {
        var json = JsonDocument.Parse(JsonSerializer.Serialize(GrantProjection.Project(FullGrant(), GrantListView.Self, Now, 200, null), Web)).RootElement;

        var grantee = json.GetProperty("granteeRef");
        grantee.ValueKind.ShouldBe(JsonValueKind.Object);
        grantee.GetProperty("type").GetString().ShouldBe("USER");
        grantee.GetProperty("id").GetString().ShouldBe("user:alice");
        json.TryGetProperty("grantee", out _).ShouldBeFalse();
        json.TryGetProperty("table", out _).ShouldBeFalse();
        json.TryGetProperty("granteeType", out _).ShouldBeFalse();
    }

    [Fact]
    public void Owner_operations_are_upper_snake_and_cover_unmask_read_and_write()
    {
        var unmask = GrantProjection.Project(FullGrant(PermissionGrantKind.Unmask), GrantListView.TableOwner, Now, 200, null);
        var read = GrantProjection.Project(FullGrant(), GrantListView.TableOwner, Now, 200, null);
        var write = FullGrant();
        write.ColumnRules = [];
        write.WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.ExecuteWrite, [], WriteRowScope.OwnRows)];
        var writeItem = GrantProjection.Project(write, GrantListView.TableOwner, Now, 200, null);

        unmask.Operations.ShouldBe(["UNMASK"]);
        read.Operations.ShouldBe(["READ"]);
        writeItem.Operations.ShouldBe(["EXECUTE_WRITE"]);
    }

    [Fact]
    public void Clamped_grant_carries_the_clamp_message_only_in_owner_views()
    {
        var owner = GrantProjection.Project(FullGrant(), GrantListView.TableOwner, Now, 200, null);
        var self = GrantProjection.Project(FullGrant(), GrantListView.Self, Now, 200, null);

        owner.Clamped.ShouldBe(true);
        owner.Message.ShouldNotBeNull().ShouldContain("treated as expiring at");
        self.Clamped.ShouldBeNull();
        self.Message.ShouldBeNull();
    }

    [Fact]
    public void Row_filter_ids_never_carry_values()
    {
        var json = JsonSerializer.Serialize(GrantProjection.Project(FullGrant(), GrantListView.Admin, Now, 200, null), Web);

        json.ShouldNotContain("SECRET-EU");
        json.ShouldContain("rowFilterIds");
    }

    [Fact]
    public void Description_goes_through_the_output_filter()
    {
        var grant = FullGrant();
        grant.Description = new string('x', 500);

        var item = GrantProjection.Project(grant, GrantListView.Self, Now, 40, null);

        item.Description.ShouldBe(Autheris.Domain.Security.ConsentDescriptionText.ForOutput(grant.Description, 40));
    }
}

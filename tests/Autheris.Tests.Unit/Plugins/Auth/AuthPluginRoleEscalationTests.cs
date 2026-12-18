namespace Autheris.Tests.Unit.Plugins.Auth;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Plugins.Auth;
using Autheris.Domain.Common;
using Autheris.Domain.Options.Plugins;
using Autheris.Domain.Plugins.Auth;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class AuthPluginRoleEscalationTests
{
    private static PluginSecurityContext CreateTestContext() =>
        new()
        {
            UserSid = new Sid("user-1"),
            GroupSids = new HashSet<Sid>(),
            ExistingRoles = new HashSet<string>(),
            Claims = [],
            AuthenticationScheme = "Bearer"
        };

    [Theory]
    [InlineData("ClusterAdmin")]
    [InlineData("clusteradmin")]
    [InlineData("CLUSTERADMIN")]
    [InlineData("GovernanceAdmin")]
    [InlineData("governanceadmin")]
    [InlineData("TenantAdmin")]
    [InlineData("tenantadmin")]
    public void Sanitize_WhenProhibitedRolesSupplied_StripsThemAndEmitsAlert(string prohibitedRole)
    {
        var options = new AuthPluginOptions { AllowedRoles = ["LegitimateRole"] };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var rawResult = new PluginRoleEnrichmentResult(
            addedRoles: [prohibitedRole, "LegitimateRole"],
            addedGroupSids: [new Sid("S-1-5-21-1-2-3-1000")]);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedRoles.ShouldNotContain(prohibitedRole);
        sanitized.AddedRoles.ShouldContain("LegitimateRole");
        sanitized.AddedRoles.Count.ShouldBe(1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("TenantAdmin")]
    [InlineData("FilterAdmin")]
    [InlineData("FilterSync")]
    [InlineData("CallerAttributeApprover")]
    [InlineData("CallerAttributeInspector")]
    [InlineData("CatalogArtifactUploader")]
    [InlineData("DataProductAdmin")]
    [InlineData("DataProductSync")]
    [InlineData("ConsentReviewer")]
    [InlineData("tenant-1:ConsentReviewer")]
    [InlineData("DbtAdmin")]
    [InlineData("SCIM_PROVISIONER")]
    [InlineData("scim_provisioner")]
    [InlineData("SchemaPublisher")]
    [InlineData("SecurityAuditor")]
    [InlineData("MetricsScraper")]
    [InlineData("BreakGlassOperator")]
    [InlineData("CLUSTER_ADMIN")]
    [InlineData("cluster_admin")]
    [InlineData("Cluster-Admin")]
    [InlineData("tenantadmin")]
    [InlineData("admin")]
    [InlineData("governance:simulate")]
    [InlineData("governance:admin")]
    [InlineData("tenant-1:FilterAdmin")]
    [InlineData("tenant-1:GovernanceAdmin")]
    [InlineData("a:b:ClusterAdmin")]
    public void Sanitize_PrivilegedApproverAndSodRoles_AreStripped(string privilegedRole)
    {
        var guard = new AuthPluginRoleEscalationGuard(
            new AuthPluginOptions { AllowedRoles = ["LegitimateRole"] },
            Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(),
            NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var sanitized = guard.Sanitize(
            "test-plugin",
            new PluginRoleEnrichmentResult(addedRoles: [privilegedRole, "LegitimateRole"]),
            CreateTestContext());

        sanitized.AddedRoles.ShouldNotContain(privilegedRole);
        sanitized.AddedRoles.ShouldContain("LegitimateRole");
        sanitized.AddedRoles.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void IsProhibitedRole_ChecksTenantPrefixedFormsAndKeepsBusinessRoles()
    {
        var guard = new AuthPluginRoleEscalationGuard(new AuthPluginOptions(), Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        guard.IsProhibitedRole("tenant-1:FilterAdmin").ShouldBeTrue();
        guard.IsProhibitedRole(" tenantadmin ").ShouldBeTrue();
        guard.IsProhibitedRole("Analyst").ShouldBeFalse();
        guard.IsProhibitedRole("BillingViewer").ShouldBeFalse();
        guard.IsProhibitedRole("support.tier-1").ShouldBeFalse();
    }

    [Fact]
    public void Sanitize_WhenConfiguredProhibitedRoles_StripsCustomProhibitedRole()
    {
        var options = new AuthPluginOptions
        {
            ProhibitedRoles = ["CustomSuperuser", "RootOperator"],
            AllowedRoles = ["RegularUser"]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var rawResult = new PluginRoleEnrichmentResult(
            addedRoles: ["CustomSuperuser", "RootOperator", "RegularUser"]);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedRoles.ShouldNotContain("CustomSuperuser");
        sanitized.AddedRoles.ShouldNotContain("RootOperator");
        sanitized.AddedRoles.ShouldContain("RegularUser");
        sanitized.AddedRoles.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("tenant:admin")]
    [InlineData("role:with:colon")]
    [InlineData("role;with;semicolon")]
    [InlineData("role/with/slash")]
    [InlineData("role with space")]
    [InlineData("role\0withnull")]
    [InlineData("role\r\nwithnewline")]
    public void Sanitize_WhenRoleContainsInvalidCharacters_StripsRole(string invalidRole)
    {
        var options = new AuthPluginOptions { AllowedRoles = ["Valid-Role.1_A"] };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var rawResult = new PluginRoleEnrichmentResult(
            addedRoles: [invalidRole, "Valid-Role.1_A"]);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedRoles.ShouldNotContain(invalidRole);
        sanitized.AddedRoles.ShouldContain("Valid-Role.1_A");
        sanitized.AddedRoles.Count.ShouldBe(1);
    }

    [Fact]
    public void Sanitize_WhenRoleExceeds128Chars_StripsRole()
    {
        string longRole = new('a', 129);
        string okRole = new('b', 128);
        var options = new AuthPluginOptions { AllowedRoles = [okRole] };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var rawResult = new PluginRoleEnrichmentResult(addedRoles: [longRole, okRole]);
        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedRoles.ShouldNotContain(longRole);
        sanitized.AddedRoles.ShouldContain(okRole);
        sanitized.AddedRoles.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("s-1-5-18")]
    [InlineData("S-1-5-19")]
    [InlineData("S-1-5-20")]
    [InlineData("S-1-5-32-544")]
    [InlineData("s-1-5-32-544")]
    [InlineData("S-1-5-32-545")]
    public void Sanitize_WhenReservedSystemSidsSupplied_StripsThemAndEmitsAlert(string systemSid)
    {
        var options = new AuthPluginOptions
        {
            AllowedRoles = ["Reader"],
            AllowedGroupSidPrefixes = ["S-1-5-21-12345-67890-12345-"]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var validSid = new Sid("S-1-5-21-12345-67890-12345-1001");
        var rawResult = new PluginRoleEnrichmentResult(
            addedRoles: ["Reader"],
            addedGroupSids: [new Sid(systemSid), validSid]);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedGroupSids.ShouldNotContain(new Sid(systemSid));
        sanitized.AddedGroupSids.ShouldContain(validSid);
        sanitized.AddedGroupSids.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("S-1")]
    [InlineData("S-1-")]
    [InlineData("S-1-ABC")]
    [InlineData("not a sid or guid!")]
    public void Sanitize_WhenInvalidSidStructure_StripsSid(string malformedSid)
    {
        var options = new AuthPluginOptions
        {
            AllowedRoles = ["Reader"],
            AllowedGroupSidPrefixes = ["S-1-5-21-100-200-300-"]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var validSid = new Sid("S-1-5-21-100-200-300-400");
        var rawResult = new PluginRoleEnrichmentResult(
            addedRoles: ["Reader"],
            addedGroupSids: [new Sid(malformedSid), validSid]);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedGroupSids.ShouldNotContain(new Sid(malformedSid));
        sanitized.AddedGroupSids.ShouldContain(validSid);
        sanitized.AddedGroupSids.Count.ShouldBe(1);
    }

    [Fact]
    public void Sanitize_WhenRolesExceedMaxQuota_TruncatesToMaxRoles()
    {
        var roles = Enumerable.Range(1, 10).Select(i => $"Role_{i}").ToList();
        var options = new AuthPluginOptions { MaxEnrichedRolesPerCaller = 5, AllowedRoles = roles };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var rawResult = new PluginRoleEnrichmentResult(addedRoles: roles);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedRoles.Count.ShouldBe(5);
        sanitized.AddedRoles.ShouldBe(roles.Take(5));
    }

    [Fact]
    public void Sanitize_WhenGroupSidsExceedMaxQuota_TruncatesToMaxSids()
    {
        var options = new AuthPluginOptions
        {
            MaxEnrichedGroupSidsPerCaller = 4,
            AllowedGroupSidPrefixes = ["S-1-5-21-1-2-3-"]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var sids = Enumerable.Range(1, 10).Select(i => new Sid($"S-1-5-21-1-2-3-{i}")).ToList();
        var rawResult = new PluginRoleEnrichmentResult(addedGroupSids: sids);

        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedGroupSids.Count.ShouldBe(4);
        sanitized.AddedGroupSids.ShouldBe(sids.Take(4));
    }

    [Fact]
    public void Sanitize_WhenValidRolesAndSids_PreservesThem()
    {
        var roles = new[] { "BillingViewer", "DataScientist", "support.tier-1" };
        var sids = new[] { new Sid("S-1-5-21-100-200-300-400"), new Sid("b3f68481-9b6d-4952-ba64-07d06eec4e1f") };
        var options = new AuthPluginOptions
        {
            AllowedRoles = [.. roles],
            AllowedGroupSidPrefixes = ["S-1-5-21-100-200-300-", "b3f68481-9b6d-4952-ba64-07d06eec4e1f"]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, Autheris.Tests.Unit.Security.NullFake.Create<Autheris.Application.Audit.IAuditWriter>(), NullLogger<AuthPluginRoleEscalationGuard>.Instance);

        var rawResult = new PluginRoleEnrichmentResult(roles, sids);
        var sanitized = guard.Sanitize("test-plugin", rawResult, CreateTestContext());

        sanitized.AddedRoles.Count.ShouldBe(3);
        sanitized.AddedGroupSids.Count.ShouldBe(2);
    }
}

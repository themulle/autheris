namespace Autheris.Tests.Unit.Plugins.Auth;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Plugins.Auth;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options.Plugins;
using Autheris.Domain.Plugins.Auth;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class AuthPluginAllowlistSecurityTests
{
    private static PluginSecurityContext Context() =>
        new()
        {
            TenantId = new TenantId("tenant-1"),
            UserSid = new Sid("S-1-5-21-1-2-3-1001"),
            GroupSids = new HashSet<Sid>(),
            ExistingTenantRoles = new HashSet<string>(),
            Claims = [],
            AuthenticationScheme = "Bearer"
        };

    [Fact]
    public void Sanitize_WithDefaultEmptyAllowlists_StripsUnlistedGroupSidsAndRolesAndAudits()
    {
        var auditWriter = new RecordingAuditWriter();
        var guard = new AuthPluginRoleEscalationGuard(
            new AuthPluginOptions(),
            NullLogger<AuthPluginRoleEscalationGuard>.Instance,
            auditWriter);

        var raw = new PluginRoleEnrichmentResult(
            addedRoles: ["BillingViewer"],
            addedGroupSids:
            [
                new Sid("S-1-5-21-100-200-300-1001"),
                new Sid("b3f68481-9b6d-4952-ba64-07d06eec4e1f")
            ]);

        var sanitized = guard.Sanitize("untrusted-plugin", raw, Context());

        sanitized.AddedRoles.ShouldBeEmpty();
        sanitized.AddedGroupSids.ShouldBeEmpty();
        auditWriter.Entries.ShouldContain(e =>
            e.EventType == AuthPluginAuditEventTypes.RoleEscalationAttempt &&
            e.Decision == "DENY" &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains("UnlistedRole", StringComparison.Ordinal) &&
            e.DetailsJson.Contains("BillingViewer", StringComparison.Ordinal));
        auditWriter.Entries.ShouldContain(e =>
            e.EventType == AuthPluginAuditEventTypes.SystemSidAttempt &&
            e.Decision == "DENY" &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains("UnlistedGroupSid", StringComparison.Ordinal) &&
            e.DetailsJson.Contains("S-1-5-21-100-200-300-1001", StringComparison.Ordinal));
    }

    [Fact]
    public void Sanitize_WithAllowlistedPrefixes_EnforcesSegmentBoundaryAndIgnoresOverbroadPrefixes()
    {
        var auditWriter = new RecordingAuditWriter();
        var options = new AuthPluginOptions
        {
            AllowedGroupSidPrefixes =
            [
                "S-1-5-21-100-200-300",
                "S-1-5",
                "b3f68481-9b6d-4952-ba64-07d06eec4e1f"
            ]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, NullLogger<AuthPluginRoleEscalationGuard>.Instance, auditWriter);

        var raw = new PluginRoleEnrichmentResult(
            addedGroupSids:
            [
                new Sid("S-1-5-21-100-200-300-1001"),
                new Sid("S-1-5-21-100-200-300999"),
                new Sid("S-1-5-21-999-999-999-1"),
                new Sid("b3f68481-9b6d-4952-ba64-07d06eec4e1f")
            ]);

        var sanitized = guard.Sanitize("ad-plugin", raw, Context());

        sanitized.AddedGroupSids.ShouldBe(
        [
            new Sid("S-1-5-21-100-200-300-1001"),
            new Sid("b3f68481-9b6d-4952-ba64-07d06eec4e1f")
        ]);
        auditWriter.Entries.Count.ShouldBe(2);
    }

    [Fact]
    public void Sanitize_ProhibitedDenyListStillOverridesAllowedRoles()
    {
        var auditWriter = new RecordingAuditWriter();
        var options = new AuthPluginOptions
        {
            AllowedRoles = ["ClusterAdmin", "TenantAdmin", "Analyst"]
        };
        var guard = new AuthPluginRoleEscalationGuard(options, NullLogger<AuthPluginRoleEscalationGuard>.Instance, auditWriter);

        var raw = new PluginRoleEnrichmentResult(addedRoles: ["ClusterAdmin", "cluster_admin", "TenantAdmin", "Analyst"]);

        var sanitized = guard.Sanitize("role-plugin", raw, Context());

        sanitized.AddedRoles.ShouldBe(["Analyst"]);
        auditWriter.Entries.Count.ShouldBe(3);
    }

    private sealed class RecordingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }
}

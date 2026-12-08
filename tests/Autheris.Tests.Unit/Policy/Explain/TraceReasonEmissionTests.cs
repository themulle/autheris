namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Plugins.Auth;
using Autheris.Domain.Security;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>Enforcement appends the trace reason codes next to the artifacts it writes, and nothing else changes.</summary>
public sealed class TraceReasonEmissionTests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly TableIdentifier Acl = new("default", "dbo", "acl");

    private static TableAccessQuery Query() => new(
        new Sid("S-1-5-21-1"), Tenant, new HashSet<Sid>(), new HashSet<string>(), TraceFixtures.Table("id", "name"));

    [Fact]
    public async Task AccessProfileRowScope_Applied_AppendsReasonWithProfileId()
    {
        var filter = new VirtualFilter
        {
            TenantId = Tenant,
            Name = "region_acl",
            Source = "default",
            EvaluationMode = RowPolicyEvaluationMode.Live,
            KeyColumns = ["acl.id"],
            Parameters = [new RowPolicyParameter("tag", RowPolicyParameterType.String)],
            Structured = new StructuredFilterDefinition
            {
                From = Acl,
                FromAlias = "acl",
                Where = [new FilterCondition("acl.tag", FilterConditionOperator.Eq, ":tag")]
            }
        };
        var profile = new AccessProfile
        {
            ProfileId = "prof-1",
            Name = "p",
            TenantId = Tenant,
            TargetTables = ["*.*"],
            RowScope = [new GrantRowScopeEntry("region_acl", new Dictionary<string, JsonElement> { ["tag"] = JsonSerializer.SerializeToElement("EU") })]
        };
        var compiler = new RowScopeCompiler(
            new FixedSnapshots(new VirtualFilterSnapshot(1, [filter], [])),
            new StructuredFilterSqlBuilder(),
            rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer()));
        var before = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear), ("name", ColumnAccessLevel.Clear));

        var after = await TableAccessPolicy.ApplyAccessProfileRowScopesAsync(before, Query(), [profile], compiler, null, CancellationToken.None);

        after.IsAllowed.ShouldBeTrue();
        after.Reasons.ShouldContain(new DecisionReason(DecisionStep.Narrowing, TraceReasonCodes.AccessProfileRowScope, "AccessProfile", "prof-1"));
        after.Reasons.Count.ShouldBe(before.Reasons.Count + 1);
    }

    [Fact]
    public async Task AccessProfileRowScope_WithoutScope_AddsNoReason()
    {
        var profile = new AccessProfile { ProfileId = "prof-2", Name = "p", TenantId = Tenant, TargetTables = ["*.*"] };
        var before = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear));

        var after = await TableAccessPolicy.ApplyAccessProfileRowScopesAsync(before, Query(), [profile], null, null, CancellationToken.None);

        after.ShouldBeSameAs(before);
    }

    [Fact]
    public async Task AuthorizationHook_Restrict_AppendsReasonWithoutHookName()
    {
        var host = new FakeHost(PluginAuthorizationResult.Restrict(["name"], hookName: "secret-hook"));
        var before = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear), ("name", ColumnAccessLevel.Clear));

        var after = await TableAccessPolicy.ApplyAuthorizationHooksAsync(before, Query(), host, CancellationToken.None);

        after.GetColumnAccess("name").ShouldBe(ColumnAccessLevel.Deny);
        var reason = after.Reasons.Single(r => r.Code == TraceReasonCodes.AuthorizationHook);
        reason.Step.ShouldBe(DecisionStep.Narrowing);
        reason.SourceId.ShouldBeNull();
        after.Reasons.ShouldAllBe(r => r.SourceId != "secret-hook");
    }

    [Fact]
    public async Task AuthorizationHook_Allow_AddsNoReason()
    {
        var before = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear));

        var after = await TableAccessPolicy.ApplyAuthorizationHooksAsync(before, Query(), new FakeHost(PluginAuthorizationResult.Allow()), CancellationToken.None);

        after.Reasons.ShouldBeEmpty();
    }

    private sealed class FixedSnapshots(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);

        public void Invalidate()
        {
        }
    }

    private sealed class FakeHost(PluginAuthorizationResult result) : IAuthPluginHost
    {
        public bool HasRoleProviders => false;

        public bool HasCallerAttributeProviders => false;

        public bool HasAuthorizationHooks => true;

        public int LoadPluginsFromDirectory(string directoryPath) => 0;

        public ValueTask<PluginRoleEnrichmentExecutionResult> EnrichRolesAsync(PluginSecurityContext context, CancellationToken ct) =>
            ValueTask.FromResult(PluginRoleEnrichmentExecutionResult.Success(PluginRoleEnrichmentResult.Empty));

        public bool TryGetCallerAttributeProvider(string kind, out IPluginCallerAttributeProvider? provider)
        {
            provider = null;
            return false;
        }

        public ValueTask<PluginAuthorizationResult> EvaluateAuthorizationHooksAsync(PluginAuthorizationContext context, CancellationToken ct) =>
            ValueTask.FromResult(result);
    }
}

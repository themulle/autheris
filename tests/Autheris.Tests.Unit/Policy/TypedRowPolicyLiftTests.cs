namespace Autheris.Tests.Unit.Policy;

using Autheris.Application.Policy.Enforcement;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Lint;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Plugins.Auth;
using Shouldly;
using Xunit;

public sealed class TypedRowPolicyLiftTests
{
    private static readonly TableIdentifier Orders = new("sales", "public", "orders");

    private static readonly TableMetadata OrdersMeta = new()
    {
        Identifier = Orders,
        Table = new Table { SourceName = "sales", SchemaName = "public", TableName = "orders", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "varchar" },
            new TableColumn { ColumnName = "amount", DataType = "int" }
        ]
    };

    private static RowPolicyFactory CreateFactory() =>
        new(new PolicyPredicateRenderer(), PolicyParserSetup.CreateParser());

    private static TableAccessQuery CreateQuery() =>
        new(new Sid("S-1-5-21-1-2-3-100"), new HashSet<Sid>(), new HashSet<string>(StringComparer.Ordinal), OrdersMeta);

    private sealed class StubAuthPluginHost(PluginAuthorizationResult result) : IAuthPluginHost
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

    [Fact]
    public async Task AuthorizationHook_AdditionalRowFilterSql_ProducesTypedRowPolicy()
    {
        var factory = CreateFactory();
        var host = new StubAuthPluginHost(PluginAuthorizationResult.Restrict(additionalRowFilterSql: "region = 'EU'"));
        var initial = TableAccessDecision.Allowed(
            Orders,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase),
            rowFilterSql: null,
            hasUnconstrainedColumnAllow: true);

        var decision = await TableAccessPolicy.ApplyAuthorizationHooksAsync(initial, CreateQuery(), host, CancellationToken.None, factory);

        decision.IsAllowed.ShouldBeTrue();
        decision.RowPolicy.ShouldBeOfType<PolicyPredicateRowPolicy>();
        decision.RequireTypedRowPolicy().IsAllowed.ShouldBeTrue();
        decision.CombinedRowFilterSql.ShouldBe(decision.RowPolicy!.Project().Sql);
        decision.CombinedRowFilterSql!.ShouldNotContain("EU");
    }

    [Fact]
    public async Task AuthorizationHook_InvalidRowFilterSql_DeniesFailClosed()
    {
        var factory = CreateFactory();
        var host = new StubAuthPluginHost(PluginAuthorizationResult.Restrict(additionalRowFilterSql: "1 = 1; DROP TABLE orders"));
        var initial = TableAccessDecision.Allowed(
            Orders,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase),
            rowFilterSql: null,
            hasUnconstrainedColumnAllow: true);

        var decision = await TableAccessPolicy.ApplyAuthorizationHooksAsync(initial, CreateQuery(), host, CancellationToken.None, factory);

        decision.IsAllowed.ShouldBeFalse();
        decision.DeniedReasons.ShouldContain(r => r.Contains("AUTH_HOOK_INVALID_FILTER", StringComparison.Ordinal));
    }

    [Fact]
    public async Task AuthorizationHook_AdditionalRowFilterSql_AndMergesWithExistingTypedRowPolicy()
    {
        var factory = CreateFactory();
        var identity = new TrinoSqlEngine.Governance.TableIdentity("public", "orders");
        var existingPredicate = factory.ParseAdminPredicate("amount >= 10", identity, ["id", "region", "amount"], DatabaseDialect.PostgreSql);
        var initial = TableAccessDecision.Allowed(
                Orders,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase),
                rowFilterSql: null,
                hasUnconstrainedColumnAllow: true)
            .WithAdditionalRowPolicy(factory.FromPredicate(existingPredicate, DatabaseDialect.PostgreSql));
        var host = new StubAuthPluginHost(PluginAuthorizationResult.Restrict(additionalRowFilterSql: "region = 'EU'"));

        var decision = await TableAccessPolicy.ApplyAuthorizationHooksAsync(initial, CreateQuery(), host, CancellationToken.None, factory);

        decision.IsAllowed.ShouldBeTrue();
        decision.RowPolicy.ShouldBeOfType<PolicyPredicateRowPolicy>();
        decision.RequireTypedRowPolicy().IsAllowed.ShouldBeTrue();

        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["region"] = "EU", ["amount"] = 20 },
            new Dictionary<string, object?> { ["id"] = 2, ["region"] = "EU", ["amount"] = 5 },
            new Dictionary<string, object?> { ["id"] = 3, ["region"] = "US", ["amount"] = 20 }
        };
        EffectiveTablePolicy.Of(decision, OrdersMeta).FilterRows(rows)
            .Select(r => r["id"])
            .ShouldBe(new object?[] { 1 });
    }

    [Fact]
    public void ConsentResolution_DenyRowFilterWithoutAllow_CarriesTypedRowPolicyAndPreservesText()
    {
        var userSid = new Sid("S-1-5-21-1-2-3-100");
        var denyConsent = new Consent
        {
            Id = Guid.NewGuid(),
            GrantKind = PermissionGrantKind.Data,
            Effect = ConsentEffect.Deny,
            GranteeType = GranteeType.User,
            GranteeSid = userSid,
            TableIdentifier = Orders,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            RowFilters =
            [
                new ConsentRowFilter
                {
                    ColumnName = "region",
                    Operator = "EQ",
                    ValueType = "string",
                    ValueJson = "\"US\""
                }
            ]
        };

        var service = new ConsentResolutionService();
        var decision = service.ResolveAccess(
            userSid,
            new HashSet<Sid>(),
            new HashSet<string>(StringComparer.Ordinal),
            Orders,
            [denyConsent],
            DatabaseDialect.PostgreSql);

        decision.IsAllowed.ShouldBeFalse();
        decision.DenialKind.ShouldBe(TableAccessDenialKind.ConsentMissing);
        decision.CombinedRowFilterSql.ShouldNotBeNull();
        decision.CombinedRowFilterSql!.ShouldContain("NOT");
        decision.CombinedRowFilterSql!.ShouldContain("US");
        decision.RowFilterParameters.ShouldBeNull();
        decision.RowPolicy.ShouldBeOfType<PolicyPredicateRowPolicy>();
    }

    [Fact]
    public void InMemoryFilterRows_DecisionWithoutTypedPolicy_EvaluatesViaUnifiedTypedOrAstPath()
    {
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["region"] = "EU", ["amount"] = 10 },
            new Dictionary<string, object?> { ["id"] = 2, ["region"] = "eu", ["amount"] = 20 },
            new Dictionary<string, object?> { ["id"] = 3, ["region"] = "US", ["amount"] = 30 }
        };

        var canonical = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), "region = 'EU'", hasUnconstrainedColumnAllow: true);
        EffectiveTablePolicy.Of(canonical, OrdersMeta).FilterRows(rows)
            .Select(r => r["id"])
            .ShouldBe(new object?[] { 1 });

        var bracketed = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), "[region] = 'EU'", hasUnconstrainedColumnAllow: true);
        EffectiveTablePolicy.Of(bracketed, OrdersMeta).FilterRows(rows)
            .Select(r => r["id"])
            .ShouldBe(new object?[] { 1 });

        var parameterized = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), "\"region\" = @__gql_rls_0", hasUnconstrainedColumnAllow: true) with
        {
            RowFilterParameters = new Dictionary<string, object?> { ["@__gql_rls_0"] = "US" }
        };
        EffectiveTablePolicy.Of(parameterized, OrdersMeta).FilterRows(rows)
            .Select(r => r["id"])
            .ShouldBe(new object?[] { 3 });

        var unbound = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), "\"region\" = @__gql_rls_0", hasUnconstrainedColumnAllow: true);
        EffectiveTablePolicy.Of(unbound, OrdersMeta).FilterRows(rows).ShouldBeEmpty();

        var invalid = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(), "EXISTS (SELECT 1 FROM other)", hasUnconstrainedColumnAllow: true);
        EffectiveTablePolicy.Of(invalid, OrdersMeta).FilterRows(rows).ShouldBeEmpty();
    }
}

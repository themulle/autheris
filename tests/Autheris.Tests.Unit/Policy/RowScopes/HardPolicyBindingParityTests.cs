namespace Autheris.Tests.Unit.Policy.RowScopes;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Application.VirtualFilters.Federation;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issue #1435 Finding #5: verifies parity between <see cref="RowScopeCompiler"/> (hard policies) and
/// <see cref="MandatoryRowFilterResolver"/> (<see cref="MandatoryRowFilterResolver.ResolveAsync"/> and
/// <see cref="MandatoryRowFilterResolver.ExplainAsync"/>) for column-segment patterns and cross-source
/// <see cref="DataSourceType.HttpDeclarative"/> bindings with or without <c>TargetPattern</c>.
/// </summary>
[Trait("Category", "Security")]
public sealed class HardPolicyBindingParityTests
{
    private static readonly TenantId Tenant = new("tenant-parity");
    private static readonly Sid UserSid = new("S-1-5-21-PARITY-USER");
    private static readonly IReadOnlySet<Sid> EmptyGroups = new HashSet<Sid>();
    private static readonly IReadOnlySet<string> EmptyRoles = new HashSet<string>();

    private static TableMetadata SqlOrders(params string[] columns) => new()
    {
        Identifier = new TableIdentifier("prod", "sales", "orders"),
        Table = new Table
        {
            SourceName = "prod",
            SchemaName = "sales",
            TableName = "orders",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns = columns.Select(static c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
    };

    private static TableMetadata HttpCustomers(params string[] columns) => new()
    {
        Identifier = new TableIdentifier("crm_api", "public", "customers"),
        Table = new Table
        {
            SourceName = "crm_api",
            SchemaName = "public",
            TableName = "customers",
            SourceType = "Http",
            DataSourceType = DataSourceType.HttpDeclarative,
            IsActive = true
        },
        Columns = columns.Select(static c => new TableColumn { ColumnName = c, DataType = "varchar" }).ToList()
    };

    private static VirtualFilter SqlSourceFilter(string name = "hard_client", string source = "prod") => new()
    {
        TenantId = Tenant,
        Name = name,
        Source = source,
        Status = FilterApprovalStatus.Active,
        EvaluationMode = RowPolicyEvaluationMode.Live,
        KeyColumns = ["client.client_id"],
        Structured = new StructuredFilterDefinition
        {
            From = new TableIdentifier(source, "conf", "client"),
            FromAlias = "client",
            Where = [new FilterCondition("client.active", FilterConditionOperator.Eq, "Y")]
        }
    };

    private static async Task<(RowScopeCompileOutcome Compiler, MandatoryFilterOutcome Resolver, MandatoryFilterExplanation Explain)> EvaluateBothAsync(
        VirtualFilterSnapshot snapshot,
        TableMetadata table)
    {
        var compiler = new RowScopeCompiler(
            new FixedSnapshotProvider(snapshot),
            new StructuredFilterSqlBuilder(),
            rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(FastSqlEngine.Default)));
        var resolver = new MandatoryRowFilterResolver(
            new FixedSnapshotProvider(snapshot),
            new StructuredFilterSqlBuilder());

        var compiled = await compiler.CompileHardPoliciesOnlyAsync(Tenant, UserSid, EmptyGroups, table);
        var query = new MandatoryFilterQuery(UserSid, EmptyGroups, EmptyRoles, Tenant, table);
        var resolved = await resolver.ResolveAsync(query);
        var explained = await resolver.ExplainAsync(query);

        return (compiled, resolved, explained);
    }

    [Theory]
    [InlineData(UncoveredPolicy.Skip, new[] { "id", "client_id", "device_id" }, false, true)]
    [InlineData(UncoveredPolicy.Skip, new[] { "id", "client_id" }, false, false)]
    [InlineData(UncoveredPolicy.Skip, new[] { "id" }, false, false)]
    [InlineData(UncoveredPolicy.Skip, new[] { "id", "device_id" }, true, false)]
    [InlineData(UncoveredPolicy.Deny, new[] { "id", "client_id", "device_id" }, false, true)]
    [InlineData(UncoveredPolicy.Deny, new[] { "id", "client_id" }, true, false)]
    [InlineData(UncoveredPolicy.Deny, new[] { "id" }, true, false)]
    [InlineData(UncoveredPolicy.Deny, new[] { "id", "device_id" }, true, false)]
    public async Task ColumnSegmentPattern_MatchesIdenticallyAcrossCompilerResolverAndExplain(
        UncoveredPolicy uncovered,
        string[] columns,
        bool expectedDenied,
        bool expectedApplies)
    {
        var filter = SqlSourceFilter();
        var profile = new VirtualFilterAccessProfile
        {
            TenantId = Tenant,
            Name = "col_seg_profile",
            GranteeType = GranteeType.User,
            GranteeSid = UserSid,
            Scope = "prod.sales.*",
            Uncovered = uncovered,
            Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = filter.Name, TargetPattern = "prod.sales.*.device_id" }]
        };
        var snapshot = new VirtualFilterSnapshot(1, [filter], [profile]);

        var (compiled, resolved, explained) = await EvaluateBothAsync(snapshot, SqlOrders(columns));

        compiled.IsDenied.ShouldBe(expectedDenied);
        resolved.IsDenied.ShouldBe(expectedDenied);
        explained.Outcome.IsDenied.ShouldBe(expectedDenied);

        if (expectedApplies)
        {
            compiled.AppliedHardPolicies.ShouldBe([filter.Name]);
            resolved.AppliedFilters.ShouldBe([filter.Name]);
            explained.Outcome.AppliedFilters.ShouldBe([filter.Name]);
            explained.Profiles.ShouldHaveSingleItem().Bindings.ShouldHaveSingleItem().Applies.ShouldBeTrue();
        }
        else
        {
            compiled.AppliedHardPolicies.ShouldBeEmpty();
            resolved.AppliedFilters.ShouldBeEmpty();
            explained.Outcome.AppliedFilters.ShouldBeEmpty();
            explained.Profiles.ShouldHaveSingleItem().Bindings.ShouldHaveSingleItem().Applies.ShouldBeFalse();
        }
    }

    [Theory]
    [InlineData(UncoveredPolicy.Skip, null, false, false)]
    [InlineData(UncoveredPolicy.Deny, null, true, false)]
    [InlineData(UncoveredPolicy.Skip, "crm_api.public.customers", false, true)]
    [InlineData(UncoveredPolicy.Deny, "crm_api.public.customers", false, true)]
    [InlineData(UncoveredPolicy.Skip, "crm_api.public.customers.client_id", false, true)]
    [InlineData(UncoveredPolicy.Skip, "crm_api.public.customers.missing_col", false, false)]
    [InlineData(UncoveredPolicy.Deny, "crm_api.public.customers.missing_col", true, false)]
    public async Task CrossSourceHttpDeclarativeBinding_WithAndWithoutTargetPattern_MatchesIdentically(
        UncoveredPolicy uncovered,
        string? targetPattern,
        bool expectedDenied,
        bool expectedApplies)
    {
        var filter = SqlSourceFilter(source: "sql_source");
        var profile = new VirtualFilterAccessProfile
        {
            TenantId = Tenant,
            Name = "http_cross_profile",
            GranteeType = GranteeType.User,
            GranteeSid = UserSid,
            Scope = "*.*.*",
            Uncovered = uncovered,
            Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = filter.Name, TargetPattern = targetPattern }]
        };
        var snapshot = new VirtualFilterSnapshot(1, [filter], [profile]);

        var (compiled, resolved, explained) = await EvaluateBothAsync(snapshot, HttpCustomers("id", "client_id"));

        compiled.IsDenied.ShouldBe(expectedDenied);
        resolved.IsDenied.ShouldBe(expectedDenied);
        explained.Outcome.IsDenied.ShouldBe(expectedDenied);

        if (expectedApplies)
        {
            compiled.AppliedHardPolicies.ShouldBe([filter.Name]);
            resolved.AppliedFilters.ShouldBe([filter.Name]);
            explained.Outcome.AppliedFilters.ShouldBe([filter.Name]);
            explained.Profiles.ShouldHaveSingleItem().Bindings.ShouldHaveSingleItem().Applies.ShouldBeTrue();
        }
        else
        {
            compiled.AppliedHardPolicies.ShouldBeEmpty();
            resolved.AppliedFilters.ShouldBeEmpty();
            explained.Outcome.AppliedFilters.ShouldBeEmpty();
            explained.Profiles.ShouldHaveSingleItem().Bindings.ShouldHaveSingleItem().Applies.ShouldBeFalse();
        }
    }

    [Fact]
    public async Task CrossSourceHttpDeclarativeInvalidRegex_DeniesIdenticallyWithPatternEvaluationFailed()
    {
        var filter = SqlSourceFilter(source: "sql_source");
        var profile = new VirtualFilterAccessProfile
        {
            TenantId = Tenant,
            Name = "http_bad_regex",
            GranteeType = GranteeType.User,
            GranteeSid = UserSid,
            Scope = "*.*.*",
            Uncovered = UncoveredPolicy.Skip,
            Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = filter.Name, TargetPattern = "regex:^crm_api\\.(public" }]
        };
        var snapshot = new VirtualFilterSnapshot(1, [filter], [profile]);

        var (compiled, resolved, explained) = await EvaluateBothAsync(snapshot, HttpCustomers("id", "client_id"));

        compiled.IsDenied.ShouldBeTrue();
        compiled.DenyCode.ShouldBe(VirtualFilterErrorCodes.PatternEvaluationFailed);
        resolved.IsDenied.ShouldBeTrue();
        resolved.DenyReason.ShouldNotBeNull().ShouldStartWith(VirtualFilterErrorCodes.PatternEvaluationFailed);
        explained.Outcome.IsDenied.ShouldBeTrue();
        explained.Outcome.DenyReason.ShouldNotBeNull().ShouldStartWith(VirtualFilterErrorCodes.PatternEvaluationFailed);
    }

    private sealed class FixedSnapshotProvider(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
        public void Invalidate() { }
    }
}

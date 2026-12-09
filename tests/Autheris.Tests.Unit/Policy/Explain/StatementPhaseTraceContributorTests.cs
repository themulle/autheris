namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Analytics;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Explain.Contributors;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class StatementPhaseTraceContributorTests
{
    private static Task<DecisionTraceEntry?> Run(IDecisionTraceContributor contributor, TableMetadata table, TableAccessDecision? decision = null) =>
        contributor.ContributeAsync(
            TraceFixtures.Context(DecisionTraceAudience.Administrator, decision, table), CancellationToken.None).AsTask();

    private static TableMetadata Meta(
        DataSourceType kind = DataSourceType.Sql,
        DiscoveryObjectKind objectKind = DiscoveryObjectKind.Table,
        string[]? required = null,
        string[][]? groups = null,
        params string[] columns) => new()
    {
        Table = new Table
        {
            SourceName = "default",
            SchemaName = "dbo",
            TableName = "orders",
            SourceType = "PostgreSQL",
            DataSourceType = kind,
            ObjectKind = objectKind,
            IsActive = true,
            RequiredFilterColumns = [.. required ?? []],
            RequiredFilterColumnGroups = [.. (groups ?? []).Select(g => System.Collections.Immutable.ImmutableArray.Create(g))]
        },
        Identifier = TraceFixtures.Orders,
        Columns = columns.Select(c => new TableColumn { ColumnName = c }).ToList()
    };

    private static TenantColumnTraceContributor Tenant(bool require = false) =>
        new(Options.Create(new GatewayOptions { DataSources = new SqlDataSourceOptions { RequireTenantColumn = require } }));

    [Fact]
    public async Task TenantColumn_ExecutableTableWithTenantColumn_Reports()
    {
        var entry = await Run(Tenant(), Meta(columns: ["id", "tenant_id"]));

        entry.ShouldNotBeNull();
        entry.Mechanism.ShouldBe(DecisionTraceMechanism.TenantColumn);
        entry.Summary.ShouldBe(DecisionTraceSummaries.TenantColumn);
    }

    [Fact]
    public async Task TenantColumn_NonSqlTable_ReturnsNull() =>
        (await Run(Tenant(), Meta(DataSourceType.HttpDeclarative, columns: ["id", "tenant_id"]))).ShouldBeNull();

    [Fact]
    public async Task TenantColumn_RequiredButMissing_ThrowsUnavailable()
    {
        await Should.ThrowAsync<SecurityException>(() => Run(Tenant(require: true), Meta(columns: ["id"])));

        var contributors = TraceFixtures.FullSet().Cast<IDecisionTraceContributor>().Where(c => c.Mechanism != DecisionTraceMechanism.TenantColumn)
            .Append(Tenant(require: true));
        var context = TraceFixtures.Context(DecisionTraceAudience.Administrator, table: Meta(columns: ["id"]));

        var ex = await Should.ThrowAsync<DecisionTraceUnavailableException>(
            () => TraceFixtures.Builder(contributors).BuildAsync(context, CancellationToken.None).AsTask());
        ex.Message.ShouldBe(DecisionTraceUnavailableException.FixedMessage);
    }

    [Fact]
    public async Task RequiredFilterColumns_Declared_ListsColumnsFromCatalog()
    {
        var entry = await Run(new RequiredFilterColumnsTraceContributor(), Meta(required: ["region"], groups: [["a", "b"]], columns: ["id", "region", "a", "b"]));

        entry.ShouldNotBeNull();
        entry.Effect.ShouldBe(DecisionTraceEffect.RequiresFilter);
        entry.Summary.ShouldBe(DecisionTraceSummaries.RequiredFilterColumns);
        entry.Columns!.OrderBy(c => c, System.StringComparer.Ordinal).ShouldBe(["a", "b", "region"]);
    }

    [Fact]
    public async Task RequiredFilterColumns_None_ReturnsNull() =>
        (await Run(new RequiredFilterColumnsTraceContributor(), Meta(columns: ["id"]))).ShouldBeNull();

    [Fact]
    public async Task FederatedVirtualFilter_HttpTableWithVirtualFilter_Reports()
    {
        var decision = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear)) with { MandatoryRowPredicateSql = "region = 'EU'" };

        var entry = await Run(new FederatedVirtualFilterTraceContributor(), Meta(DataSourceType.HttpDeclarative, columns: ["id"]), decision);

        entry.ShouldNotBeNull();
        entry.Summary.ShouldBe(DecisionTraceSummaries.FederatedVirtualFilter);
        entry.Summary.ShouldNotContain("region");
    }

    [Fact]
    public async Task FederatedVirtualFilter_SqlTableOrNoFilter_ReturnsNull()
    {
        var withFilter = TraceFixtures.Allowed(("id", ColumnAccessLevel.Clear)) with { MandatoryRowPredicateSql = "region = 'EU'" };
        (await Run(new FederatedVirtualFilterTraceContributor(), Meta(columns: ["id"]), withFilter)).ShouldBeNull();
        (await Run(new FederatedVirtualFilterTraceContributor(), Meta(DataSourceType.HttpDeclarative, columns: ["id"]))).ShouldBeNull();
    }

    [Fact]
    public async Task MinimumGroupSize_MetricViewAboveOne_Reports()
    {
        var entry = await Run(new MinimumGroupSizeTraceContributor(), Meta(objectKind: DiscoveryObjectKind.MetricView, columns: ["id"]));

        entry.ShouldNotBeNull();
        entry.Effect.ShouldBe(DecisionTraceEffect.SuppressesSmallGroups);
        entry.Summary.ShouldBe(DecisionTraceSummaries.MinimumGroupSize);
        entry.Summary.ShouldNotContain("5");
    }

    [Fact]
    public async Task MinimumGroupSize_PlainTable_ReturnsNull() =>
        (await Run(new MinimumGroupSizeTraceContributor(), Meta(columns: ["id"]))).ShouldBeNull();

    [Fact]
    public async Task MinimumGroupSize_MetricViewWithFloorOne_ReturnsNull()
    {
        var options = new AnalyticsOptions();
        options.Privacy.DefaultMinGroupSize = 1;

        var entry = await Run(new MinimumGroupSizeTraceContributor(Options.Create(options)), Meta(objectKind: DiscoveryObjectKind.MetricView, columns: ["id"]));

        entry.ShouldBeNull();
    }

    [Fact]
    public void EveryContributor_DeclaresItsMechanism()
    {
        IDecisionTraceContributor[] all =
        [
            Tenant(), new RequiredFilterColumnsTraceContributor(), new FederatedVirtualFilterTraceContributor(), new MinimumGroupSizeTraceContributor()
        ];

        foreach (var contributor in all)
        {
            var attribute = (TracesMechanismAttribute?)System.Attribute.GetCustomAttribute(contributor.GetType(), typeof(TracesMechanismAttribute));
            attribute.ShouldNotBeNull();
            attribute.Mechanism.ShouldBe(contributor.Mechanism);
        }
    }
}

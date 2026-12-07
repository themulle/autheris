namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.GraphQL.Types;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1599: owner-uploaded value statistics (min, max, top values) describe every row of a table. A row-restricted caller,
/// a small table and an undeterminable row-filter state must not publish them on the REST catalog, the GraphQL catalog or MCP
/// <c>describe_dataset</c>, all of which project the statistics through <see cref="DiscoveryAccessMapper"/>.
/// </summary>
[Trait("Category", "Security")]
public sealed class DiscoveryValueStatisticsProtectionTests
{
    private const string CanaryMin = "CANARY_MIN_1599";
    private const string CanaryMax = "CANARY_MAX_1599";
    private const string CanaryTop = "CANARY_TOP_1599";

    [Fact]
    public async Task Row_filtered_caller_gets_no_value_statistics_on_rest_graphql_and_mcp()
    {
        var (discovery, mcp, table) = CreateChannels(
            rowCount: 500,
            req => Allowed(req.Object.Identifier) with { CombinedRowFilterSql = "region = 'EU'" });
        var user = DiscoveryTestBuilder.User("S-USER", "tenant-a");

        var rest = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        rest.ShouldNotBeNull();
        rest!.RowScope.ShouldBe(DiscoveryRowScope.RowRestricted);
        var restStats = rest.Columns.Single(c => c.Name == "id").Statistics;
        restStats.ShouldNotBeNull();
        restStats!.MinValue.ShouldBeNull();
        restStats.MaxValue.ShouldBeNull();
        restStats.TopValues.ShouldBeNull();
        restStats.ApproxDistinctCount.ShouldBeNull();
        restStats.MinLength.ShouldBeNull();
        restStats.MaxLength.ShouldBeNull();
        restStats.Nullable.ShouldBe(false);
        restStats.NullRatio.ShouldBe(0.05);

        var gql = Query.ToTableMetadataDto(rest);
        var gqlStats = gql.Columns.Single(c => c.Name == "id").Statistics;
        gqlStats!.MinValue.ShouldBeNull();
        gqlStats.MaxValue.ShouldBeNull();
        gqlStats.TopValues.ShouldBeNull();
        JsonSerializer.Serialize(gql).ShouldNotContain("CANARY_", Case.Sensitive);

        var mcpDesc = await mcp.DescribeDatasetAsync(user, table.Identifier.ToString());
        var profile = mcpDesc!.Columns.Single(c => c.Name == "id").ValueProfile;
        profile.ShouldNotBeNull();
        profile!.MinValue.ShouldBeNull();
        profile.MaxValue.ShouldBeNull();
        profile.AllowedValues.ShouldBeNull();
        profile.ApproximateDistinctCount.ShouldBeNull();
        profile.TypicalLength.ShouldBeNull();
        profile.EmptyShare.ShouldBe(0.05);
        JsonSerializer.Serialize(mcpDesc).ShouldNotContain("CANARY_", Case.Sensitive);
    }

    [Theory]
    [InlineData("mandatory")]
    [InlineData("virtual")]
    [InlineData("parameters")]
    public void Mandatory_or_virtual_filter_withholds_value_statistics(string kind)
    {
        var table = MakeTable();
        var decision = Allowed(table.Identifier);
        decision = kind switch
        {
            "mandatory" => decision with { MandatoryRowPredicateSql = "tenant_id = @t" },
            "virtual" => decision with { AppliedVirtualFilters = ["vf-region"] },
            _ => decision with { RowFilterParameters = new Dictionary<string, object?> { ["p0"] = "EU" } }
        };

        AssertValuesWithheld(Map(table, decision, rowCount: 500));
    }

    [Fact]
    public async Task Unfiltered_caller_on_large_table_keeps_value_statistics_on_every_channel()
    {
        var (discovery, mcp, table) = CreateChannels(rowCount: 500, req => Allowed(req.Object.Identifier));
        var user = DiscoveryTestBuilder.User("S-USER", "tenant-a");

        var rest = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        rest!.RowScope.ShouldBe(DiscoveryRowScope.Full);
        var restStats = rest.Columns.Single(c => c.Name == "id").Statistics!;
        restStats.MinValue.ShouldBe(CanaryMin);
        restStats.MaxValue.ShouldBe(CanaryMax);
        restStats.TopValues.ShouldBe([CanaryTop]);
        restStats.ApproxDistinctCount.ShouldBe(450L);

        Query.ToTableMetadataDto(rest).Columns.Single(c => c.Name == "id").Statistics!.MinValue.ShouldBe(CanaryMin);

        var mcpDesc = await mcp.DescribeDatasetAsync(user, table.Identifier.ToString());
        var profile = mcpDesc!.Columns.Single(c => c.Name == "id").ValueProfile!;
        profile.MinValue.ShouldBe(CanaryMin);
        profile.MaxValue.ShouldBe(CanaryMax);
        profile.AllowedValues.ShouldBe([CanaryTop]);
    }

    [Theory]
    [InlineData(19L, false)]
    [InlineData(1L, false)]
    [InlineData(20L, true)]
    public async Task Small_table_withholds_value_statistics(long rowCount, bool released)
    {
        var (discovery, mcp, table) = CreateChannels(rowCount, req => Allowed(req.Object.Identifier));
        var user = DiscoveryTestBuilder.User("S-USER", "tenant-a");

        var restStats = (await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user)))!
            .Columns.Single(c => c.Name == "id").Statistics!;
        var profile = (await mcp.DescribeDatasetAsync(user, table.Identifier.ToString()))!
            .Columns.Single(c => c.Name == "id").ValueProfile!;

        if (released)
        {
            restStats.MinValue.ShouldBe(CanaryMin);
            profile.MinValue.ShouldBe(CanaryMin);
            return;
        }

        restStats.MinValue.ShouldBeNull();
        restStats.MaxValue.ShouldBeNull();
        restStats.TopValues.ShouldBeNull();
        restStats.ApproxDistinctCount.ShouldBe(450L);
        profile.MinValue.ShouldBeNull();
        profile.MaxValue.ShouldBeNull();
        profile.AllowedValues.ShouldBeNull();
    }

    [Fact]
    public void Missing_row_count_withholds_value_statistics()
    {
        var table = MakeTable();
        var obj = Map(table, Allowed(table.Identifier), rowCount: null);

        var stats = obj.Columns.Single(c => c.Name == "id").Statistics!;
        stats.MinValue.ShouldBeNull();
        stats.MaxValue.ShouldBeNull();
        stats.TopValues.ShouldBeNull();
    }

    [Theory]
    [InlineData("transient")]
    [InlineData("vf-incomplete")]
    [InlineData("row-dependent")]
    [InlineData("row-dependent-level")]
    [InlineData("signatures")]
    public void Undeterminable_row_filter_state_withholds_value_statistics(string kind)
    {
        var table = MakeTable();
        var decision = Allowed(table.Identifier);
        decision = kind switch
        {
            "transient" => decision with { IsTransientFailure = true },
            "vf-incomplete" => decision with { DeniedReasons = [TableAccessDecision.VirtualFilterEnforcementIncompleteCode] },
            "row-dependent" => decision with { RowDependentColumns = new HashSet<string>(["email"], StringComparer.OrdinalIgnoreCase) },
            "row-dependent-level" => decision with
            {
                ColumnAccess = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
                {
                    ["id"] = ColumnAccessLevel.Clear,
                    ["email"] = ColumnAccessLevel.RowDependent
                }
            },
            _ => decision with { ColumnSignatures = [new GrantSignatureScope("sig-a", new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear })] }
        };

        AssertValuesWithheld(Map(table, decision, rowCount: 500));
    }

    [Theory]
    [InlineData(0.0, 0.0)]
    [InlineData(0.0333, 0.05)]
    [InlineData(0.12, 0.1)]
    [InlineData(0.125, 0.15)]
    [InlineData(0.98, 1.0)]
    public void Null_ratio_is_coarsened_to_five_percent_steps(double uploaded, double expected)
    {
        var table = MakeTable();
        var obj = Map(table, Allowed(table.Identifier), rowCount: 500, nullRatio: uploaded);

        obj.Columns.Single(c => c.Name == "id").Statistics!.NullRatio.ShouldBe(expected);
    }

    private static void AssertValuesWithheld(DiscoveryObject obj)
    {
        foreach (var column in obj.Columns.Where(static c => c.Statistics is not null))
        {
            column.Statistics!.MinValue.ShouldBeNull();
            column.Statistics.MaxValue.ShouldBeNull();
            column.Statistics.TopValues.ShouldBeNull();
            column.Statistics.ApproxDistinctCount.ShouldBeNull();
        }

        obj.Columns.Single(c => c.Name == "id").Statistics.ShouldNotBeNull();
    }

    private static TableAccessDecision Allowed(TableIdentifier table) => new(
        table,
        IsAllowed: true,
        ColumnAccess: new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["email"] = ColumnAccessLevel.Clear
        },
        CombinedRowFilterSql: null,
        DeniedReasons: []);

    private static TableMetadata MakeTable() =>
        DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: "tenant-a", columns: [("id", false, false), ("email", false, false)]);

    private static DiscoveryArtifacts Artifacts(TableMetadata table, long? rowCount, double nullRatio = 0.05) => new(
        table.Table.Id,
        "tenant-a",
        SamplesJson: null,
        StatisticsJson: JsonSerializer.Serialize(new
        {
            table = rowCount is { } n ? new { approxRowCount = (long?)n } : new { approxRowCount = (long?)null },
            columns = new Dictionary<string, object>
            {
                ["id"] = new
                {
                    nullable = false,
                    nullRatio,
                    approxDistinctCount = 450,
                    minLength = 3,
                    maxLength = 9,
                    minValue = CanaryMin,
                    maxValue = CanaryMax,
                    topValues = new[] { CanaryTop }
                },
                ["email"] = new { nullRatio = 0.1, approxDistinctCount = 400, minValue = CanaryMin, topValues = new[] { CanaryTop } }
            }
        }),
        ContentSha256: "sha",
        UploadedBy: "owner",
        UploadedAt: DateTimeOffset.UtcNow,
        Provenance: ArtifactProvenance.Upload);

    private static DiscoveryObject Map(TableMetadata table, TableAccessDecision decision, long? rowCount, double nullRatio = 0.05) =>
        DiscoveryAccessMapper.Map(
            table,
            decision,
            activeOwners: [],
            isPendingRequest: false,
            isRecentlyExpired: false,
            Artifacts(table, rowCount, nullRatio),
            language: null,
            isHidden: false);

    private static (DiscoveryService Discovery, McpDatasetCatalog Mcp, TableMetadata Table) CreateChannels(
        long rowCount,
        Func<AccessRequest, TableAccessDecision> decide)
    {
        var tables = new FakeDiscoveryTableRepository();
        var table = MakeTable();
        tables.Tables.Add(table);
        var store = new FakeDiscoveryArtifactStore();
        store.Artifacts[table.Table.Id] = Artifacts(table, rowCount);

        var discovery = DiscoveryTestBuilder.CreateService(tables: tables, pdp: new FakeAccessDecisionPoint(decide), artifacts: store);
        var mcp = new McpDatasetCatalog(
            tables,
            new FakeDiscoveryConsentRepository(),
            Substitute.For<IGatewayExecutionService>(),
            discoveryService: discovery);
        return (discovery, mcp, table);
    }
}

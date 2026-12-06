namespace Autheris.Tests.Unit.Security;

using System.Collections.Immutable;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Mcp;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// Issue #1556 (C6): one exception type for a missing required filter, answered with <c>REQUIRED_FILTER_COLUMN_MISSING</c> on every
/// path (bulk stream planner, MCP; analytics in AnalyticsAggregationErrorCodesEndpointTests); never a generic code, never a 500.
/// </summary>
[Trait("Category", "Security")]
public sealed class RequiredFilterColumnMissingParityTests
{
    private const string Code = GovernedSqlErrorCodes.RequiredFilterColumnMissing;
    private const string Sentinel = "region_secret_column";

    [Fact]
    public void KeysetPlanner_MissingRequiredFilter_ThrowsGovernedType()
    {
        var metadata = new TableMetadata
        {
            Table = new Table
            {
                TableName = "audit_events",
                SourceName = "security",
                SchemaName = "public",
                RequiredFilterColumns = ImmutableArray.Create("customer_id")
            },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "bigint" },
                new TableColumn { ColumnName = "customer_id", DataType = "string" }
            ]
        };
        var decision = TableAccessDecision.Allowed(metadata.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        var ex = Should.Throw<RequiredFilterColumnMissingException>(() =>
            new GovernedTableReadPlanner().PlanKeysetStream(new BulkTableStreamRequest(Filter: null, Limit: 100), metadata, decision));

        ex.Code.ShouldBe(Code);
        ex.Message.ShouldNotContain("customer_id");
    }

    [Fact]
    public void Mcp_RequiredFilterMissing_MapsToCode()
    {
        McpToolError.TryMapQueryDatasetFailure(new RequiredFilterColumnMissingException(Sentinel), out var envelope).ShouldBeTrue();

        McpErrorEnvelopeAssert.Code(envelope).ShouldBe(Code);
        envelope.ShouldNotContain(Sentinel);
    }
}

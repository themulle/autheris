namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Shouldly;
using Xunit;

public sealed partial class McpQuerySqlPagingTests
{
    private const string ViewSql = "SELECT id, name FROM sales.public.orders WHERE id >= @min";

    private static string ViewArgs(string view) =>
        JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["sql"] = ViewSql,
            ["parameters"] = new { min = 1 },
            ["view"] = JsonDocument.Parse(view).RootElement.Clone()
        });

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_View_IsComposedAndItsValuesAreBoundNeverInterpolated()
    {
        var bound = new List<IReadOnlyList<object?>>();
        var (handler, _, executedSql) = CreatePipeline(maxResultRows: 5, boundValues: bound);
        const string value = "x' OR '1'='1";

        var json = await handler.ExecuteToolAsync(
            QuerySqlTool,
            ViewArgs($$"""{ "filter": { "column": "name", "op": "eq", "value": "{{value}}" }, "orderBy": [ { "column": "id", "direction": "desc" } ] }"""),
            CreateSession());

        ErrorCode(json).ShouldBeNull();
        executedSql.ShouldNotBeEmpty();
        executedSql.ShouldAllBe(sql => !sql.Contains(value, StringComparison.Ordinal) && !sql.Contains("'1'='1", StringComparison.Ordinal));
        executedSql.ShouldContain(sql => sql.Contains("ORDER BY", StringComparison.OrdinalIgnoreCase));
        Flatten(bound).ShouldContain(value);
    }

    [Theory]
    [InlineData("""{ "filter": { "column": "email", "op": "eq", "value": "x" } }""")]
    [InlineData("""{ "groupBy": [] }""")]
    [InlineData("""{ "orderBy": [ { "column": "nope" } ] }""")]
    [Trait("Category", "Security")]
    public async Task QuerySql_RefusedView_IsInvalidParamsAndNothingRuns(string view)
    {
        var (handler, _, executedSql) = CreatePipeline(maxResultRows: 5);

        var json = await handler.ExecuteToolAsync(QuerySqlTool, ViewArgs(view), CreateSession());

        ErrorCode(json).ShouldNotBeNull();
        executedSql.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_SelectStarView_WithDeniedTableOrDeniedColumn_MatchesMissingResponses()
    {
        var allowedTbl = CreateOrdersMetadata("sales") with
        {
            Columns =
            [
                new Autheris.Domain.Model.TableColumn { ColumnName = "id", DataType = "integer" },
                new Autheris.Domain.Model.TableColumn { ColumnName = "secret", DataType = "varchar" },
                new Autheris.Domain.Model.TableColumn { ColumnName = "hidden_col", DataType = "varchar", DiscoveryHidden = true }
            ]
        };
        var deniedTbl = CreateOrdersMetadata("sales") with
        {
            Identifier = new Autheris.Domain.Common.TableIdentifier("sales", "public", "denied_tbl"),
            Table = new Autheris.Domain.Model.Table
            {
                Id = Guid.NewGuid(),
                TableName = "denied_tbl",
                SchemaName = "public",
                SourceName = "sales",
                SourceType = "PostgreSQL",
                IsActive = true,
                DataSourceType = Autheris.Domain.Model.DataSourceType.Sql
            },
            Columns = [new Autheris.Domain.Model.TableColumn { ColumnName = "id", DataType = "integer" }]
        };

        var repo = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository([allowedTbl, deniedTbl]);
        var pdp = Autheris.Tests.Unit.TestSupport.AccessDecisionPointStubs.Returning(r =>
        {
            if (r.Object.Identifier.TableName == "denied_tbl")
            {
                return Autheris.Domain.Interfaces.TableAccessDecision.Denied(r.Object.Identifier, "denied");
            }

            var cols = new Dictionary<string, Autheris.Domain.Interfaces.ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["secret"] = Autheris.Domain.Interfaces.ColumnAccessLevel.Deny
            };
            return Autheris.Domain.Interfaces.TableAccessDecision.Allowed(r.Object.Identifier, cols, rowFilterSql: null, hasUnconstrainedColumnAllow: true);
        });

        var stubSql = new Autheris.Tests.Common.Fakes.StubGovernedSqlExecutionService();
        var handler = new Autheris.Application.Mcp.Services.McpToolExecutionHandler(
            stubSql,
            new StubDataQueryService(),
            new Autheris.Tests.Unit.TestDoubles.StubCatalogDiscoveryService(),
            new StubApiDispatcherService(),
            new Autheris.Tests.Common.Fakes.InMemoryLineageGraphStore(),
            repo,
            gatewayOptions: Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions
            {
                WebSql = new Autheris.Domain.Options.WebSqlOptions { Enabled = true, DefaultDataSourceName = "sales" }
            }),
            accessDecisionPoint: pdp);

        static string StarArgs(string table, string view) => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["sql"] = $"SELECT * FROM {table}",
            ["view"] = JsonDocument.Parse(view).RootElement.Clone()
        });

        var missingTblResp = await handler.ExecuteToolAsync(QuerySqlTool, StarArgs("sales.public.missing_tbl", """{ "totalCount": true }"""), CreateSession());
        var deniedTblResp = await handler.ExecuteToolAsync(QuerySqlTool, StarArgs("sales.public.denied_tbl", """{ "totalCount": true }"""), CreateSession());
        deniedTblResp.ShouldBe(missingTblResp);
        ErrorCode(deniedTblResp).ShouldBe("INVALID_PARAMS");

        var deniedColResp = await handler.ExecuteToolAsync(QuerySqlTool, StarArgs("sales.public.orders", """{ "filter": { "column": "secret", "op": "isNull" } }"""), CreateSession());
        var hiddenColResp = await handler.ExecuteToolAsync(QuerySqlTool, StarArgs("sales.public.orders", """{ "filter": { "column": "hidden_col", "op": "isNull" } }"""), CreateSession());
        var absentColResp = await handler.ExecuteToolAsync(QuerySqlTool, StarArgs("sales.public.orders", """{ "filter": { "column": "absent", "op": "isNull" } }"""), CreateSession());
        deniedColResp.ShouldBe(absentColResp);
        hiddenColResp.ShouldBe(absentColResp);
        ErrorCode(deniedColResp).ShouldBe("INVALID_PARAMS");

        stubSql.Requests.ShouldBeEmpty();
    }
}

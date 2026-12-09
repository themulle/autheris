namespace Autheris.Tests.Unit.Mcp;

using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// <c>query_sql</c> with <c>SHOW FUNCTIONS</c> passes the guardrail as a metadata statement (the executor answers it with the WebSQL source
/// visibility); a statement without a table gets the fixed WebSQL refusal with its way out, decided from the parse alone.
/// </summary>
[Trait("Category", "Security")]
public sealed class McpQuerySqlShowFunctionsTests
{
    private static TableMetadata Orders() => new()
    {
        Identifier = new TableIdentifier("sales", "public", "orders"),
        Table = new Table { TableName = "orders", SchemaName = "public", SourceName = "sales", IsActive = true }
    };

    private static GatewayOptions Options() => new()
    {
        Mcp = new McpOptions { Enabled = true },
        DataSources = new SqlDataSourceOptions { Allowlist = ["sales"] },
        WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sales" }
    };

    private static (McpErrorTestRig Rig, List<TableIdentifier> Decided) Rig()
    {
        var decided = new List<TableIdentifier>();
        var rig = McpErrorTestRig.Create(
            execute: (_, _, _) => """{"columns":["Function"],"rows":[{"Function":"datediff"}],"rowCount":1,"truncated":false}""",
            decide: request =>
            {
                decided.Add(request.Object.Identifier);
                return TableAccessDecision.Allowed(request.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
            },
            tables: [Orders()],
            options: Options());
        return (rig, decided);
    }

    [Theory]
    [InlineData("""{"sql":"SHOW FUNCTIONS FROM sales LIKE '%date%'"}""")]
    [InlineData("""{"sql":"SHOW FUNCTIONS FROM sales"}""")]
    [InlineData("""{"sql":"  show functions  "}""")]
    [InlineData("""{"sql":"SHOW FUNCTIONS FROM sales, other","dataSource":"sales"}""")]
    public async Task QuerySql_ShowFunctions_ReadsNoTableDecision_AndReachesExecutor(string args)
    {
        var (rig, decided) = Rig();

        var result = await rig.Call(McpDatasetTools.QuerySql, args);

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        decided.ShouldBeEmpty("no table is read; the function reference decides the sources");
        rig.Executor.Calls.Count.ShouldBe(1);
    }

    [Theory]
    [InlineData("""{"sql":"SHOW FUNCTIONS FROM sales; SELECT id FROM public.orders"}""")]
    [InlineData("""{"sql":"SHOW FUNCTIONS FROM sales.public.orders"}""")]
    [InlineData("""{"sql":"SHOW FUNCTIONS","view":{"orderBy":[{"column":"Function"}]}}""")]
    [InlineData("""{"sql":"SHOW TABLES FROM sales"}""")]
    public async Task QuerySql_ShowFunctionsLookalike_KeepsTablePath(string args)
    {
        var (rig, _) = Rig();

        var result = await rig.Call(McpDatasetTools.QuerySql, args);

        result.IsSuccess.ShouldBeFalse();
        rig.Executor.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task QuerySql_TablelessStatement_FixedHintWithoutCatalogRead()
    {
        var (rig, decided) = Rig();

        var probe = await rig.Call(McpDatasetTools.QuerySql, """{"sql":"SELECT MOD(17, 5) AS x"}""");
        var other = await rig.Call(McpDatasetTools.QuerySql, """{"sql":"SELECT date_diff('day', TIMESTAMP '2026-01-01 00:00:00', CURRENT_TIMESTAMP)","dataSource":"sales"}""");

        probe.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(probe.ContentJson).ShouldBe(GovernedSqlErrorCodes.PolicyViolation);
        probe.ContentJson.ShouldContain("SHOW FUNCTIONS FROM <source>");
        other.ContentJson.ShouldBe(probe.ContentJson);
        probe.ContentJson.ShouldBe(McpToolError.FailSql(new WebSqlTablelessStatementException()).ContentJson);
        decided.ShouldBeEmpty();
        rig.Executor.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task QuerySql_ShowFunctions_UnknownDataSourceArgument_StillRefusedLikeAnyStatement()
    {
        var (rig, _) = Rig();

        var unknown = await rig.Call(McpDatasetTools.QuerySql, """{"sql":"SHOW FUNCTIONS FROM sales","dataSource":"nowhere"}""");
        var select = await rig.Call(McpDatasetTools.QuerySql, """{"sql":"SELECT id FROM public.orders","dataSource":"nowhere"}""");

        unknown.IsSuccess.ShouldBeFalse();
        unknown.ContentJson.ShouldBe(select.ContentJson);
        rig.Executor.Calls.ShouldBeEmpty();
    }
}

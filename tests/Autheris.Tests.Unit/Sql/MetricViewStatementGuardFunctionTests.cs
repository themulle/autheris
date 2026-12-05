namespace Autheris.Tests.Unit.Sql;

using System.Security.Claims;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using TrinoSqlEngine.Ast.Security;
using Xunit;
using Mapper = Autheris.Application.Sql.Errors.SqlCompilerErrorMapper;

/// <summary>An unpermitted function in a metric-view statement answers the same code as on a plain table; every other builder failure stays the generic refusal.</summary>
public sealed class MetricViewStatementGuardFunctionTests
{
    private static TableMetadata MakeMetricView() =>
        new()
        {
            Identifier = new TableIdentifier("dbx", "analytics", "sales_mv"),
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "Databricks",
                SourceName = "dbx",
                SchemaName = "analytics",
                TableName = "sales_mv",
                ObjectKind = DiscoveryObjectKind.MetricView,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "revenue", DataType = "decimal(18,2)", Role = MetricViewColumnRole.Measure }
            ]
        };

    private static TableAccessDecision AllowAll(TableMetadata mv) =>
        TableAccessDecision.Allowed(
            mv.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["region"] = ColumnAccessLevel.Clear,
                ["revenue"] = ColumnAccessLevel.Clear
            });

    private static void Enforce(string sql)
    {
        var mv = MakeMetricView();
        MetricViewStatementGuard.EnforceForSingleTable(sql, mv, AllowAll(mv), DatabaseDialect.Databricks, 0, true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UnpermittedFunction_ThrowsFunctionNotPermitted_NotRefuse()
    {
        var ex = Should.Throw<FunctionNotPermittedException>(() =>
            Enforce("SELECT region, pg_sleep(1), MEASURE(revenue) FROM analytics.sales_mv GROUP BY region"));

        ex.FunctionName.ShouldBe("pg_sleep");
        ex.Reason.ShouldBeNull();
        Mapper.TryMap(ex, out var mapped).ShouldBeTrue();
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OtherBuilderFailure_StillRefuses()
    {
        Should.Throw<WebSqlPolicyException>(() =>
            Enforce("SELECT region, MEASURE(revenue) FROM analytics.sales_mv GROUP BY region LIMIT ;"))
            .Message.ShouldBe(MetricViewStatementGuard.RefusalMessage);
        Should.Throw<WebSqlPolicyException>(() =>
            Enforce("SELECT * FROM analytics.sales_mv"))
            .Message.ShouldBe(MetricViewStatementGuard.RefusalMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MetricViewAndPlainTable_SameCodeForUnpermittedFunction()
    {
        var viewEx = Should.Throw<FunctionNotPermittedException>(() =>
            Enforce("SELECT region, pg_sleep(1), MEASURE(revenue) FROM analytics.sales_mv GROUP BY region"));

        var principal = Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-AST"), new Claim("tenant_id", "tenant_a")], "Test")));
        var plainEx = await Should.ThrowAsync<FunctionNotPermittedException>(() =>
            AstCompilerWebSqlTests.CreateService("Databricks")
                .CompileAsync("SELECT id, pg_sleep(1) FROM orders", principal, new TenantId("tenant_a")));

        Mapper.TryMap(viewEx, out var viewMapped).ShouldBeTrue();
        Mapper.TryMap(plainEx, out var plainMapped).ShouldBeTrue();
        viewMapped.Status.ShouldBe(plainMapped.Status);
        viewMapped.Code.ShouldBe(plainMapped.Code);
        viewMapped.Subject.ShouldBe(plainMapped.Subject);
        viewMapped.Reason.ShouldBe(plainMapped.Reason);
    }
}

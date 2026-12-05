namespace Autheris.Tests.Unit.Sql.Federation;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Olap;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Federation;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Security;
using Xunit;

/// <summary>A function that is not permitted answers one error (403 SQL_FUNCTION_NOT_PERMITTED); federated statements add the fixed reason when a single source would permit it.</summary>
public sealed class FederatedFunctionRefusalTests
{
    private static readonly FastSqlEngine Engine = new();

    private static TableMetadata CreateTable(string domain, string table, DataSourceType dsType)
    {
        return new TableMetadata
        {
            Identifier = new TableIdentifier(domain, "public", table),
            Table = new Table
            {
                TableName = table,
                SchemaName = "public",
                SourceType = dsType == DataSourceType.Sql ? "PostgreSql" : "Http",
                DataSourceType = dsType,
                SourceName = domain,
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "created_at", DataType = "timestamp" }]
        };
    }

    private static FunctionNotPermittedException PlanFederated(string select)
    {
        var sql = $"SELECT {select} FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.id = s.id";
        var metadata = Engine.Analyze(sql.AsMemory());
        var orders = CreateTable("crm", "orders", DataSourceType.Sql);
        var shipments = CreateTable("logistics", "shipments", DataSourceType.HttpDeclarative);
        var tables = new List<ResolvedSourceTable>
        {
            new(metadata.ReferencedTables[0], orders.Identifier, orders, "crm"),
            new(metadata.ReferencedTables[1], shipments.Identifier, shipments, "logistics")
        };
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [orders.Identifier] = TableAccessDecision.Allowed(orders.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            [shipments.Identifier] = TableAccessDecision.Allowed(shipments.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
        };

        return Should.Throw<FunctionNotPermittedException>(() =>
            new CrossSourcePlanner(Engine).Plan(sql, metadata, tables, decisions, new CrossSourceOptions { Enabled = true },
                Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.User, Autheris.Tests.Unit.TestDoubles.PlannerTestIdentity.Tenant));
    }

    private static SqlErrorMapping Map(Exception ex)
    {
        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        return mapped;
    }

    [Fact]
    public void CountIf_Federated_Is403FunctionNotPermitted_WithoutReason()
    {
        var ex = PlanFederated("count_if(o.id > 1)");

        ex.Reason.ShouldBeNull();
        var mapped = Map(ex);
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        mapped.Subject.ShouldBe(new SqlErrorSubject("function", "count_if"));
        mapped.Reason.ShouldBeNull();
    }

    [Theory]
    [InlineData("date_format(o.created_at, '%Y')", "date_format")]
    [InlineData("dateadd(day, 1, o.created_at)", "dateadd")]
    public void DateFormat_Federated_HasReasonFederated(string select, string function)
    {
        var ex = PlanFederated(select);

        ex.Reason.ShouldBe("federated");
        var mapped = Map(ex);
        mapped.Status.ShouldBe(403);
        mapped.Code.ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        mapped.Subject.ShouldBe(new SqlErrorSubject("function", function));
        mapped.Reason.ShouldBe("federated");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Pg_Sleep_Federated_HasNoReason()
    {
        var ex = PlanFederated("pg_sleep(1)");

        ex.Reason.ShouldBeNull();
        Map(ex).Reason.ShouldBeNull();
        Map(ex).Code.ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("pg_sleep")]
    [InlineData("xp_cmdshell")]
    [InlineData("dblink")]
    public void DeniedByDefaultName_NeverGetsFederatedReason(string name)
    {
        SqlFunctionPolicy.IsDeniedByDefault(name).ShouldBeTrue();

        FederatedFunctionRefusal.For(null, name).Reason.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FunctionMember_IsNormalizedAndLengthBounded_NoRawSql()
    {
        var hostile = new FunctionNotPermittedException("Evil'; DROP TABLE x;--\n", 1, 2, FunctionNotPermittedException.FederatedReason);
        hostile.FunctionName.ShouldBeEmpty();
        Map(hostile).Subject.ShouldBeNull();
        McpToolError.Serialize(McpToolError.FromSql(hostile, Map(hostile))).ShouldNotContain("DROP");

        var upper = new FunctionNotPermittedException("Date_Format", 1, 2);
        upper.FunctionName.ShouldBe("date_format");

        var longName = new string('a', 100);
        var bounded = new FunctionNotPermittedException(longName, 1, 2);
        bounded.FunctionName.Length.ShouldBe(64);
        var json = McpToolError.Serialize(McpToolError.FromSql(bounded, Map(bounded)));
        json.ShouldNotContain(longName);

        var rawBody = new McpToolErrorBody("SQL_FUNCTION_NOT_PERMITTED", "x") { Function = "bad name()", Reason = "other" };
        var written = McpToolError.Serialize(rawBody);
        written.ShouldNotContain("\"function\":");
        written.ShouldNotContain("\"reason\":");
    }

    [Fact]
    public void FederatedFunctionRefusal_TakesPositionFromCallSite_AndWithoutMetadataHasNone()
    {
        var metadata = Engine.Analyze("SELECT\n  date_format(created_at, 'x') FROM t".AsMemory());

        var withSite = FederatedFunctionRefusal.For(metadata, "date_format");
        withSite.Line.ShouldBe(2);
        withSite.Column.ShouldNotBeNull();

        var without = FederatedFunctionRefusal.For(null, "date_format");
        without.Line.ShouldBeNull();
        without.Reason.ShouldBe("federated");
    }

    [Fact]
    public async Task Dateadd_OnSingleSqlServerSource_Compiles()
    {
        var compiled = await Autheris.Tests.Unit.Sql.AstCompilerWebSqlTests.CreateService("SqlServer")
            .CompileAsync("SELECT dateadd(day, 1, created_at) FROM orders", SinglePrincipal(), new TenantId("tenant_a"));

        compiled.Sql.ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public async Task DateFormat_OnSinglePostgreSqlSource_SameCodeWithoutReason()
    {
        var ex = await Should.ThrowAsync<FunctionNotPermittedException>(() =>
            Autheris.Tests.Unit.Sql.AstCompilerWebSqlTests.CreateService("PostgreSQL")
                .CompileAsync("SELECT date_format(created_at, 'x') FROM orders", SinglePrincipal(), new TenantId("tenant_a")));

        ex.Reason.ShouldBeNull();
        var mapped = Map(ex);
        mapped.Code.ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        mapped.Reason.ShouldBeNull();
    }

    private static System.Security.Claims.ClaimsPrincipal SinglePrincipal() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(
            new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
                [new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, "S-1-5-21-AST"), new System.Security.Claims.Claim("tenant_id", "tenant_a")], "Test")));
}

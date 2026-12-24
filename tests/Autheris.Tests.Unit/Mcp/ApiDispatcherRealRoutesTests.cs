namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using Xunit;

/// <summary>Issue #1556 (C1): <c>invoke_api</c> and <c>describe_api</c> name the real HTTP routes of the gateway.</summary>
public sealed class ApiDispatcherRealRoutesTests
{
    private static (ApiDispatcherService Dispatcher, RecordingDataQueryService Data, StubGovernedSqlExecutionService Sql) Build()
    {
        var data = new RecordingDataQueryService();
        var sql = new StubGovernedSqlExecutionService();
        return (new ApiDispatcherService(data, new StubCatalogDiscoveryService(), sql), data, sql);
    }

    [Theory]
    [InlineData("/api/v1/sql")]
    [InlineData("/API/V1/SQL")]
    [InlineData("/api/v1/statement")]
    public async Task InvokeApi_SqlRoute_ExecutesGovernedSql(string endpoint)
    {
        var (dispatcher, _, sql) = Build();

        await dispatcher.InvokeApiAsync(endpoint, "POST", new Dictionary<string, object?> { ["sql"] = "SELECT 1" });

        var request = sql.Requests.ShouldHaveSingleItem();
        request.Sql.ShouldBe("SELECT 1");
        request.Transport.ShouldBe(SqlTransports.Mcp);
    }

    [Theory]
    [InlineData("/api/v1/data/sales/public/orders")]
    [InlineData("/api/v1/data/sales.public.orders")]
    public async Task InvokeApi_DataRoutes_QueryTheNamedTable(string endpoint)
    {
        var (dispatcher, data, _) = Build();

        await dispatcher.InvokeApiAsync(endpoint, "GET");

        data.Requests.ShouldHaveSingleItem().Table.ShouldBe(new TableIdentifier("sales", "public", "orders"));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/data/sales/public/orders", "POST")]
    [InlineData("/api/v1/data/sales/public/orders", "DELETE")]
    [InlineData("/api/v1/data/sales/public/orders/changes", "GET")]
    [InlineData("/api/v1/data/sales/public/orders/changes", "POST")]
    [InlineData("/api/v1/catalog/datasets", "PUT")]
    public async Task InvokeApi_OnlyGetOnTheDocumentedPaths_ReadsRows(string endpoint, string method)
    {
        var (dispatcher, data, _) = Build();

        var answer = await dispatcher.InvokeApiAsync(endpoint, method);

        data.Requests.ShouldBeEmpty();
        answer.ShouldContain("EndpointNotFound");
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData("""{"endpoint":"/api/v1/sql","method":"POST","body":{"sql":"SELECT id FROM hr.public.payroll"}}""")]
    [InlineData("""{"endpoint":"/API/V1/SQL","method":"POST","parameters":{"query":"SELECT id FROM hr.public.payroll"}}""")]
    [InlineData("""{"endpoint":"/api/v1/statement","method":"POST","parameters":{"sql":"SELECT id FROM hr.public.payroll"}}""")]
    public void InvokeApi_SqlRoute_ResolvesStatementTables(string args)
    {
        var tables = McpDataTargetResolver.ResolveInvokeApiTables(args, null, "default");

        tables.ShouldNotBeNull();
        tables.ShouldBe([new TableIdentifier("hr", "public", "payroll")]);
        tables.ShouldNotContain(McpDataTargetResolver.ApiNoTable);
    }

    [Fact]
    public async Task DescribeApi_AndDocumentation_NameOnlyRealRoutes()
    {
        var (dispatcher, _, _) = Build();

        var describe = await dispatcher.DescribeApiAsync("/api/v1/data/sales/public/orders", "GET");
        var docs = await dispatcher.GetEndpointsDocumentationAsync();
        var openApi = await dispatcher.GetOpenApiJsonAsync();

        describe.ShouldContain("/api/v1/data/{domain}/{schema}/{table}");
        foreach (var text in new[] { describe, docs, openApi })
        {
            text.ShouldNotContain("/api/v1/statement");
            text.ShouldNotContain("/api/v1/data/{domain}/{table}");
        }

        docs.ShouldContain("POST /api/v1/sql");
        openApi.ShouldContain("\"/api/v1/sql\"");
    }
}

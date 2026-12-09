namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Products;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Catalog;
using Shouldly;
using Xunit;
using RequestContext = Autheris.Domain.Model.RequestContext;

/// <summary>
/// #1772 / #1782 (QUERY-2): the static query check (MCP <c>analyze_query</c>, WebSQL <c>dryRun</c>, REST analyze) answers a dataset hidden from
/// the caller exactly like a name that does not exist, and resolves a short product name with the caller's tenant, as the execution does.
/// </summary>
[Trait("Category", "Security")]
public sealed class QueryAnalysisHiddenEqualsUnknownTests
{
    private const string Caller = "S-NOBODY";

    private static TableMetadata Hidden(string domain, string name)
    {
        var t = Wp0.Table(domain, name, "Secret", ["id", "salary"]);
        return t with { Table = t.Table with { DiscoveryHidden = true } };
    }

    private static Task<QueryAnalysisResult> AnalyzeAsync(string sql, params TableMetadata[] tables) =>
        new QueryAnalysisService(Wp0.Tables(tables), Wp0.Consents())
            .AnalyzeQueriesAsync([QueryAnalysisItem.FromSql(sql, name: "q")], Wp0.User(Caller, "tenant-a"));

    private static string Serialize(QueryAnalysisResult result) => JsonSerializer.Serialize(result);

    [Theory]
    [InlineData("SELECT id, salary FROM hr.dbo.payroll WHERE id = 1")]
    [InlineData("SELECT * FROM hr.dbo.payroll")]
    [InlineData("SELECT id FROM payroll")]
    [InlineData("SELECT id FROM dbo.payroll")]
    [InlineData("SELECT o.id FROM sales.dbo.orders o JOIN hr.dbo.payroll p ON p.id = o.id")]
    public async Task HiddenAndMissingDataset_AnalysisResultsAreIdentical(string sql)
    {
        var orders = Wp0.Table("sales", "orders", "Orders", ["id"]);

        var hidden = await AnalyzeAsync(sql, orders, Hidden("hr", "payroll"));
        var missing = await AnalyzeAsync(sql, orders);

        Serialize(hidden).ShouldBe(Serialize(missing));
        hidden.AccessRequirements.HiddenMissingDatasetsCount.ShouldBe(0);
        hidden.AccessRequirements.HiddenDatasetsHint.ShouldBeNull();
        QueryAnalysisVerdict.From(hidden).ShouldBe(QueryAnalysisVerdict.From(missing));
    }

    [Fact]
    public async Task HiddenNamesake_DoesNotChangeUnqualifiedResolution()
    {
        var orders = Wp0.Table("sales", "orders", "Orders", ["id"]);

        var withNamesake = await AnalyzeAsync("SELECT id FROM orders", orders, Hidden("hr", "orders"));
        var without = await AnalyzeAsync("SELECT id FROM orders", orders);

        Serialize(withNamesake).ShouldBe(Serialize(without));
        withNamesake.AccessRequirements.MissingConsents.ShouldHaveSingleItem().Dataset.ShouldBe("sales.dbo.orders");
    }

    [Fact]
    public async Task HiddenDataset_GrantedCaller_IsStillResolved()
    {
        var payroll = Hidden("hr", "payroll");
        var service = new QueryAnalysisService(Wp0.Tables(payroll), Wp0.Consents(Wp0.Allow(payroll.Identifier, Caller, Wp0.TenantA)));

        var result = await service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql("SELECT id FROM hr.dbo.payroll", name: "q")], Wp0.User(Caller, "tenant-a"));

        result.ValidationReport.Diagnostics.ShouldNotContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
    }

    private static TableMetadata Product(Autheris.Domain.Common.TenantId tenant)
    {
        var id = ProductSource.ObjectOf(tenant, "sales", "orders");
        var t = Wp0.Table("products", "x", "Orders product", ["id"]);
        return t with
        {
            Identifier = id,
            OwnerTenantId = tenant.Value,
            Table = t.Table with { SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName }
        };
    }

    [Fact]
    public async Task ShortProductName_IsExpandedWithTheCallerTenant()
    {
        var product = Product(Wp0.TenantA);
        var service = new QueryAnalysisService(Wp0.Tables(product), Wp0.Consents(Wp0.Allow(product.Identifier, Caller, Wp0.TenantA, "id")));
        var user = Wp0.User(Caller, "tenant-a");

        var shortForm = await service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql("SELECT id FROM products.sales.orders", name: "q")], user);
        var fullForm = await service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql($"SELECT id FROM {product.Identifier}", name: "q")], user);

        shortForm.ValidationReport.Diagnostics.ShouldNotContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        shortForm.AccessRequirements.MissingConsents.ShouldBeEmpty();
        QueryAnalysisVerdict.From(shortForm).ShouldBe(QueryAnalysisVerdict.From(fullForm));
        QueryAnalysisVerdict.From(shortForm).Allowed.ShouldBe(fullForm.ValidationReport.IsValid && fullForm.AccessRequirements.IsFullyAuthorized);
    }

    [Fact]
    public async Task ForeignFullProductName_StaysUnknown()
    {
        var foreign = Product(Wp0.TenantB);
        var service = new QueryAnalysisService(Wp0.Tables(foreign), Wp0.Consents(Wp0.Allow(foreign.Identifier, Caller, Wp0.TenantA, "id")));
        var user = Wp0.User(Caller, "tenant-a");

        var full = await service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql($"SELECT id FROM {foreign.Identifier}", name: "q")], user);
        var shortForm = await service.AnalyzeQueriesAsync([QueryAnalysisItem.FromSql("SELECT id FROM products.sales.orders", name: "q")], user);

        full.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        shortForm.ValidationReport.Diagnostics.ShouldContain(d => d.Code == QueryDiagnosticCodes.UnknownTable);
        full.AccessRequirements.MissingConsents.ShouldBeEmpty();
    }

    [Fact]
    public async Task AnalyzeQuery_HiddenAndMissing_AnswerByteIdentical()
    {
        const string args = """{"sql":"SELECT id, salary FROM hr.dbo.payroll WHERE id = 1"}""";
        var orders = Wp0.Table("sales", "orders", "Orders", ["id"]);

        var hidden = await AnalyzeQueryToolAsync(args, orders, Hidden("hr", "payroll"));
        var missing = await AnalyzeQueryToolAsync(args, orders);

        hidden.ShouldBe(missing);
        hidden.ShouldContain("UNKNOWN_TABLE");
        hidden.ShouldNotContain("not visible");
    }

    private static Task<string> AnalyzeQueryToolAsync(string args, params TableMetadata[] tables)
    {
        var tool = new McpToolRegistry().FindTool(McpDatasetTools.AnalyzeQuery) ?? throw new InvalidOperationException("analyze_query is not registered.");
        var handler = new McpToolExecutionHandler(
            new global::Autheris.Tests.Common.Fakes.StubGovernedSqlExecutionService(),
            new NoDataQueries(),
            new global::Autheris.Tests.Unit.TestDoubles.StubCatalogDiscoveryService(),
            new NoApis(),
            new global::Autheris.Tests.Common.Fakes.InMemoryLineageGraphStore(),
            new global::Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(tables),
            queryAnalysisService: new QueryAnalysisService(Wp0.Tables(tables), Wp0.Consents()));
        var session = new McpSessionContext("s1", "agent", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: Caller);
        return handler.ExecuteToolAsync(tool, args, session);
    }

    private sealed class NoDataQueries : IGovernedDataQueryService
    {
        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    private sealed class NoApis : IApiDispatcherService
    {
        public Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> InvokeApiAsync(string endpoint, string method, IReadOnlyDictionary<string, object?>? parameters = null, object? body = null, RequestContext? context = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetOpenApiJsonAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }
}

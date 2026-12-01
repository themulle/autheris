namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class WebSqlViewEndpointTests
{
    private const string Stored = "SELECT id, werk, betrag FROM erp.sales.auftraege WHERE betrag >= @min";

    private static (DefaultHttpContext Context, MemoryStream Response) CreateContext(
        string body,
        string? scope = null,
        Autheris.Application.Common.Interfaces.ITableMetadataRepository? tableRepo = null)
    {
        var services = new ServiceCollection();
        if (tableRepo is not null)
        {
            services.AddSingleton(tableRepo);
        }

        var context = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        context.Request.Path = "/api/v1/sql";
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Request.ContentLength = context.Request.Body.Length;
        var claims = new List<Claim> { new("sub", "user_1"), new("tenant_id", "tenant_a") };
        if (scope is not null)
        {
            claims.Add(new Claim("scp", scope));
        }

        context.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Test"));
        var response = new MemoryStream();
        context.Response.Body = response;
        return (context, response);
    }

    private static string Body(string view, string? extra = null) =>
        $$"""{ "sql": "{{Stored}}", "parameters": { "min": 5 }, "view": {{view}} {{extra}} }""";

    private static async Task<(RecordingService Service, JsonElement Root, int Status)> PostAsync(
        string body,
        GatewayOptions? options = null,
        string? scope = null,
        Autheris.Application.Common.Interfaces.ITableMetadataRepository? tableRepo = null)
    {
        var service = new RecordingService();
        var (context, response) = CreateContext(body, scope, tableRepo);

        await WebSqlEndpoints.HandleWebSqlRequest(context, service, Options.Create(options ?? new GatewayOptions()), NullLoggerFactory.Instance);

        response.Position = 0;
        var root = response.Length == 0 ? default : JsonDocument.Parse(response).RootElement.Clone();
        return (service, root, context.Response.StatusCode);
    }

    [Fact]
    public async Task A_view_is_composed_into_the_governed_request_with_bound_values()
    {
        var (service, root, status) = await PostAsync(Body("""{ "filter": { "column": "werk", "op": "eq", "value": "Ehingen" }, "orderBy": [ { "column": "betrag", "direction": "desc" } ] }"""));

        status.ShouldBe(StatusCodes.Status200OK);
        root.GetProperty("rowCount").GetInt32().ShouldBe(1);
        root.TryGetProperty("totalCount", out _).ShouldBeFalse();
        var request = service.Requests.Single();
        request.Sql.ShouldBe("SELECT * FROM (\n" + Stored + "\n) AS v WHERE v.werk = @__gql_tf_0 ORDER BY v.betrag DESC");
        request.Sql.ShouldNotContain("Ehingen");
        request.Parameters!["min"].ShouldBeOfType<JsonElement>();
        request.GatewayParameters!["@__gql_tf_0"].ShouldBe("Ehingen");
        request.StructuredViewRead.ShouldBeTrue();
    }

    [Fact]
    public async Task Without_a_view_the_request_is_unchanged()
    {
        var (service, _, status) = await PostAsync($$"""{ "sql": "{{Stored}}", "parameters": { "min": 5 }, "view": null }""");

        status.ShouldBe(StatusCodes.Status200OK);
        var request = service.Requests.Single();
        request.Sql.ShouldBe(Stored);
        request.GatewayParameters.ShouldBeNull();
        request.StructuredViewRead.ShouldBeFalse();
    }

    [Fact]
    public async Task Total_count_runs_a_second_governed_statement_and_is_reported()
    {
        var (service, root, status) = await PostAsync(Body("""{ "filter": { "column": "werk", "op": "eq", "value": "Ehingen" }, "totalCount": true }"""));

        status.ShouldBe(StatusCodes.Status200OK);
        root.GetProperty("totalCount").GetInt64().ShouldBe(42);
        service.BufferedRequests.Single().Sql.ShouldStartWith("SELECT COUNT(*) AS total_count FROM (");
        service.Requests.Single().Sql.ShouldStartWith("SELECT * FROM (");
    }

    [Theory]
    [InlineData("""{ "filter": { "column": "geheim", "op": "eq", "value": 1 } }""")]
    [InlineData("""{ "groupBy": [] }""")]
    [InlineData("""{ "having": [] }""")]
    [InlineData("""{ "filter": { "column": "werk", "op": "regex", "value": "x" } }""")]
    [InlineData("""[1]""")]
    [Trait("Category", "Security")]
    public async Task A_refused_view_is_a_400_and_never_reaches_the_pipeline(string view)
    {
        var (service, root, status) = await PostAsync(Body(view));

        status.ShouldBe(StatusCodes.Status400BadRequest);
        root.GetProperty("code").GetString().ShouldBe("SQL_VIEW_INVALID");
        service.Requests.ShouldBeEmpty();
        service.BufferedRequests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Total_count_is_refused_with_wait_timeout()
    {
        var service = new RecordingService();
        var (context, response) = CreateContext(Body("""{ "totalCount": true }"""));
        context.Request.QueryString = new QueryString("?wait_timeout=5s");

        await WebSqlEndpoints.HandleWebSqlRequest(context, service, Options.Create(new GatewayOptions()), NullLoggerFactory.Instance);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        service.Requests.ShouldBeEmpty();
        service.BufferedRequests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_view_with_a_dml_statement_is_refused()
    {
        var service = new RecordingService();
        var (context, _) = CreateContext("""{ "sql": "DELETE FROM erp.sales.auftraege", "view": { "orderBy": [ { "column": "id" } ] } }""");

        await WebSqlEndpoints.HandleWebSqlRequest(context, service, Options.Create(new GatewayOptions()), NullLoggerFactory.Instance);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        service.Requests.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Restricted_scope_refuses_view_with_403_before_composition_with_counter_checks()
    {
        var options = new GatewayOptions { GraphQL = new GraphQLOptions { TableRootsOnlyScopes = ["App.Read"] } };

        // Restricted scope (matched case-insensitively by bare name) with a valid view -> 403 SQL_VIEW_NOT_ALLOWED.
        var (blockedService, blockedRoot, blockedStatus) = await PostAsync(
            Body("""{ "filter": { "column": "werk", "op": "eq", "value": "Ehingen" } }"""),
            options,
            scope: "api://erp/app.read");
        blockedStatus.ShouldBe(StatusCodes.Status403Forbidden);
        blockedRoot.GetProperty("code").GetString().ShouldBe("SQL_VIEW_NOT_ALLOWED");
        blockedService.Requests.ShouldBeEmpty();
        blockedService.BufferedRequests.ShouldBeEmpty();

        // Refused BEFORE view composition: even a malformed view answers 403 SQL_VIEW_NOT_ALLOWED (never 400 SQL_VIEW_INVALID).
        var (malformedService, malformedRoot, malformedStatus) = await PostAsync(
            Body("""{ "unsupported": true }"""),
            options,
            scope: "App.Read");
        malformedStatus.ShouldBe(StatusCodes.Status403Forbidden);
        malformedRoot.GetProperty("code").GetString().ShouldBe("SQL_VIEW_NOT_ALLOWED");
        malformedService.Requests.ShouldBeEmpty();

        // Counter-check 1: the same restricted scope can still run fixed statements without a view.
        var (plainService, _, plainStatus) = await PostAsync(
            $$"""{ "sql": "{{Stored}}", "parameters": { "min": 5 } }""",
            options,
            scope: "App.Read");
        plainStatus.ShouldBe(StatusCodes.Status200OK);
        plainService.Requests.Count.ShouldBe(1);

        // Counter-check 2: an unrestricted scope can still send a view.
        var (allowedService, _, allowedStatus) = await PostAsync(
            Body("""{ "filter": { "column": "werk", "op": "eq", "value": "Ehingen" } }"""),
            options,
            scope: "Data.Read");
        allowedStatus.ShouldBe(StatusCodes.Status200OK);
        allowedService.Requests.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Select_star_over_single_catalog_table_resolves_columns_for_view()
    {
        var tableRepo = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository([
            new Autheris.Domain.Model.TableMetadata
            {
                Identifier = new TableIdentifier("erp", "sales", "auftraege"),
                Table = new Autheris.Domain.Model.Table
                {
                    Id = Guid.NewGuid(),
                    SourceName = "erp",
                    SchemaName = "sales",
                    TableName = "auftraege",
                    IsActive = true
                },
                Columns =
                [
                    new Autheris.Domain.Model.TableColumn { ColumnName = "id", DataType = "integer" },
                    new Autheris.Domain.Model.TableColumn { ColumnName = "werk", DataType = "text" },
                    new Autheris.Domain.Model.TableColumn { ColumnName = "betrag", DataType = "decimal" }
                ]
            }
        ]);

        var (okService, _, okStatus) = await PostAsync(
            """{ "sql": "SELECT * FROM erp.sales.auftraege", "view": { "filter": { "column": "werk", "op": "eq", "value": "Ehingen" }, "orderBy": [ { "column": "betrag", "direction": "desc" } ] } }""",
            tableRepo: tableRepo);
        okStatus.ShouldBe(StatusCodes.Status200OK);
        okService.Requests.Single().Sql.ShouldContain("WHERE v.werk = @__gql_tf_0 ORDER BY v.betrag DESC");

        // Unknown column on SELECT * is still refused before reaching the pipeline.
        var (badService, badRoot, badStatus) = await PostAsync(
            """{ "sql": "SELECT * FROM erp.sales.auftraege", "view": { "filter": { "column": "geheim", "op": "eq", "value": 1 } } }""",
            tableRepo: tableRepo);
        badStatus.ShouldBe(StatusCodes.Status400BadRequest);
        badRoot.GetProperty("code").GetString().ShouldBe("SQL_VIEW_INVALID");
        badService.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Paged_view_with_free_sort_appends_declared_primary_key_tie_breaker()
    {
        var tableRepo = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository([
            new Autheris.Domain.Model.TableMetadata
            {
                Identifier = new TableIdentifier("erp", "sales", "auftraege"),
                Table = new Autheris.Domain.Model.Table
                {
                    Id = Guid.NewGuid(),
                    SourceName = "erp",
                    SchemaName = "sales",
                    TableName = "auftraege",
                    IsActive = true
                },
                Columns =
                [
                    new Autheris.Domain.Model.TableColumn { ColumnName = "id", DataType = "integer" },
                    new Autheris.Domain.Model.TableColumn { ColumnName = "werk", DataType = "text" },
                    new Autheris.Domain.Model.TableColumn { ColumnName = "betrag", DataType = "decimal" }
                ],
                PrimaryKeyColumns = ["id"]
            }
        ]);

        // Paged view with free sort appends missing projected PK column as ASC tie-breaker.
        var (pagedService, _, pagedStatus) = await PostAsync(
            Body("""{ "orderBy": [ { "column": "betrag", "direction": "desc" } ] }""", """, "page": { "size": 50 }"""),
            tableRepo: tableRepo);
        pagedStatus.ShouldBe(StatusCodes.Status200OK);
        pagedService.Requests.Single().Sql.ShouldEndWith("ORDER BY v.betrag DESC, v.id ASC");

        // Unpaged view does not alter the client's ORDER BY.
        var (unpagedService, _, unpagedStatus) = await PostAsync(
            Body("""{ "orderBy": [ { "column": "betrag", "direction": "desc" } ] }"""),
            tableRepo: tableRepo);
        unpagedStatus.ShouldBe(StatusCodes.Status200OK);
        unpagedService.Requests.Single().Sql.ShouldEndWith("ORDER BY v.betrag DESC");
    }

    [Fact]
    public async Task GroupBy_and_aggregates_compose_into_governed_request_with_group_total_count()
    {
        var (service, root, status) = await PostAsync(Body("""
            { "filter": { "column": "werk", "op": "eq", "value": "Ehingen" },
              "groupBy": ["werk"],
              "aggregates": [
                { "fn": "sum", "column": "betrag", "as": "summe" },
                { "fn": "count", "as": "anzahl" }
              ],
              "orderBy": [ { "column": "summe", "direction": "desc" } ],
              "totalCount": true }
            """));

        status.ShouldBe(StatusCodes.Status200OK);
        root.GetProperty("totalCount").GetInt64().ShouldBe(42);
        var req = service.Requests.Single();
        req.Sql.ShouldBe("SELECT v.werk, SUM(v.betrag) AS summe, COUNT(*) AS anzahl FROM (\n" + Stored + "\n) AS v WHERE v.werk = @__gql_tf_0 GROUP BY v.werk ORDER BY summe DESC");
        req.GatewayParameters!["@__gql_tf_0"].ShouldBe("Ehingen");
        service.BufferedRequests.Single().Sql.ShouldStartWith("SELECT COUNT(*) AS total_count FROM (\nSELECT v.werk FROM (");
    }

    [Fact]
    public async Task View_with_page_offset_within_max_offset_passes_offset_and_page_number()
    {
        var options = new GatewayOptions { WebSql = new WebSqlOptions { Paging = new WebSqlPagingOptions { MaxOffset = 10_000 } } };

        var (service, _, status) = await PostAsync(
            Body("""{ "orderBy": [ { "column": "id" } ] }""", """, "page": { "size": 100, "offset": 8000 }"""),
            options);

        status.ShouldBe(StatusCodes.Status200OK);
        var req = service.Requests.Single();
        req.Page.ShouldNotBeNull();
        req.Page!.Offset.ShouldBe(8000);
        req.Page.Size.ShouldBe(100);
        req.Page.Number.ShouldBe(81);

        // Exact MaxOffset boundary is accepted.
        var (atMaxService, _, atMaxStatus) = await PostAsync(
            Body("""{ "orderBy": [ { "column": "id" } ] }""", """, "page": { "size": 100, "offset": 10000 }"""),
            options);

        atMaxStatus.ShouldBe(StatusCodes.Status200OK);
        atMaxService.Requests.Single().Page!.Offset.ShouldBe(10_000);
        atMaxService.Requests.Single().Page!.Number.ShouldBe(101);

        // Zero offset with view without orderBy is accepted (same as omitting offset).
        var (zeroService, _, zeroStatus) = await PostAsync(
            Body("""{ }""", """, "page": { "size": 50, "offset": 0 }"""),
            options);

        zeroStatus.ShouldBe(StatusCodes.Status200OK);
        zeroService.Requests.Single().Page!.Offset.ShouldBe(0);
        zeroService.Requests.Single().Page!.Number.ShouldBe(1);
    }

    [Theory]
    [InlineData("""{ "sql": "SELECT id, werk, betrag FROM erp.sales.auftraege ORDER BY id", "page": { "size": 50, "offset": 100 } }""", "BAD_REQUEST")]
    [InlineData("""{ "sql": "SELECT id, werk, betrag FROM erp.sales.auftraege", "view": { "orderBy": [ { "column": "id" } ] }, "page": { "size": 50, "offset": 100 }, "next": "tok" }""", "BAD_REQUEST")]
    [InlineData("""{ "sql": "SELECT id, werk, betrag FROM erp.sales.auftraege", "view": { "orderBy": [ { "column": "id" } ] }, "page": { "size": 50, "offset": -1 } }""", "BAD_REQUEST")]
    [InlineData("""{ "sql": "SELECT id, werk, betrag FROM erp.sales.auftraege", "view": { "orderBy": [ { "column": "id" } ] }, "page": { "size": 50, "offset": 10001 } }""", "BAD_REQUEST")]
    [InlineData("""{ "sql": "SELECT id, werk, betrag FROM erp.sales.auftraege", "view": { }, "page": { "size": 50, "offset": 100 } }""", "SQL_VIEW_INVALID")]
    [Trait("Category", "Security")]
    public async Task Invalid_page_offset_is_refused_with_400_before_pipeline(string body, string expectedCode)
    {
        var options = new GatewayOptions { WebSql = new WebSqlOptions { Paging = new WebSqlPagingOptions { MaxOffset = 10_000 } } };

        var (service, root, status) = await PostAsync(body, options);

        status.ShouldBe(StatusCodes.Status400BadRequest);
        root.GetProperty("code").GetString().ShouldBe(expectedCode);
        service.Requests.ShouldBeEmpty();
        service.BufferedRequests.ShouldBeEmpty();
    }

    private sealed class RecordingService : IGovernedSqlExecutionService
    {
        public List<GovernedSqlQueryRequest> Requests { get; } = [];

        public List<GovernedSqlQueryRequest> BufferedRequests { get; } = [];

        public async Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId,
            Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            Requests.Add(request);
            var table = new DataTable();
            table.Columns.Add("id", typeof(int));
            table.Rows.Add(1);
            using var reader = table.CreateDataReader();
            await rowWriter(reader, new GovernedResultInfo(SqlResultColumns.Describe(reader), System.Collections.Immutable.ImmutableArray.Create(false)), ct);
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            BufferedRequests.Add(request);
            IReadOnlyDictionary<string, object?> row = new Dictionary<string, object?> { ["total_count"] = 42L };
            return Task.FromResult(new GovernedSqlResult(request.Sql, ["total_count"], [row], 1, 0));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

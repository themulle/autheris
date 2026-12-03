using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>Security and correctness tests for #1419 low findings (#3 fail-closed null PDP, #4 statement row limit, #5 query_dataset argument types).</summary>
[Trait("Category", "Security")]
public sealed class Issue1419LowFindingsTests
{
    private const string Tenant = "tenant-a";
    private static readonly TableIdentifier CustomersTable = new("corp", "public", "customers");

    private static TableMetadata CustomersMetadata() => new()
    {
        Identifier = CustomersTable,
        Table = new Table
        {
            TableName = "customers",
            SchemaName = "public",
            SourceName = "corp",
            SourceType = "PostgreSQL",
            Description = "Customer master"
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int", Description = "Primary customer key" },
            new TableColumn { ColumnName = "email", DataType = "varchar", Description = "Private customer email" }
        ]
    };

    private static ClaimsPrincipal CallerPrincipal() =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-MCP-USER"),
            new Claim("tenant_id", Tenant)
        ],
        "MCP"));

    [Fact]
    public async Task SemanticMcpCompiler_WithNullDecisionPoint_FailsClosedAndWithholdsColumnTextAndDocs()
    {
        var metadata = new InMemoryTableMetadataRepository(CustomersMetadata());
        var consents = new InMemoryConsentRepository(
            new Consent
            {
                TableIdentifier = CustomersTable,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid("S-1-5-21-MCP-USER"),
                TenantId = new TenantId(Tenant),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30)
            });

        var compiler = new SemanticMcpCompiler(
            metadata,
            NullLogger<SemanticMcpCompiler>.Instance,
            consentRepo: consents,
            decisionPoint: null);

        var resources = await compiler.GetSemanticResourcesAsync(principal: CallerPrincipal());

        resources.ShouldContain(r => r.Uri == "glossary://corp/public/customers");
        resources.ShouldNotContain(r => r.Uri.Contains("/columns/id/docs", StringComparison.Ordinal));
        resources.ShouldNotContain(r => r.Uri.Contains("/columns/email/docs", StringComparison.Ordinal));
        resources.ShouldAllBe(r =>
            !r.Text.Contains("Primary customer key", StringComparison.Ordinal) &&
            !r.Text.Contains("Private customer email", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SemanticMcpCompiler_WithDecisionPoint_PublishesClearColumnDocs()
    {
        var metadata = new InMemoryTableMetadataRepository(CustomersMetadata());
        var consents = new InMemoryConsentRepository(
            new Consent
            {
                TableIdentifier = CustomersTable,
                Effect = ConsentEffect.Allow,
                GranteeType = GranteeType.User,
                GranteeSid = new Sid("S-1-5-21-MCP-USER"),
                TenantId = new TenantId(Tenant),
                ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                ValidTo = DateTimeOffset.UtcNow.AddDays(30)
            });

        var compiler = new SemanticMcpCompiler(
            metadata,
            NullLogger<SemanticMcpCompiler>.Instance,
            consentRepo: consents,
            decisionPoint: PdpTestDoubles.AllowAll());

        var resources = await compiler.GetSemanticResourcesAsync(principal: CallerPrincipal());

        resources.ShouldContain(r => r.Uri == "dbt://models/corp/public/customers/columns/id/docs");
        resources.ShouldContain(r => r.Uri == "dbt://models/corp/public/customers/columns/email/docs");
    }

    [Fact]
    public async Task ApiDispatcherService_InvokeStatement_AppliesMcpRowCapAndWebSqlCeiling()
    {
        var sqlStub = new StubGovernedSqlExecutionService
        {
            OnBuffered = (req, _, _, _) => Task.FromResult(new GovernedSqlResult(req.Sql, ["id"], [], 0, 1))
        };
        var options = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions { MaxResultRows = 17 },
            WebSql = new WebSqlOptions { DefaultMaxRows = 1000, MaxAllowedRows = 500 }
        });
        var dispatcher = new ApiDispatcherService(sqlExecutionService: sqlStub, gatewayOptions: options);

        await dispatcher.InvokeApiAsync("/api/v1/statement", "POST", new Dictionary<string, object?> { ["sql"] = "SELECT 1" });

        var request = sqlStub.Requests.ShouldHaveSingleItem();
        request.RowLimit.ShouldNotBeNull();
        request.RowLimit!.MaxAllowedRows.ShouldBe(17);
        request.RowLimit.DefaultMaxRows.ShouldBe(17);

        var tighterOptions = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions { MaxResultRows = 100 },
            WebSql = new WebSqlOptions { DefaultMaxRows = 50, MaxAllowedRows = 9 }
        });
        var tighterStub = new StubGovernedSqlExecutionService
        {
            OnBuffered = (req, _, _, _) => Task.FromResult(new GovernedSqlResult(req.Sql, ["id"], [], 0, 1))
        };
        var tighterDispatcher = new ApiDispatcherService(sqlExecutionService: tighterStub, gatewayOptions: tighterOptions);

        await tighterDispatcher.InvokeApiAsync("/api/v1/statement", "POST", new Dictionary<string, object?> { ["sql"] = "SELECT 1" });

        var tightRequest = tighterStub.Requests.ShouldHaveSingleItem();
        tightRequest.RowLimit.ShouldNotBeNull();
        tightRequest.RowLimit!.MaxAllowedRows.ShouldBe(9);
        tightRequest.RowLimit.DefaultMaxRows.ShouldBe(9);
    }

    [Theory]
    [InlineData("""{"dataset":123}""")]
    [InlineData("""{"dataset":"corp.public.customers","filter":123}""")]
    [InlineData("""{"dataset":"corp.public.customers","orderBy":true}""")]
    [InlineData("""{"dataset":"corp.public.customers","select":"id"}""")]
    [InlineData("""{"dataset":"corp.public.customers","select":["id",42]}""")]
    [InlineData("""{"dataset":"corp.public.customers","limit":"ten"}""")]
    [InlineData("""{"dataset":"corp.public.customers","offset":{"x":1}}""")]
    public async Task McpToolExecutionHandler_QueryDataset_WrongArgumentTypesReturnInvalidParams(string argsJson)
    {
        var dataService = new CountingDataQueryService();
        var handler = CreateToolHandler(dataService);
        var tool = Array.Find(McpDatasetTools.Definitions().ToArray(), t => t.Name == McpDatasetTools.QueryDataset)!;

        var response = await handler.ExecuteToolAsync(tool, argsJson, Session());

        dataService.Calls.ShouldBe(0);
        using var doc = JsonDocument.Parse(response);
        var code = doc.RootElement.GetProperty("error").GetProperty("code").GetString();
        code.ShouldBe("INVALID_PARAMS");
        response.ShouldNotContain("INTERNAL_ERROR", Case.Sensitive);
    }

    [Fact]
    public async Task McpToolExecutionHandler_QueryDataset_ExplicitNullOptionalArgumentsSucceed()
    {
        var dataService = new CountingDataQueryService();
        var handler = CreateToolHandler(dataService);
        var tool = Array.Find(McpDatasetTools.Definitions().ToArray(), t => t.Name == McpDatasetTools.QueryDataset)!;

        var response = await handler.ExecuteToolAsync(
            tool,
            """{"dataset":"corp.public.customers","select":null,"filter":null,"orderBy":null,"limit":null,"offset":null}""",
            Session());

        dataService.Calls.ShouldBe(1);
        response.ShouldContain("corp.public.customers");
    }

    private static McpToolExecutionHandler CreateToolHandler(IGovernedDataQueryService dataService) =>
        new(
            StubGovernedSqlExecutionService.Empty,
            dataService,
            NullFake.Create<ICatalogDiscoveryService>(),
            NullFake.Create<IApiDispatcherService>(),
            NullFake.Create<ILineageGraphStore>(),
            new InMemoryTableMetadataRepository(CustomersMetadata()));

    private static McpSessionContext Session() =>
        new("s-1", "user-1", Tenant, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "user-1", ["DataAnalyst"], ["S-1-5-21-1"]);

    private sealed class CountingDataQueryService : IGovernedDataQueryService
    {
        public int Calls { get; private set; }

        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(new DatasetQueryEnvelope(
                Dataset: request.Table.ToString(),
                Count: 0,
                Offset: request.Offset,
                Limit: request.Limit,
                HasMore: false,
                Columns: [new DatasetColumnInfo("id", "int", false)],
                Data: []));
        }
    }
}

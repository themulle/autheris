namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.IO.Pipelines;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Autheris.Api.Extensions.DependencyInjection;
using Autheris.Api.Mcp;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Shouldly;
using Xunit;

public sealed class McpEffectiveToolSetTests
{
    private const string CatalogOnlySelection = "list_datasets,search_catalog,describe_dataset,describe_my_access";
    private const string CatalogPlusGraphQlSelection = "list_datasets,search_catalog,describe_dataset,describe_my_access,query_graphql";

    private static GatewayOptions DefaultGatewayOptions(McpOptions? mcp = null, bool webSql = true) => new()
    {
        Mcp = mcp ?? new McpOptions { Enabled = true },
        WebSql = new WebSqlOptions { Enabled = webSql },
        SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true } }
    };

    private static DefaultHttpContext HttpContextFor(
        string? headerValue = null,
        string? queryValue = null,
        bool readOnly = false,
        bool clusterAdmin = false,
        string?[]? repeatedHeaders = null)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "S-1-5-21-100"),
            new("tenant_id", "tenant-1"),
            new(ClaimTypes.Role, "Analyst")
        };
        if (clusterAdmin)
        {
            claims.Add(new(ClaimTypes.Role, "ClusterAdmin"));
        }

        if (readOnly)
        {
            claims.Add(new Claim(TokenAccessScope.ClaimType, TokenAccessScope.ReadOnlyValue, ClaimValueTypes.String, TokenAccessScope.Issuer));
        }

        var ctx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"))
        };

        if (repeatedHeaders is { Length: > 0 })
        {
            ctx.Request.Headers[ClientToolSelection.HeaderName] = repeatedHeaders;
        }
        else if (headerValue is not null)
        {
            ctx.Request.Headers[ClientToolSelection.HeaderName] = headerValue;
        }

        if (queryValue is not null)
        {
            ctx.Request.QueryString = new QueryString("?" + ClientToolSelection.QueryParameterName + "=" + Uri.EscapeDataString(queryValue));
        }

        return ctx;
    }

    [Fact]
    public void ClientToolSelection_ParsesHeadersQueriesAndBoundsSafely()
    {
        var none = ClientToolSelection.FromRequest(false, null, false, null);
        none.HasSelection.ShouldBeFalse();

        var fromHeader = ClientToolSelection.FromHeader(" List_Datasets , search_catalog ");
        fromHeader.HasSelection.ShouldBeTrue();
        fromHeader.SelectedTools!.SetEquals(["list_datasets", "search_catalog"]).ShouldBeTrue();

        var fromRepeated = ClientToolSelection.FromHeader("list_datasets", "search_catalog,describe_dataset");
        fromRepeated.SelectedTools!.SetEquals(["list_datasets", "search_catalog", "describe_dataset"]).ShouldBeTrue();

        var intersected = ClientToolSelection.FromRequest(
            hasHeader: true,
            headerValues: ["list_datasets,search_catalog,query_graphql"],
            hasQuery: true,
            queryValues: ["search_catalog,describe_dataset,query_graphql"]);
        intersected.HasSelection.ShouldBeTrue();
        intersected.SelectedTools!.SetEquals(["search_catalog", "query_graphql"]).ShouldBeTrue();

        var disjoint = ClientToolSelection.FromRequest(true, ["list_datasets"], true, ["describe_dataset"]);
        disjoint.HasSelection.ShouldBeTrue();
        disjoint.SelectedTools!.ShouldBeEmpty();

        var emptyHeader = ClientToolSelection.FromHeader("   ");
        emptyHeader.HasSelection.ShouldBeTrue();
        emptyHeader.SelectedTools!.ShouldBeEmpty();

        var emptyQuery = ClientToolSelection.FromQuery("");
        emptyQuery.HasSelection.ShouldBeTrue();
        emptyQuery.SelectedTools!.ShouldBeEmpty();

        var oversizedInput = ClientToolSelection.FromHeader(new string('a', ClientToolSelection.MaxInputLength + 1));
        oversizedInput.HasSelection.ShouldBeTrue();
        oversizedInput.SelectedTools!.ShouldBeEmpty();

        var tooManyTokens = ClientToolSelection.FromHeader(string.Join(",", Enumerable.Range(0, ClientToolSelection.MaxTokens + 1).Select(i => $"t{i}")));
        tooManyTokens.HasSelection.ShouldBeTrue();
        tooManyTokens.SelectedTools!.ShouldBeEmpty();

        var mixedMalformed = ClientToolSelection.FromHeader("list_datasets, bad token!, <script>, describe_dataset");
        mixedMalformed.HasSelection.ShouldBeTrue();
        mixedMalformed.SelectedTools!.SetEquals(["list_datasets", "describe_dataset"]).ShouldBeTrue();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CatalogOnlySelection_BuildsToolsInstructionsGuideAndResources_WithoutQueryOrSampleOrResourceLeaks(bool viaHeader)
    {
        var httpContext = viaHeader
            ? HttpContextFor(headerValue: CatalogOnlySelection)
            : HttpContextFor(queryValue: CatalogOnlySelection);
        await using var fixture = new TestFixture(httpContext);

        var serverOptions = new McpServerOptions();
        await GatewayMcpServer.ConfigureSessionOptionsAsync(httpContext, serverOptions, CancellationToken.None);

        var effective = httpContext.Items[Autheris.Application.Mcp.McpTransportItems.EffectiveToolSetKey].ShouldBeOfType<McpEffectiveToolSet>();
        effective.AllowedTools.SetEquals(["list_datasets", "search_catalog", "describe_dataset", "describe_my_access"]).ShouldBeTrue();

        // 1. ServerInstructions
        var instructions = serverOptions.ServerInstructions!;
        AssertNoExcludedTerms(instructions, includeResourceScheme: true, includeGraphQlWord: true);
        instructions.ShouldNotContain("before you write a query");

        // 2. tools/list + descriptions + input schemas
        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.Select(t => t.Name).ShouldBe(["describe_dataset", "describe_my_access", "list_datasets", "search_catalog"]);
        foreach (var tool in listTools.Tools)
        {
            AssertNoExcludedTerms(tool.Description!, includeResourceScheme: true, includeGraphQlWord: true);
            var schemaText = tool.InputSchema.GetRawText();
            AssertNoExcludedTerms(schemaText, includeResourceScheme: true, includeGraphQlWord: true);
            tool.InputSchema.TryGetProperty("properties", out var props).ShouldBeTrue();
            props.TryGetProperty("graphQlField", out _).ShouldBeFalse();
            props.TryGetProperty("sqlName", out _).ShouldBeFalse();
        }

        // 3. resources/list and resources/templates/list
        var listResources = await GatewayMcpServer.ListResourcesAsync(fixture.Context("resources/list", new ListResourcesRequestParams()), CancellationToken.None);
        var uris = listResources.Resources.Select(r => r.Uri).ToList();
        uris.ShouldContain("autheris://catalog/summary");
        uris.ShouldContain("autheris://catalog/datasources");
        uris.ShouldContain("autheris://governance/my-access");
        uris.ShouldNotContain(McpResourceProvider.QueryGuideDocUri);
        uris.ShouldNotContain("autheris://api/docs/mcp-tools");
        listResources.Resources.ShouldAllBe(r => !r.Description!.Contains("GraphQL", StringComparison.OrdinalIgnoreCase));

        var templates = await GatewayMcpServer.ListResourceTemplatesAsync(
            fixture.Context("resources/templates/list", new ListResourceTemplatesRequestParams()),
            CancellationToken.None);
        var datasetTemplate = templates.ResourceTemplates.Single(t => t.Name == "dataset");
        AssertNoExcludedTerms(datasetTemplate.Description!, includeResourceScheme: true, includeGraphQlWord: true);

        // 4. prompts/list
        var prompts = await GatewayMcpServer.ListPromptsAsync(fixture.Context("prompts/list", new ListPromptsRequestParams()), CancellationToken.None);
        prompts.Prompts.Select(p => p.Name).ShouldBe(["audit_access_compliance"]);

        // 5. McpQueryGuideBuilder + McpCallerLimitsGuideSection + summary resource read + tools doc + next step
        var guide = McpQueryGuideBuilder.Build(effective, new GraphQLOptions(), new AggregationOptions(), new WebSqlOptions { Enabled = true });
        AssertNoExcludedTerms(guide, includeResourceScheme: true, includeGraphQlWord: true);
        guide.ShouldNotContain("Gateway:GraphQL:");

        var limitsMarkdown = McpCallerLimitsGuideSection.Render(SampleCallerLimits(), effective);
        limitsMarkdown.ShouldContain(McpDatasetTools.DescribeMyAccess);
        limitsMarkdown.ShouldNotContain("GraphQL");
        limitsMarkdown.ShouldNotContain("SQL");

        var summaryRead = await GatewayMcpServer.ReadResourceAsync(
            fixture.Context("resources/read", new ReadResourceRequestParams { Uri = "autheris://catalog/summary" }),
            CancellationToken.None);
        var summaryText = ((TextResourceContents)summaryRead.Contents.Single()).Text!;
        AssertNoExcludedTerms(summaryText, includeResourceScheme: true, includeGraphQlWord: true);

        var toolsDoc = await fixture.Services.GetRequiredService<IApiDispatcherService>()
            .GetMcpToolsDocumentationAsync(effective, CancellationToken.None);
        AssertNoExcludedTerms(toolsDoc, includeResourceScheme: true, includeGraphQlWord: true);

        var nextStep = McpToolExecutionHandler.RecommendedNextStepFor(
            [new McpUseCaseCandidate("sales.dbo.orders", "sales", "Orders", 0.9, ["id"], [], "GRANTED")],
            effective);
        AssertNoExcludedTerms(nextStep, includeResourceScheme: true, includeGraphQlWord: true);
        nextStep.ShouldContain("describe_dataset");
    }

    [Fact]
    public async Task AddingQueryGraphQl_RestoresGraphQlWording_WhileOmittingSqlAndSampleRows()
    {
        var httpContext = HttpContextFor(headerValue: CatalogPlusGraphQlSelection);
        await using var fixture = new TestFixture(httpContext);

        var serverOptions = new McpServerOptions();
        await GatewayMcpServer.ConfigureSessionOptionsAsync(httpContext, serverOptions, CancellationToken.None);
        var effective = httpContext.Items[Autheris.Application.Mcp.McpTransportItems.EffectiveToolSetKey].ShouldBeOfType<McpEffectiveToolSet>();

        var instructions = serverOptions.ServerInstructions;
        instructions.ShouldNotBeNull();
        instructions!.ShouldContain(McpDatasetTools.QueryGraphQl);
        instructions.ShouldContain(McpResourceProvider.QueryGuideDocUri);
        instructions.ShouldNotContain(McpDatasetTools.QuerySql);
        instructions.ShouldNotContain(McpDatasetTools.SampleRows);

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.Select(t => t.Name).ShouldBe(["describe_dataset", "describe_my_access", "list_datasets", "query_graphql", "search_catalog"]);

        var describe = listTools.Tools.Single(t => t.Name == McpDatasetTools.DescribeDataset);
        describe.Description!.ShouldContain("GraphQL");
        describe.InputSchema.GetProperty("properties").TryGetProperty("graphQlField", out _).ShouldBeTrue();
        describe.InputSchema.GetProperty("properties").TryGetProperty("sqlName", out _).ShouldBeFalse();

        var listResources = await GatewayMcpServer.ListResourcesAsync(fixture.Context("resources/list", new ListResourcesRequestParams()), CancellationToken.None);
        listResources.Resources.Select(r => r.Uri).ShouldContain(McpResourceProvider.QueryGuideDocUri);

        var guideRead = await GatewayMcpServer.ReadResourceAsync(
            fixture.Context("resources/read", new ReadResourceRequestParams { Uri = McpResourceProvider.QueryGuideDocUri }),
            CancellationToken.None);
        var guideText = ((TextResourceContents)guideRead.Contents.Single()).Text!;
        guideText.ShouldContain(McpDatasetTools.QueryGraphQl);
        guideText.ShouldContain("POST /graphql");
        guideText.ShouldNotContain(McpDatasetTools.QuerySql);
        guideText.ShouldNotContain(McpDatasetTools.SampleRows);
        guideText.ShouldNotContain("## SQL Queries (WebSQL)");

        var templates = await GatewayMcpServer.ListResourceTemplatesAsync(
            fixture.Context("resources/templates/list", new ListResourceTemplatesRequestParams()),
            CancellationToken.None);
        templates.ResourceTemplates.Single(t => t.Name == "dataset").Description!.ShouldContain("GraphQL");

        var prompts = await GatewayMcpServer.ListPromptsAsync(fixture.Context("prompts/list", new ListPromptsRequestParams()), CancellationToken.None);
        prompts.Prompts.Select(p => p.Name).ShouldBe(["explore_dataset", "audit_access_compliance"]);
    }

    [Fact]
    public async Task SqlOnlySelection_IncludesSqlGuideWithoutGraphQlOrSampleRows()
    {
        var httpContext = HttpContextFor(repeatedHeaders: ["list_datasets,describe_dataset", "query_sql"]);
        await using var fixture = new TestFixture(httpContext);

        var serverOptions = new McpServerOptions();
        await GatewayMcpServer.ConfigureSessionOptionsAsync(httpContext, serverOptions, CancellationToken.None);
        var effective = httpContext.Items[Autheris.Application.Mcp.McpTransportItems.EffectiveToolSetKey].ShouldBeOfType<McpEffectiveToolSet>();

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        var describe = listTools.Tools.Single(t => t.Name == McpDatasetTools.DescribeDataset);
        describe.InputSchema.GetProperty("properties").TryGetProperty("sqlName", out _).ShouldBeTrue();
        describe.InputSchema.GetProperty("properties").TryGetProperty("graphQlField", out _).ShouldBeFalse();

        var guide = McpQueryGuideBuilder.Build(effective, new GraphQLOptions(), new AggregationOptions(), new WebSqlOptions { Enabled = true });
        guide.ShouldContain(McpDatasetTools.QuerySql);
        guide.ShouldContain("## SQL Queries (WebSQL)");
        guide.ShouldNotContain(McpDatasetTools.QueryGraphQl);
        guide.ShouldNotContain(McpDatasetTools.SampleRows);
        guide.ShouldNotContain("GraphQL");
        guide.ShouldNotContain("Gateway:GraphQL:");
    }

    [Fact]
    public void DeveloperCorsHeaders_IncludesXAutherisTools()
    {
        var headers = GatewayCoreServiceExtensions.DeveloperCorsHeaders(DefaultGatewayOptions());
        headers.ShouldContain(ClientToolSelection.HeaderName);
    }

    [Fact]
    public async Task ConfigureSessionOptionsAsync_SkillsExtension_FollowsEffectiveSwitches()
    {
        var catalogCtx = HttpContextFor(headerValue: CatalogOnlySelection);
        await using (var catalogFixture = new TestFixture(catalogCtx))
        {
            var serverOptions = new McpServerOptions
            {
                Handlers = new McpServerHandlers
                {
                    ListResourcesHandler = GatewayMcpServer.ListResourcesAsync,
                    ReadResourceHandler = GatewayMcpServer.ReadResourceAsync
                }
            };
            await GatewayMcpServer.ConfigureSessionOptionsAsync(catalogCtx, serverOptions, CancellationToken.None);

            (serverOptions.Capabilities?.Extensions?.ContainsKey(GatewayMcpServer.SkillsExtensionId) ?? false).ShouldBeFalse();
#pragma warning disable MCPEXP002
            (serverOptions.RequestHandlers?.Any(h => h.Method == GatewayMcpServer.SkillsListMethod || h.Method == GatewayMcpServer.SkillsGetMethod) ?? false).ShouldBeFalse();
#pragma warning restore MCPEXP002

            var c2s = new Pipe();
            var s2c = new Pipe();
            await using var server = McpServer.Create(new StreamServerTransport(c2s.Reader.AsStream(), s2c.Writer.AsStream()), serverOptions, NullLoggerFactory.Instance, catalogFixture.Services);
            using var cts = new CancellationTokenSource();
            var serverRun = server.RunAsync(cts.Token);
            await using var client = await McpClient.CreateAsync(new StreamClientTransport(c2s.Writer.AsStream(), s2c.Reader.AsStream()), cancellationToken: cts.Token);

            (client.ServerCapabilities.Extensions?.ContainsKey(GatewayMcpServer.SkillsExtensionId) ?? false).ShouldBeFalse();
            var listEx = await Should.ThrowAsync<McpProtocolException>(async () =>
                await client.SendRequestAsync(new JsonRpcRequest { Method = GatewayMcpServer.SkillsListMethod, Params = new JsonObject() }, cts.Token));
            listEx.ErrorCode.ShouldBe(McpErrorCode.MethodNotFound);

            var readEx = await Should.ThrowAsync<McpProtocolException>(async () =>
                await client.ReadResourceAsync(McpResourceProvider.QuerySkillUri, cancellationToken: cts.Token));
            readEx.ErrorCode.ShouldBe(McpErrorCode.ResourceNotFound);

            await c2s.Writer.CompleteAsync();
            await s2c.Writer.CompleteAsync();
            await cts.CancelAsync();
            try { await serverRun; } catch (OperationCanceledException) { }
        }

        var gqlCtx = HttpContextFor(headerValue: CatalogPlusGraphQlSelection);
        await using (var gqlFixture = new TestFixture(gqlCtx))
        {
            var serverOptions = new McpServerOptions
            {
                Handlers = new McpServerHandlers
                {
                    ListResourcesHandler = GatewayMcpServer.ListResourcesAsync,
                    ReadResourceHandler = GatewayMcpServer.ReadResourceAsync
                }
            };
            await GatewayMcpServer.ConfigureSessionOptionsAsync(gqlCtx, serverOptions, CancellationToken.None);

            serverOptions.Capabilities?.Extensions.ShouldNotBeNull();
            serverOptions.Capabilities!.Extensions!.ContainsKey(GatewayMcpServer.SkillsExtensionId).ShouldBeTrue();

            var c2s = new Pipe();
            var s2c = new Pipe();
            await using var server = McpServer.Create(new StreamServerTransport(c2s.Reader.AsStream(), s2c.Writer.AsStream()), serverOptions, NullLoggerFactory.Instance, gqlFixture.Services);
            using var cts = new CancellationTokenSource();
            var serverRun = server.RunAsync(cts.Token);
            await using var client = await McpClient.CreateAsync(new StreamClientTransport(c2s.Writer.AsStream(), s2c.Reader.AsStream()), cancellationToken: cts.Token);

            var listResponse = await client.SendRequestAsync(new JsonRpcRequest { Method = GatewayMcpServer.SkillsListMethod, Params = new JsonObject() }, cts.Token);
            var uris = listResponse.Result!["skills"]![0]!["resources"]!.AsArray().Select(r => r!["uri"]!.GetValue<string>()).ToList();
            uris.ShouldContain(McpResourceProvider.QuerySkillUri);
            uris.ShouldContain("skill://autheris-query/graphql-paging.md");
            uris.ShouldNotContain("skill://autheris-query/sql.md");

            var skillDoc = (await client.ReadResourceAsync(McpResourceProvider.QuerySkillUri, cancellationToken: cts.Token))
                .Contents.OfType<TextResourceContents>().Single().Text;
            skillDoc.ShouldNotContain("sql.md");
            skillDoc.ShouldNotContain("WebSQL");

            var auditBeforeDenied = gqlFixture.Audit.Entries.Count;
            var sqlEx = await Should.ThrowAsync<McpProtocolException>(async () =>
                await client.ReadResourceAsync("skill://autheris-query/sql.md", cancellationToken: cts.Token));
            sqlEx.ErrorCode.ShouldBe(McpErrorCode.ResourceNotFound);
            gqlFixture.Audit.Entries.Count.ShouldBe(auditBeforeDenied);

            await c2s.Writer.CompleteAsync();
            await s2c.Writer.CompleteAsync();
            await cts.CancelAsync();
            try { await serverRun; } catch (OperationCanceledException) { }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1347_01_ReadOnly_token_selecting_request_access_or_admin_tools_is_denied_and_hidden()
    {
        var httpContext = HttpContextFor(headerValue: "list_datasets,request_access,admin_plan_access", readOnly: true, clusterAdmin: true);
        await using var fixture = new TestFixture(httpContext);

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.Select(t => t.Name).ShouldBe([McpDatasetTools.ListDatasets]);

        var requestAccess = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, McpDatasetTools.RequestAccess, "{}", CancellationToken.None);
        var adminPlan = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, McpAdminTools.PlanAccess, "{}", CancellationToken.None);
        var unknown = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, "never_registered_tool_xyz", "{}", CancellationToken.None);

        AssertByteIdenticalToolNotAvailable(requestAccess, unknown);
        AssertByteIdenticalToolNotAvailable(adminPlan, unknown);
        fixture.Executor.CallCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1347_02_NonAdmin_requesting_admin_tool_is_denied_even_when_selected()
    {
        var httpContext = HttpContextFor(headerValue: "admin_plan_access,list_datasets", readOnly: false, clusterAdmin: false);
        await using var fixture = new TestFixture(httpContext);

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.Select(t => t.Name).ShouldBe([McpDatasetTools.ListDatasets]);

        var denied = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, McpAdminTools.PlanAccess, "{}", CancellationToken.None);
        var unknown = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, "never_registered_tool_xyz", "{}", CancellationToken.None);
        AssertByteIdenticalToolNotAvailable(denied, unknown);
        fixture.Audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.TargetTable == McpAdminTools.PlanAccess);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1347_03_Config_disabled_tool_in_selection_never_reappears()
    {
        var opts = DefaultGatewayOptions(new McpOptions { Enabled = true, DisabledTools = [McpDatasetTools.SampleRows] });
        var httpContext = HttpContextFor(headerValue: "sample_rows,list_datasets");
        await using var fixture = new TestFixture(httpContext, opts);

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.Select(t => t.Name).ShouldBe([McpDatasetTools.ListDatasets]);

        var denied = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, McpDatasetTools.SampleRows, """{"dataset":"a.b.c"}""", CancellationToken.None);
        var unknown = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, "never_registered_tool_xyz", "{}", CancellationToken.None);
        AssertByteIdenticalToolNotAvailable(denied, unknown);
        fixture.Executor.CallCount.ShouldBe(0);
    }

    [Theory]
    [InlineData(null, "")]
    [InlineData("   ", null)]
    [InlineData("completely_unknown_tool_abc", null)]
    [Trait("Category", "Security")]
    public async Task SEC_1347_04_Empty_or_unknown_selection_narrows_to_empty_and_denies_all_calls(string? header, string? query)
    {
        var httpContext = HttpContextFor(headerValue: header, queryValue: query);
        await using var fixture = new TestFixture(httpContext);

        var serverOptions = new McpServerOptions();
        await GatewayMcpServer.ConfigureSessionOptionsAsync(httpContext, serverOptions, CancellationToken.None);
        AssertNoExcludedTerms(serverOptions.ServerInstructions!, includeResourceScheme: true, includeGraphQlWord: true);

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.ShouldBeEmpty();

        var denied = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, McpDatasetTools.ListDatasets, "{}", CancellationToken.None);
        var unknown = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, "never_registered_tool_xyz", "{}", CancellationToken.None);
        AssertByteIdenticalToolNotAvailable(denied, unknown);
        fixture.Audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.TargetTable == McpDatasetTools.ListDatasets);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1347_05_Header_and_query_intersection_prevents_widening_and_never_echoes_raw_tokens()
    {
        const string payloadToken = "evil_injected_token_marker_1347";
        var httpContext = HttpContextFor(headerValue: "list_datasets,query_graphql", queryValue: $"describe_dataset,{payloadToken}");
        await using var fixture = new TestFixture(httpContext);

        var serverOptions = new McpServerOptions();
        await GatewayMcpServer.ConfigureSessionOptionsAsync(httpContext, serverOptions, CancellationToken.None);
        serverOptions.ServerInstructions!.ShouldNotContain(payloadToken);

        var listTools = await GatewayMcpServer.ListToolsAsync(fixture.Context("tools/list", new ListToolsRequestParams()), CancellationToken.None);
        listTools.Tools.ShouldBeEmpty();

        var denied = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, McpDatasetTools.ListDatasets, "{}", CancellationToken.None);
        var unknown = await GatewayMcpServer.CallGuardedToolAsync(fixture.Services, "never_registered_tool_xyz", "{}", CancellationToken.None);
        AssertByteIdenticalToolNotAvailable(denied, unknown);

        var deniedText = ((TextContentBlock)denied.Content.Single()).Text;
        deniedText.ShouldNotContain(payloadToken);
        foreach (var entry in fixture.Audit.Entries)
        {
            entry.DetailsJson.ShouldNotContain(payloadToken);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1347_06_Tool_call_outside_selection_is_byte_identical_to_unknown_tool_and_audits_deny()
    {
        var httpContext = HttpContextFor(headerValue: CatalogOnlySelection);
        await using var fixture = new TestFixture(httpContext);

        var excluded = await GatewayMcpServer.CallGuardedToolAsync(
            fixture.Services,
            McpDatasetTools.QueryGraphQl,
            """{"query":"{ orders { id } }"}""",
            CancellationToken.None);
        var unknown = await GatewayMcpServer.CallGuardedToolAsync(
            fixture.Services,
            "never_registered_tool_xyz",
            """{"query":"{ orders { id } }"}""",
            CancellationToken.None);

        AssertByteIdenticalToolNotAvailable(excluded, unknown);
        fixture.Executor.CallCount.ShouldBe(0);
        fixture.Audit.Entries.ShouldContain(e => e.Decision == "DENY" && e.TargetTable == McpDatasetTools.QueryGraphQl);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1347_07_Gated_resource_and_prompt_outside_selection_fail_closed()
    {
        var httpContext = HttpContextFor(headerValue: CatalogOnlySelection);
        await using var fixture = new TestFixture(httpContext);

        var gatedGuide = await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.ReadResourceAsync(
                fixture.Context("resources/read", new ReadResourceRequestParams { Uri = McpResourceProvider.QueryGuideDocUri }),
                CancellationToken.None));
        var unknownResource = await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.ReadResourceAsync(
                fixture.Context("resources/read", new ReadResourceRequestParams { Uri = "autheris://api/does-not-exist" }),
                CancellationToken.None));

        gatedGuide.ErrorCode.ShouldBe(unknownResource.ErrorCode);
        gatedGuide.ErrorCode.ShouldBe(McpErrorCode.ResourceNotFound);

        var gatedPrompt = await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.GetPromptAsync(
                fixture.Context("prompts/get", new GetPromptRequestParams { Name = "explore_dataset" }),
                CancellationToken.None));
        var unknownPrompt = await Should.ThrowAsync<McpProtocolException>(async () =>
            await GatewayMcpServer.GetPromptAsync(
                fixture.Context("prompts/get", new GetPromptRequestParams { Name = "no_such_prompt" }),
                CancellationToken.None));

        gatedPrompt.ErrorCode.ShouldBe(unknownPrompt.ErrorCode);
        gatedPrompt.Message.Replace("explore_dataset", "<P>", StringComparison.Ordinal)
            .ShouldBe(unknownPrompt.Message.Replace("no_such_prompt", "<P>", StringComparison.Ordinal));
    }

    private static void AssertNoExcludedTerms(string text, bool includeResourceScheme, bool includeGraphQlWord)
    {
        text.ShouldNotContain("query_graphql", Case.Insensitive);
        text.ShouldNotContain("query_sql", Case.Insensitive);
        text.ShouldNotContain("sample_rows", Case.Insensitive);
        if (includeResourceScheme)
        {
            text.ShouldNotContain("autheris://", Case.Insensitive);
        }

        if (includeGraphQlWord)
        {
            text.ShouldNotContain("GraphQL", Case.Insensitive);
        }
    }

    private static void AssertByteIdenticalToolNotAvailable(CallToolResult actual, CallToolResult unknownBaseline)
    {
        actual.IsError.ShouldBe(true);
        unknownBaseline.IsError.ShouldBe(true);
        var actualText = ((TextContentBlock)actual.Content.Single()).Text;
        var unknownText = ((TextContentBlock)unknownBaseline.Content.Single()).Text;
        actualText.ShouldBe(unknownText);
        actualText.ShouldContain(McpErrorCodes.ToolNotAvailable);
        actual.StructuredContent.ShouldNotBeNull();
        unknownBaseline.StructuredContent.ShouldNotBeNull();
        actual.StructuredContent!.Value.GetRawText().ShouldBe(unknownBaseline.StructuredContent!.Value.GetRawText());
    }

    [Fact]
    public void McpEffectiveSwitchScope_EntersRestoresAndDrivesAccessHints()
    {
        McpEffectiveSwitchScope.Current.ShouldBeNull();
        var options = DefaultGatewayOptions();
        var baseSwitches = ReadPathSwitches.From(options);
        var registry = new McpToolRegistry(Options.Create(options), null, baseSwitches);
        var catalogOnly = McpEffectiveToolSet.Create(
            registry,
            baseSwitches,
            null,
            false,
            ClientToolSelection.FromHeader(CatalogOnlySelection));

        using (McpEffectiveSwitchScope.Enter(baseSwitches))
        {
            McpEffectiveSwitchScope.Current.ShouldBeSameAs(baseSwitches);
            using (McpEffectiveSwitchScope.Enter(catalogOnly))
            {
                McpEffectiveSwitchScope.Current.ShouldBeSameAs(catalogOnly);
                var hints = new McpAccessHints(catalogOnly);
                AssertNoExcludedTerms(hints.Guidance()!, includeResourceScheme: true, includeGraphQlWord: true);
                AssertNoExcludedTerms(hints.Tip(200), includeResourceScheme: true, includeGraphQlWord: true);
                AssertNoExcludedTerms(hints.OverviewGuidance(200, 5), includeResourceScheme: true, includeGraphQlWord: true);
                hints.GraphQlEndpointDescription().ShouldNotContain("query_graphql");
            }

            McpEffectiveSwitchScope.Current.ShouldBeSameAs(baseSwitches);
        }

        McpEffectiveSwitchScope.Current.ShouldBeNull();
    }

    private static CallerQueryLimits SampleCallerLimits()
    {
        var v = new LimitValue(100, "installation");
        return new CallerQueryLimits(
            "Standard",
            new ConcurrencyLimits(v, v, v),
            v,
            v,
            new SqlQueryLimits(v, v, v, v, v, v, v, v, "cost model"),
            new GraphQlQueryLimits(v, v, v, v));
    }

    private sealed class TestFixture : IAsyncDisposable
    {
        public ServiceProvider Services { get; }
        public McpServer Server { get; }
        public InMemoryAuditLogRepository Audit { get; }
        public FakeQueryExecutor Executor { get; }
        public FakeSemanticCompiler Compiler { get; }
        public FakeCatalogDiscoveryService Discovery { get; }

        public TestFixture(DefaultHttpContext httpContext, GatewayOptions? options = null, bool withCompiler = true)
        {
            options ??= DefaultGatewayOptions();
            var switches = ReadPathSwitches.From(options);
            var registry = new McpToolRegistry(Options.Create(options), null, switches);
            Audit = new InMemoryAuditLogRepository();
            Executor = new FakeQueryExecutor();
            Compiler = new FakeSemanticCompiler();
            Discovery = new FakeCatalogDiscoveryService(55);

            var guardrail = new AiDataGuardrailService(
                registry,
                Options.Create(options),
                NullLogger<AiDataGuardrailService>.Instance,
                Audit,
                queryExecutor: Executor,
                switches: switches,
                decisionPoint: PdpTestDoubles.AllowAll(),
                tableMetadataRepository: PdpTestDoubles.AnyTable());

            var dispatcher = new ApiDispatcherService(
                gatewayOptions: Options.Create(options),
                switches: switches);
            var resourceProvider = new McpResourceProvider(Discovery, dispatcher, switches);

            var sc = new ServiceCollection();
            sc.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor { HttpContext = httpContext });
            sc.AddSingleton(Options.Create(options));
            sc.AddSingleton<IReadPathSwitches>(switches);
            sc.AddSingleton<IMcpToolRegistry>(registry);
            sc.AddSingleton<IAiDataGuardrailService>(guardrail);
            sc.AddSingleton<IApiDispatcherService>(dispatcher);
            sc.AddSingleton<IMcpResourceProvider>(resourceProvider);
            if (withCompiler)
            {
                sc.AddSingleton<ISemanticMcpCompiler>(Compiler);
            }

            Services = sc.BuildServiceProvider();
            httpContext.RequestServices = Services;
            Server = McpServer.Create(new FakeTransport(), new McpServerOptions(), NullLoggerFactory.Instance, Services);
        }

        public RequestContext<TParams> Context<TParams>(string method, TParams parameters) =>
            new(Server, new JsonRpcRequest { Method = method, Id = new RequestId(1) }, parameters) { Services = Services };

        public async ValueTask DisposeAsync() => await Services.DisposeAsync();
    }

    private sealed class FakeTransport : ITransport
    {
        private readonly Channel<JsonRpcMessage> _channel = Channel.CreateUnbounded<JsonRpcMessage>();
        public string? SessionId => null;
        public ChannelReader<JsonRpcMessage> MessageReader => _channel.Reader;
        public Task SendMessageAsync(JsonRpcMessage message, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public ValueTask DisposeAsync()
        {
            _channel.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeQueryExecutor : IMcpQueryExecutor
    {
        public int CallCount { get; private set; }

        public Task<string> ExecuteOperationAsync(
            McpToolDefinition tool,
            string argumentsJson,
            McpSessionContext sessionContext,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            return Task.FromResult("""{"ok":true}""");
        }
    }

    private sealed class FakeSemanticCompiler : ISemanticMcpCompiler
    {
        public Task<McpToolDefinition> CompileToolAsync(string toolName, TableIdentifier targetTable, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<McpResourceItem>> GetSemanticResourcesAsync(
            string? domainScope = null,
            ClaimsPrincipal? principal = null,
            CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<McpResourceItem>>([]);

        public Task<McpResourcePage> ListSemanticResourceUrisAsync(
            ClaimsPrincipal? principal,
            string? cursor = null,
            int pageSize = 100,
            CancellationToken ct = default) =>
            Task.FromResult(new McpResourcePage([], null));

        public Task<McpResourceItem?> ReadSemanticResourceAsync(
            ClaimsPrincipal? principal,
            string uri,
            CancellationToken ct = default) =>
            Task.FromResult<McpResourceItem?>(null);
    }

    private sealed class FakeCatalogDiscoveryService(int datasetCount) : ICatalogDiscoveryService
    {
        public Task<IReadOnlyList<CatalogDatasetSummary>> ListDatasetsAsync(RequestContext context, CancellationToken ct = default)
        {
            var list = Enumerable.Range(0, datasetCount)
                .Select(i => new CatalogDatasetSummary($"d{i % 3}.dbo.t{i}", $"d{i % 3}", "dbo", $"t{i}", "Sql", "Internal", "desc", true))
                .ToArray();
            return Task.FromResult<IReadOnlyList<CatalogDatasetSummary>>(list);
        }

        public Task<DiscoveryFacets> ListFacetsAsync(RequestContext context, CancellationToken ct = default) =>
            Task.FromResult(new DiscoveryFacets(0, []));

        public Task<CatalogDatasetDetail?> GetDatasetDetailAsync(TableIdentifier table, RequestContext context, CancellationToken ct = default) =>
            Task.FromResult<CatalogDatasetDetail?>(null);

        public Task<IReadOnlyList<CatalogDatasetSummary>> SearchCatalogAsync(string query, string? domain, RequestContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogDatasetSummary>>([]);

        public Task<IReadOnlyList<CatalogSearchHit>> SearchCatalogDetailedAsync(CatalogSearchQuery query, RequestContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogSearchHit>>([]);

        public Task<IReadOnlyList<CatalogDatasourceSummary>> ListDatasourcesAsync(RequestContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<CatalogDatasourceSummary>>([]);

        public Task<DatasourceRegistrationResult> RegisterDatasourceAsync(DatasourceRegistrationRequest request, RequestContext context, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

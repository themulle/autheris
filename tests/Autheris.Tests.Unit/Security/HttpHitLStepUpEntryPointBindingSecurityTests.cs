using System.Reflection;
using System.Text;
using Autheris.Api.Middleware;
using Autheris.Application.Security;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Security;

/// <summary>Every HTTP request is one step-up operation: the layers it runs through share one approval, a different request needs its own.</summary>
[Trait("Category", "Security")]
public sealed class HttpHitLStepUpEntryPointBindingSecurityTests
{
    private static async Task<IHitLStepUpTicketContext> BindAsync(string method, string path, string query = "", string? body = null, int? bodyLimit = null, bool enabled = true)
    {
        var services = new ServiceCollection()
            .AddScoped<IHitLStepUpTicketContext, HitLStepUpTicketContext>()
            .AddSingleton(Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions { HitLStepUp = new() { Enabled = enabled } }))
            .BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services.CreateScope().ServiceProvider };
        context.Request.Method = method;
        context.Request.Path = path;
        context.Request.QueryString = new QueryString(query);
        if (body is not null)
        {
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            context.Request.ContentLength = bodyLimit ?? body.Length;
        }

        string? seenBody = null;
        await HttpStepUpOperationBindingMiddleware.BindAsync(context, async c =>
        {
            using var reader = new StreamReader(c.Request.Body, Encoding.UTF8, leaveOpen: true);
            seenBody = await reader.ReadToEndAsync();
        });
        if (body is not null)
        {
            seenBody.ShouldBe(body);
        }

        return context.RequestServices.GetRequiredService<IHitLStepUpTicketContext>();
    }

    [Fact]
    public async Task Request_IsBoundToMethodPathQueryAndBody()
    {
        var baseline = await BindAsync("GET", "/api/v1/data/a/b/c", "?select=id&top=1");
        baseline.OperationSurface.ShouldBe(HitLStepUpOperationPayload.HttpSurface);

        (await BindAsync("GET", "/api/v1/data/a/b/c", "?top=1&select=id")).CanonicalPayload.ShouldBe(baseline.CanonicalPayload);
        (await BindAsync("GET", "/api/v1/data/a/b/c", "?select=id&top=1000")).CanonicalPayload.ShouldNotBe(baseline.CanonicalPayload);
        (await BindAsync("GET", "/api/v1/data/a/b/d", "?select=id&top=1")).CanonicalPayload.ShouldNotBe(baseline.CanonicalPayload);
        (await BindAsync("POST", "/odata/v4/$batch", body: "{\"a\":1}")).CanonicalPayload
            .ShouldNotBe((await BindAsync("POST", "/odata/v4/$batch", body: "{\"a\":2}")).CanonicalPayload);
    }

    [Fact]
    public async Task DisabledStepUp_BindsNothing()
    {
        (await BindAsync("POST", "/api/v1/x", body: "{}", enabled: false)).OperationSurface.ShouldBeNull();
    }

    [Fact]
    public async Task RequestWithABodyTooLargeToDigest_StaysUnbound()
    {
        var ctx = await BindAsync("POST", "/api/v1/x", body: "{}", bodyLimit: HttpStepUpOperationBindingMiddleware.MaxBodyBytes + 1);
        ctx.OperationSurface.ShouldBeNull();
    }

    private static async Task<(HttpContext Context, byte[] Seen)> RunChunkedAsync(Stream body)
    {
        var services = new ServiceCollection()
            .AddScoped<IHitLStepUpTicketContext, HitLStepUpTicketContext>()
            .AddSingleton(Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions { HitLStepUp = new() { Enabled = true } }))
            .BuildServiceProvider();
        var context = new DefaultHttpContext { RequestServices = services.CreateScope().ServiceProvider };
        context.Request.Method = "POST";
        context.Request.Body = body;
        var seen = new MemoryStream();
        await HttpStepUpOperationBindingMiddleware.BindAsync(context, c => c.Request.Body.CopyToAsync(seen));
        return (context, seen.ToArray());
    }

    [Theory]
    [InlineData(HttpStepUpOperationBindingMiddleware.MaxBodyBytes + 1)]
    [InlineData((3 * HttpStepUpOperationBindingMiddleware.MaxBodyBytes) + 17)]
    public async Task ChunkedBodyTooLargeToDigest_IsPassedOnCompletely_AndNotBufferedFurther(int length)
    {
        var content = new byte[length];
        new Random(5).NextBytes(content);
        using var chunked = new ForwardOnlyStream(content);

        var (context, seen) = await RunChunkedAsync(chunked);

        seen.AsSpan().SequenceEqual(content).ShouldBeTrue();
        context.Request.Body.CanSeek.ShouldBeFalse();
        context.RequestServices.GetRequiredService<IHitLStepUpTicketContext>().OperationSurface.ShouldBeNull();
    }

    [Theory]
    [InlineData(HttpStepUpOperationBindingMiddleware.MemoryThresholdBytes, true)]
    [InlineData(HttpStepUpOperationBindingMiddleware.MemoryThresholdBytes + 1, false)]
    public async Task SmallBody_IsNotWrittenToTheTemporaryDirectory(int length, bool inMemory)
    {
        var content = Enumerable.Repeat((byte)7, length).ToArray();

        var (context, seen) = await RunChunkedAsync(new ForwardOnlyStream(content));

        seen.ShouldBe(content);
        context.Request.Body.ShouldBeOfType<Microsoft.AspNetCore.WebUtilities.FileBufferingReadStream>().InMemory.ShouldBe(inMemory);
        context.RequestServices.GetRequiredService<IHitLStepUpTicketContext>().OperationSurface.ShouldNotBeNull();
        await context.Request.Body.DisposeAsync();
    }

    [Fact]
    public async Task BodyThatBreaksOffWhileItIsRead_EndsTheRequest()
    {
        await Should.ThrowAsync<IOException>(() => RunChunkedAsync(new ForwardOnlyStream(new byte[40_000], failAt: 20_000)));
    }

    [Fact]
    public async Task ARequestThatHostsTwoReads_NeedsOneApprovalForTheWholeOperation_AndOtherRequestsNeedTheirOwn()
    {
        var fx = new HitLHttpTestFixture();
        var ctx = await BindAsync("POST", "/odata/v4/$batch", body: "{\"requests\":2}");
        var ticket = await Approved(fx, ctx);
        var enforcer = fx.CreateEnforcer(ctx);

        (await enforcer.EnforceAsync(Read(fx, "read-a", ticket))).Allowed.ShouldBeTrue();
        (await enforcer.EnforceAsync(Read(fx, "read-b"))).Allowed.ShouldBeTrue();

        var other = await BindAsync("POST", "/odata/v4/$batch", body: "{\"requests\":3}");
        await Should.ThrowAsync<GatewayForbiddenException>(() => fx.CreateEnforcer(other).EnforceAsync(Read(fx, "read-a", ticket)).AsTask());
    }

    private static HitLStepUpRequest Read(HitLHttpTestFixture fx, string payload, string? ticket = null) =>
        new("http:data", fx.AgentAlice, "agent-alice", [new HitLStepUpTableTarget(HitLHttpTestFixture.SecretTable)], ticket, payload);

    private static async Task<string> Approved(HitLHttpTestFixture fx, IHitLStepUpTicketContext ctx)
    {
        var challenge = await Should.ThrowAsync<HitLStepUpRequiredException>(() =>
            fx.CreateEnforcer(ctx).EnforceAsync(Read(fx, "read-a")).AsTask());
        await fx.ApproveAsync(challenge.TicketId, approverSid: "sec-approver");
        return challenge.TicketId;
    }

    /// <summary>
    /// A service that holds the step-up enforcer reads data on behalf of a client request. Each one is reached through an HTTP request (bound
    /// by the middleware), a GraphQL or MCP operation (bound by their entry points) or its own scope (job worker). A new holder must be
    /// listed here with the entry point that binds it before it can ship.
    /// </summary>
    private static readonly string[] EnforcerHolders =
    [
        "AiDataGuardrailService",                    // MCP: ReplaceOperationBinding per tool call
        "GatewayExecutionService",                   // REST table, OData, GraphQL flat: HTTP middleware / GraphQL binding
        "GovernedAggregationService",                // analytics (REST, GraphQL): HTTP middleware / GraphQL binding
        "GovernedChangeDetectionService",            // change feed: HTTP middleware
        "GovernedDataQueryService",                  // REST data, bulk reads, discovery samples: HTTP middleware
        "GovernedProcedureExecutionService",         // procedures and CALL: HTTP middleware / WebSQL binding
        "GovernedSqlExecutionDependencies",          // SQL executor options (WebSQL, saved queries, Arrow, Parquet, jobs, Trino)
        "GovernedSqlRewriteDependencies",            // SQL rewriter (same entry points)
        "GovernedTreeQueryService",                  // GraphQL tree: GraphQL binding
        "OlapStagingService",                        // OLAP: HTTP middleware
        "SemanticMetricQueryService",                // metrics (REST, GraphQL, MCP): HTTP middleware / GraphQL binding
        "FederatedDuckDbExecutionService",           // cross-source SQL: same entry points as the SQL executor
        "GovernedSqlRewriter",                       // SQL rewriter itself (same entry points as the SQL executor)
        "DecisionTraceBuilder",                      // access explanation: reads applicability only, never a ticket
        "HitLStepUpTraceContributor",                // access explanation: same
        "AllTablesStepUpFilter"                      // GraphQL subscriptions drop step-up events; no ticket
    ];

    [Fact]
    public void OnlyKnownTypesHoldTheStepUpEnforcer()
    {
        var holders = new HashSet<string>();
        foreach (var assembly in new[] { typeof(IHitLStepUpEnforcer).Assembly, typeof(Autheris.GraphQL.Interceptors.StepUpOperationBindingMiddleware).Assembly })
        {
            foreach (var type in assembly.GetTypes())
            {
                var flags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
                var holds = type.GetConstructors(flags).Any(c => c.GetParameters().Any(p => p.ParameterType == typeof(IHitLStepUpEnforcer)))
                    || type.GetFields(flags).Any(f => f.FieldType == typeof(IHitLStepUpEnforcer))
                    || type.GetProperties(flags).Any(p => p.PropertyType == typeof(IHitLStepUpEnforcer));
                if (holds && !type.Name.StartsWith('<'))
                {
                    holders.Add(type.Name);
                }
            }
        }

        holders.Except(EnforcerHolders).ShouldBeEmpty("A new holder of the step-up enforcer must be bound to an entry point and listed in this test.");
    }

    /// <summary>The binding reads the body before the endpoint runs, so the size limit of MCP has to be known to the routing middleware.</summary>
    [Fact]
    public async Task TheMcpEndpointCarriesItsSizeLimitAsMetadata()
    {
        var options = new Autheris.Domain.Options.GatewayOptions { Mcp = new() { Enabled = true } };
        var services = new ServiceCollection().AddLogging().AddRouting()
            .AddSingleton<Microsoft.Extensions.Hosting.IHostApplicationLifetime, Microsoft.Extensions.Hosting.Internal.ApplicationLifetime>();
        Autheris.Api.Mcp.GatewayMcpServer.AddGatewayMcpServer(services, options);
        await using var provider = services.BuildServiceProvider();
        var routes = new Autheris.Tests.Unit.Catalog.CatalogTestEndpointRouteBuilder(provider);

        Autheris.Api.Endpoints.McpEndpoints.MapMcpEndpoints(routes, options);

        var endpoints = routes.DataSources.SelectMany(d => d.Endpoints)
            .Where(e => e.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.HttpMethodMetadata>()?.HttpMethods.Contains("POST") == true)
            .ToList();
        endpoints.ShouldNotBeEmpty();
        endpoints.ShouldAllBe(e => e.Metadata.GetMetadata<Microsoft.AspNetCore.Http.Metadata.IRequestSizeLimitMetadata>() != null);
    }

    /// <summary>A request body without a declared length, as the server hands it out.</summary>
    private sealed class ForwardOnlyStream(byte[] content, int failAt = int.MaxValue) : MemoryStream(content)
    {
        public override bool CanSeek => false;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.Position >= failAt
                ? throw new IOException("connection reset")
                : base.ReadAsync(buffer[..Math.Min(buffer.Length, 5000)], cancellationToken);
    }
}

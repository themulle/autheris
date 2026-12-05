namespace Autheris.Tests.Unit.Api;

using System;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.DataSources;
using Autheris.Application.Sql.Functions;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql.Functions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Sql.Functions.FunctionReferenceFixtures;

public sealed class WebSqlFunctionsEndpointTests
{
    private static readonly Autheris.Domain.Model.TableMetadata Pg = SqlTable("crm", "orders");
    private static readonly Autheris.Domain.Model.TableMetadata MsSql = SqlTable("erp", "invoices", "SqlServer");
    private static readonly Autheris.Domain.Model.TableMetadata Secret = SqlTable("hr", "salaries");

    private sealed class Rig
    {
        public MutableMonitor Monitor { get; }

        private readonly IWebSqlFunctionReferenceService _service;

        public Rig(GatewayOptions? options = null)
        {
            var (service, monitor) = Create([Pg, MsSql, Secret], [Pg, MsSql], options);
            _service = service;
            Monitor = monitor;
        }

        public async Task<DefaultHttpContext> GetAsync(string query = "", string? ifNoneMatch = null, ClaimsPrincipal? user = null, string traceId = "t1")
        {
            var ingress = new IngressTransportContext();
            ingress.Set(DataSourceTransportFlags.WebSql);
            var services = new ServiceCollection().AddSingleton<IIngressTransportContext>(ingress).BuildServiceProvider();
            var context = new DefaultHttpContext { RequestServices = services, User = user ?? User(), TraceIdentifier = traceId };
            context.Request.Method = "GET";
            context.Request.Path = "/api/v1/sql/functions";
            context.Request.QueryString = new QueryString(query);
            if (ifNoneMatch is not null)
            {
                context.Request.Headers.IfNoneMatch = ifNoneMatch;
            }

            context.Response.Body = new MemoryStream();
            await WebSqlEndpoints.HandleWebSqlFunctionsRequest(context, _service, Monitor, NullLoggerFactory.Instance);
            return context;
        }
    }

    private static string Body(HttpContext context)
    {
        context.Response.Body.Position = 0;
        return new StreamReader(context.Response.Body).ReadToEnd();
    }

    private static string Normalized(HttpContext context)
    {
        var node = JsonNode.Parse(Body(context))!.AsObject();
        foreach (var key in new[] { "traceId", "correlationId", "instance" })
        {
            node.Remove(key);
        }

        return node.ToJsonString();
    }

    [Fact]
    public async Task Ok_HasShapeAndCacheHeaders()
    {
        var context = await new Rig().GetAsync("?sources=erp");

        context.Response.StatusCode.ShouldBe(200);
        var json = JsonNode.Parse(Body(context))!;
        var dateadd = json["functions"]!.AsArray().First(f => f!["name"]!.GetValue<string>() == "dateadd")!;
        dateadd["scope"]!.GetValue<string>().ShouldBe("source");
        dateadd["dialects"]!.AsArray().Select(d => d!.GetValue<string>()).ShouldContain("sqlserver");
        dateadd["kind"]!.GetValue<string>().ShouldBe("scalar");
        json["constructs"]!.AsArray().ShouldNotBeEmpty();
        context.Response.Headers.ETag.ToString().ShouldStartWith("\"fs1-");
    }

    [Fact]
    public async Task NoSources_ReturnsCoreOnly()
    {
        var context = await new Rig().GetAsync();

        context.Response.StatusCode.ShouldBe(200);
        JsonNode.Parse(Body(context))!["functions"]!.AsArray().ShouldAllBe(f => f!["scope"]!.GetValue<string>() == "core");
    }

    [Fact]
    public async Task NotModified_OnMatchingETag_HasHeadersAndNoBody()
    {
        var rig = new Rig();
        var first = await rig.GetAsync("?sources=crm");
        var etag = first.Response.Headers.ETag.ToString();

        var second = await rig.GetAsync("?sources=crm", ifNoneMatch: etag);
        var star = await rig.GetAsync("?sources=crm", ifNoneMatch: "*");
        var other = await rig.GetAsync("?sources=crm", ifNoneMatch: "\"other\", W/" + etag);

        second.Response.StatusCode.ShouldBe(304);
        Body(second).ShouldBeEmpty();
        second.Response.Headers.ETag.ToString().ShouldBe(etag);
        second.Response.Headers.CacheControl.ToString().ShouldBe("private, no-cache");
        star.Response.StatusCode.ShouldBe(304);
        other.Response.StatusCode.ShouldBe(200);
    }

    [Fact]
    public async Task ConfigChange_ChangesTheETag()
    {
        var rig = new Rig();
        var before = (await rig.GetAsync("?sources=erp")).Response.Headers.ETag.ToString();
        rig.Monitor.CurrentValue = Options("strpos");
        var context = await rig.GetAsync("?sources=erp", ifNoneMatch: before);

        context.Response.StatusCode.ShouldBe(200);
        context.Response.Headers.ETag.ToString().ShouldNotBe(before);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Unauthenticated_Is401()
    {
        var context = await new Rig().GetAsync("?sources=erp", user: new ClaimsPrincipal(new ClaimsIdentity()));

        context.Response.StatusCode.ShouldBe(401);
        context.Response.Headers.ContainsKey("ETag").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DeniedBodies_IdenticalExceptTraceId()
    {
        var rig = new Rig();
        var unknown = await rig.GetAsync("?sources=nonexistent", traceId: "trace-a");
        var invisible = await rig.GetAsync("?sources=hr", traceId: "trace-b");
        var partial = await rig.GetAsync("?sources=crm,hr", traceId: "trace-c");
        var odd = await rig.GetAsync("?sources=" + new string('a', 200), traceId: "trace-d");
        var tooMany = await rig.GetAsync("?sources=" + string.Join(",", Enumerable.Range(0, 17).Select(i => "s" + i)), traceId: "trace-e");

        unknown.Response.StatusCode.ShouldBe(403);
        var expected = Normalized(unknown);
        expected.ShouldContain("SQL_POLICY_DENIED");
        expected.ShouldNotContain("nonexistent");
        foreach (var denied in new[] { invisible, partial, odd, tooMany })
        {
            denied.Response.StatusCode.ShouldBe(403);
            Normalized(denied).ShouldBe(expected);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task NotModified_NeverReturnedForInvisibleSource()
    {
        var rig = new Rig();
        var etag = (await rig.GetAsync("?sources=crm")).Response.Headers.ETag.ToString();

        var denied = await rig.GetAsync("?sources=hr", ifNoneMatch: etag);
        var wildcard = await rig.GetAsync("?sources=hr", ifNoneMatch: "*");

        denied.Response.StatusCode.ShouldBe(403);
        wildcard.Response.StatusCode.ShouldBe(403);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Headers_PrivateNoCache_VaryAuthorization_ErrorsNoStore()
    {
        var rig = new Rig();
        var ok = await rig.GetAsync("?sources=crm");
        var error = await rig.GetAsync("?sources=hr");

        ok.Response.Headers.CacheControl.ToString().ShouldBe("private, no-cache");
        ok.Response.Headers.Vary.ToString().ShouldContain("Authorization");
        error.Response.Headers.CacheControl.ToString().ShouldContain("no-store");
        error.Response.Headers.ContainsKey("ETag").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlDisabled_AnswersLikePost()
    {
        var rig = new Rig(new GatewayOptions { WebSql = new WebSqlOptions { Enabled = false } });
        var context = await rig.GetAsync("?sources=crm");

        context.Response.StatusCode.ShouldBe(403);
        Body(context).ShouldContain("SQL_ENDPOINT_DISABLED");
        context.Response.Headers.ContainsKey("ETag").ShouldBeFalse();
    }

    private static RouteEndpoint[] Routes()
    {
        using var builder = new TestEndpointRouteBuilder(permissiveServices: true);
        builder.MapWebSqlEndpoints();
        return [.. builder.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>()];
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RateLimit_AppliesLikeSqlEndpoint()
    {
        // Rate limiting is middleware over every path except health probes; the route must not opt out and shares the POST ingress.
        var route = Routes().Single(r => r.RoutePattern.RawText == "/api/v1/sql/functions");
        var post = Routes().First(r => r.RoutePattern.RawText == "/api/v1/sql");

        route.Metadata.GetMetadata<HealthProbeMetadata>().ShouldBeNull();
        route.Metadata.GetMetadata<MetricsEndpointMetadata>().ShouldBeNull();
        route.Metadata.GetMetadata<CsrfLoginExemptMetadata>().ShouldBeNull();
        route.Metadata.GetMetadata<IAuthorizeData>().ShouldNotBeNull();
        route.Metadata.GetMetadata<IngressTransportMetadata>()!.Transport.ShouldBe(post.Metadata.GetMetadata<IngressTransportMetadata>()!.Transport);
        route.Metadata.GetMetadata<IngressTransportMetadata>()!.Transport.ShouldBe(DataSourceTransportFlags.WebSql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReadOnlyToken_FollowsReadOnlyGetPolicy()
    {
        // Same policy as the other WebSQL GET routes: a GET passes for a read-only token, any write method on the path does not.
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "u")], "Bearer");
        TokenAccessScope.MarkReadOnly(identity);
        var readOnly = new ClaimsPrincipal(identity);

        async Task<(bool Passed, int Status)> Run(string method)
        {
            var passed = false;
            var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
            var context = new DefaultHttpContext { User = readOnly };
            context.Request.Method = method;
            context.Request.Path = "/api/v1/sql/functions";
            context.Response.Body = new MemoryStream();
            await middleware.InvokeAsync(context);
            return (passed, context.Response.StatusCode);
        }

        (await Run("GET")).Passed.ShouldBeTrue();
        (await Run("DELETE")).Passed.ShouldBeFalse();
        var statementsGet = Routes().Single(r => r.RoutePattern.RawText == "/api/v1/sql/openapi.json");
        statementsGet.Metadata.GetMetadata<ReadOnlyTokenAccessMetadata>().ShouldBeNull();
        Routes().Single(r => r.RoutePattern.RawText == "/api/v1/sql/functions").Metadata.GetMetadata<ReadOnlyTokenAccessMetadata>().ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FunctionMetadataRequest_NeedsNoStepUp_AndRestrictedScopeSourceStillVisibilityGated()
    {
        // The response carries function metadata only (no table data), so no step-up ticket is read; visibility still gates the source.
        var rig = new Rig();
        var ok = await rig.GetAsync("?sources=crm");
        ok.Request.Headers.ContainsKey("X-Step-Up-Ticket").ShouldBeFalse();
        ok.Response.StatusCode.ShouldBe(200);
        Body(ok).ShouldNotContain("orders");

        var restricted = ClaimsWithScope("restricted");
        var denied = await rig.GetAsync("?sources=hr", user: restricted);
        denied.Response.StatusCode.ShouldBe(403);
    }

    private static ClaimsPrincipal ClaimsWithScope(string scope) =>
        Autheris.Tests.Unit.Catalog.Wp0.User("S-1-5-21-USER", Tenant.Value, extra: new Claim("scope", scope));
}

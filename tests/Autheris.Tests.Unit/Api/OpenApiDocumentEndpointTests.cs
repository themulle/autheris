namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.OData.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Hosting;
using Autheris.Domain.Common;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class OpenApiDocumentEndpointTests : IDisposable
{
    private readonly ServiceProvider _services;
    private readonly FakeOpenApiGenerator _generator = new();

    public OpenApiDocumentEndpointTests()
    {
        var map = EndpointMapTestKit.Create();
        map.MapGet("/api/v1/governance/things", () => "x");
        map.MapPost("/api/v1/admin/consent/routes/{id}", (string id) => "x");
        map.MapGet("/api/v1/dev/login/{user}", (string user) => "x");
        map.MapGet("/api/v1/catalog/objects", () => "x");
        map.MapGet("/odata/v4/$openapi", () => "x");

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddRouting();
        AdminOpenApiScope.AddAdminOpenApiDocument(services);
        services.AddSingleton<EndpointDataSource>(new CompositeEndpointDataSource(map.DataSources));
        services.AddSingleton<IHostEnvironment>(new Microsoft.Extensions.Hosting.Internal.HostingEnvironment { ApplicationName = "tests", EnvironmentName = "Development" });
        _services = services.BuildServiceProvider();
    }

    public void Dispose() => _services.Dispose();

    private static ClaimsPrincipal Anonymous() => new(new ClaimsIdentity());

    private static ClaimsPrincipal User(string role) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Name, "u"), new Claim(ClaimTypes.Role, role)], "TestAuth"));

    private DefaultHttpContext Context(ClaimsPrincipal user, string? ifNoneMatch = null)
    {
        var ctx = new DefaultHttpContext { User = user, RequestServices = _services };
        ctx.Request.Scheme = "https";
        ctx.Request.Host = new HostString("h");
        ctx.Response.Body = new MemoryStream();
        if (ifNoneMatch is not null)
        {
            ctx.Request.Headers.IfNoneMatch = ifNoneMatch;
        }
        return ctx;
    }

    private Task<IResult> CallAsync(string? document, DefaultHttpContext ctx, bool odata = true)
    {
        var options = new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { OData = new ODataOptions { Enabled = odata } });
        return OpenApiDocumentEndpoints.HandleAsync(
            document, ctx, options, _generator, _services.GetRequiredService<AdminOpenApiDocumentCache>());
    }

    private static async Task<(int Status, string Body)> RunAsync(IResult result, DefaultHttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Index_And_AdminJson_Unauthenticated_Challenges()
    {
        // SEC-1626-7
        foreach (var doc in new string?[] { null, "admin.json" })
        {
            var result = await CallAsync(doc, Context(Anonymous()));
            result.ShouldBeOfType<ChallengeHttpResult>();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task AdminJson_NonClusterAdmin_Forbidden_EvenInDevelopment()
    {
        // SEC-1626-7: the host runs in Development, there is no bypass.
        foreach (var role in new[] { "GovernanceAdmin", "GatewayAdmin", "PlatformAdmin", "tenant:ClusterAdmin", "Analyst" })
        {
            var ctx = Context(User(role));
            var (status, _) = await RunAsync(await CallAsync("admin.json", ctx), ctx);
            status.ShouldBe(403, role);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnknownDocument_NonAdmin_DoesNotReveal404()
    {
        // SEC-1626-7: unknown and known names are indistinguishable for non-admins.
        foreach (var name in new[] { "nope.json", "admin.json", "ADMIN.JSON" })
        {
            var ctx = Context(User("GovernanceAdmin"));
            (await RunAsync(await CallAsync(name, ctx), ctx)).Status.ShouldBe(403, name);
            (await CallAsync(name, Context(Anonymous()))).ShouldBeOfType<ChallengeHttpResult>(name);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnknownDocument_Admin_404NoEcho()
    {
        // SEC-1626-8
        foreach (var name in new[] { "..%2f", "admin.json/", "ADMIN.JSON", "admin.json%00", "admin.json\0", "admin", "external.json" })
        {
            var ctx = Context(User("ClusterAdmin"));
            var (status, body) = await RunAsync(await CallAsync(name, ctx), ctx);

            status.ShouldBe(404, name);
            body.ShouldNotContain(name.Replace("\0", string.Empty), Case.Sensitive);
            ctx.Response.Headers.ContainsKey("ETag").ShouldBeFalse();
        }
    }

    [Fact]
    public async Task AdminJson_Admin_ServesLiveRoutesOfAllowlistedPrefixesOnly()
    {
        var ctx = Context(User("ClusterAdmin"));
        var (status, body) = await RunAsync(await CallAsync("admin.json", ctx), ctx);

        status.ShouldBe(200);
        using var doc = JsonDocument.Parse(body);
        doc.RootElement.GetProperty("openapi").GetString().ShouldStartWith("3.1");
        var paths = doc.RootElement.GetProperty("paths").EnumerateObject().Select(p => p.Name).ToList();
        paths.ShouldContain("/api/v1/governance/things");
        paths.ShouldContain("/api/v1/admin/consent/routes/{id}");
        paths.ShouldNotContain(p => p.StartsWith("/api/v1/dev", StringComparison.Ordinal));
        paths.ShouldNotContain("/api/v1/catalog/objects");
        paths.ShouldNotContain("/odata/v4/$openapi");
        ctx.Response.Headers.CacheControl.ToString().ShouldBe("private, no-cache");
        ctx.Response.Headers.ETag.ToString().ShouldStartWith("W/\"");
    }

    [Fact]
    public async Task AdminJson_Returns304_ForMatchingETag()
    {
        var first = Context(User("ClusterAdmin"));
        await RunAsync(await CallAsync("admin.json", first), first);
        var tag = first.Response.Headers.ETag.ToString();

        var second = Context(User("ClusterAdmin"), tag);
        var (status, body) = await RunAsync(await CallAsync("admin.json", second), second);

        status.ShouldBe(304);
        body.ShouldBeEmpty();
    }

    [Fact]
    public async Task Index_ListsExternalAndAdmin_AndODataDocumentsOnlyWhenODataIsOn()
    {
        var on = Context(User("ClusterAdmin"));
        var (_, onBody) = await RunAsync(await CallAsync(null, on, odata: true), on);
        var off = Context(User("ClusterAdmin"));
        var (_, offBody) = await RunAsync(await CallAsync(null, off, odata: false), off);

        string[] Urls(string json) => JsonDocument.Parse(json).RootElement.GetProperty("apis")
            .EnumerateArray().Select(a => a.GetProperty("url").GetString()!).ToArray();

        Urls(onBody).ShouldContain("/api/v1/openapi/external.json");
        Urls(onBody).ShouldContain("/api/v1/openapi/admin.json");
        Urls(onBody).ShouldContain("https://h/odata/v4/$openapi");
        Urls(offBody).ShouldBe(["/api/v1/openapi/external.json", "/api/v1/openapi/admin.json"]);
    }
}

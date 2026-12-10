namespace Autheris.Tests.Unit.Security;

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1781: one tenant selection rule. Retired selectors (<c>?tenant=</c>, <c>?tenantId=</c>, body <c>tenantId</c>) answer 400 INVALID_QUERY,
/// and every administration route acts on the request tenant only after a canonical ClusterAdmin named it with the X-Tenant-ID header.
/// </summary>
[Trait("Category", "Security")]
public sealed class TenantSelectionMiddlewareTests
{
    private static readonly IServiceProvider Services = new ServiceCollection().AddLogging().BuildServiceProvider();

    private static Endpoint DataRoute(params object[] metadata) =>
        new(_ => Task.CompletedTask, new EndpointMetadataCollection([new AuthorizeAttribute(GatewayPolicies.AuthenticatedCaller), .. metadata]), "data");

    private static Endpoint AdminRoute(params object[] metadata) =>
        new(_ => Task.CompletedTask, new EndpointMetadataCollection([new AuthorizeAttribute(GatewayPolicies.GovernanceAdmin), .. metadata]), "admin");

    private static DefaultHttpContext Request(Endpoint endpoint, string role = "GovernanceAdmin", string? header = null, string query = "", string? json = null, string method = "GET")
    {
        var ctx = TenantOverrideTestSupport.Context(Services, role, "tenant-a", header);
        ctx.Request.Method = method;
        ctx.Request.QueryString = new QueryString(query);
        if (json is not null)
        {
            var bytes = Encoding.UTF8.GetBytes(json);
            ctx.Request.Body = new MemoryStream(bytes);
            ctx.Request.ContentType = "application/json; charset=utf-8";
        }

        ctx.SetEndpoint(endpoint);
        TenantOverrideTestSupport.Resolve(ctx);
        return ctx;
    }

    private static async Task<(bool NextCalled, string? Body)> RunAsync(DefaultHttpContext ctx, Func<HttpContext, Task>? next = null)
    {
        var called = false;
        var sut = new TenantSelectionMiddleware(c =>
        {
            called = true;
            return next?.Invoke(c) ?? Task.CompletedTask;
        });

        await sut.InvokeAsync(ctx);
        if (called)
        {
            return (true, null);
        }

        ctx.Response.Body.Position = 0;
        return (false, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    private static string Code(string body) => JsonDocument.Parse(body).RootElement.GetProperty("code").GetString()!;

    [Theory]
    [InlineData("?tenant=tenant-b")]
    [InlineData("?tenantId=tenant-b")]
    [InlineData("?TENANTID=tenant-b")]
    [InlineData("?Tenant=")]
    [InlineData("?limit=5&tenant=tenant-b")]
    public async Task RetiredQuerySelector_IsRejected_OnEveryRoute_WithoutEcho(string query)
    {
        foreach (var endpoint in new[] { DataRoute(), AdminRoute() })
        {
            var ctx = Request(endpoint, header: "tenant-a", query: query);

            var (next, body) = await RunAsync(ctx);

            next.ShouldBeFalse(query);
            ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
            Code(body!).ShouldBe("INVALID_QUERY");
            body!.ShouldNotContain("tenant-b");
        }
    }

    [Fact]
    public async Task RetiredQuerySelector_IsRejected_ForAClusterAdmin_Too()
    {
        var ctx = Request(AdminRoute(), role: "ClusterAdmin", query: "?tenant=tenant-b");

        var (next, body) = await RunAsync(ctx);

        next.ShouldBeFalse();
        Code(body!).ShouldBe("INVALID_QUERY");
    }

    [Fact]
    public async Task CallerNamedQueryParameters_KeepATenantArgument()
    {
        var ctx = Request(DataRoute(new CallerNamedQueryParametersMetadata("procedure arguments")), query: "?tenantId=42");

        (await RunAsync(ctx)).NextCalled.ShouldBeTrue();
    }

    [Fact]
    public async Task ClusterAdmin_WithoutHeader_OnAnAdministrationRoute_Is400_InvalidTenantId()
    {
        var ctx = Request(AdminRoute(), role: "ClusterAdmin", method: "POST");

        var (next, body) = await RunAsync(ctx);

        next.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        Code(body!).ShouldBe("INVALID_TENANT_ID");
    }

    [Theory]
    [InlineData("tenant-a")]
    [InlineData("tenant-b")]
    public async Task ClusterAdmin_WithHeader_OnAnAdministrationRoute_Passes(string header)
    {
        var ctx = Request(AdminRoute(), role: "ClusterAdmin", header: header, method: "POST");

        (await RunAsync(ctx)).NextCalled.ShouldBeTrue();
    }

    [Fact]
    public async Task TenantAdministrator_WithoutHeader_Passes()
    {
        (await RunAsync(Request(AdminRoute(), role: "GovernanceAdmin", method: "POST"))).NextCalled.ShouldBeTrue();
    }

    [Fact]
    public async Task ClusterAdmin_WithoutHeader_OnADataRoute_Passes()
    {
        (await RunAsync(Request(DataRoute(), role: "ClusterAdmin"))).NextCalled.ShouldBeTrue();
    }

    [Theory]
    [InlineData(TenantScope.ClusterWide)]
    [InlineData(TenantScope.SelectedInHandler)]
    public async Task DeclaredScope_OtherThanSingleTenant_LeavesTheRouteToItsHandler(TenantScope scope)
    {
        var ctx = Request(AdminRoute(new TenantScopeMetadata(scope, "reviewed")), role: "ClusterAdmin", method: "POST", json: """{"tenantId":"tenant-b"}""");

        (await RunAsync(ctx)).NextCalled.ShouldBeTrue();
    }

    [Theory]
    [InlineData("""{"tenantId":"tenant-b","name":"x"}""")]
    [InlineData("""{"name":"x","TenantID":"tenant-b"}""")]
    [InlineData("""{"name":{"a":[1,2,{"b":3}]},"tenantId":"tenant-b"}""")]
    public async Task BodyTenantId_OnAnAdministrationRoute_IsRejected_WithoutEcho(string json)
    {
        var ctx = Request(AdminRoute(), header: "tenant-a", method: "PUT", json: json);

        var (next, body) = await RunAsync(ctx);

        next.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        Code(body!).ShouldBe("INVALID_QUERY");
        body!.ShouldNotContain("tenant-b");
    }

    [Theory]
    [InlineData("""{"name":{"tenantId":"nested"}}""")]
    [InlineData("""[{"tenantId":"in-array"}]""")]
    [InlineData("""{"tenant":"x"}""")]
    [InlineData("""{"tenantId" broken""")]
    [InlineData("""{"tenantId":null,"name":"x"}""")]
    [InlineData("""{"name":"x","TenantId":null}""")]
    public async Task BodyWithoutTopLevelTenantId_ReachesTheRoute_Unchanged(string json)
    {
        var ctx = Request(AdminRoute(), method: "POST", json: json);
        string? seen = null;

        var (next, _) = await RunAsync(ctx, async c => seen = await new StreamReader(c.Request.Body).ReadToEndAsync());

        next.ShouldBeTrue();
        seen.ShouldBe(json);
    }

    [Fact]
    public async Task BodyTenantId_OnADataRoute_IsARowValue_NotASelector()
    {
        var ctx = Request(DataRoute(), method: "POST", json: """{"tenantId":"row-value"}""");

        (await RunAsync(ctx)).NextCalled.ShouldBeTrue();
    }

    [Fact]
    public async Task BodyAboveTheScanLimit_IsLeftToTheRoute()
    {
        var padding = new string('x', TenantSelectionMiddleware.MaxBodyScanBytes);
        var json = $$"""{"tenantId":"tenant-b","pad":"{{padding}}"}""";
        var ctx = Request(AdminRoute(), method: "POST", json: json);
        string? seen = null;

        var (next, _) = await RunAsync(ctx, async c => seen = await new StreamReader(c.Request.Body).ReadToEndAsync());

        next.ShouldBeTrue();
        seen!.Length.ShouldBe(json.Length);
    }

    [Fact]
    public async Task Anonymous_OnAnAdministrationRoute_IsLeftToAuthorization()
    {
        var ctx = new DefaultHttpContext { RequestServices = Services };
        ctx.SetEndpoint(AdminRoute());

        (await RunAsync(ctx)).NextCalled.ShouldBeTrue();
    }

    [Fact]
    public void IssueRoutes_ResolveToSingleTenant_AndTariffsToTheHandler()
    {
        var lifecycle = TenantOverrideTestSupport.MapRoutes(app => app.MapSubjectLifecycleEndpoints());
        TenantScopeEndpointExtensions.ResolveTenantScope(TenantOverrideTestSupport.Find(lifecycle, "POST", "/api/v1/lifecycle/deprovision"))
            .ShouldBe(TenantScope.SingleTenant);

        var rights = TenantOverrideTestSupport.MapRoutes(app => app.MapFunctionalRightEndpoints());
        rights.ShouldNotBeEmpty();
        rights.ShouldAllBe(r => TenantScopeEndpointExtensions.ResolveTenantScope(r) == TenantScope.SingleTenant);

        var filters = TenantOverrideTestSupport.MapRoutes(app => app.MapVirtualFilterEndpoints());
        TenantScopeEndpointExtensions.ResolveTenantScope(TenantOverrideTestSupport.Find(filters, "GET", "/api/v1/governance/effective-filters"))
            .ShouldBe(TenantScope.SingleTenant);
        // The anonymous GitOps webhook is not an administration route.
        TenantScopeEndpointExtensions.ResolveTenantScope(TenantOverrideTestSupport.Find(filters, "POST", "/api/v1/governance/virtual-filters/sync/webhook"))
            .ShouldBeNull();
    }
}

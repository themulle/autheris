namespace Autheris.Tests.Unit.ConsentRequests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.ConsentRequests.Routing;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>The workflow route list of the consent admin API.</summary>
public sealed class ConsentWorkflowAdminRouteListTests
{
    private static ConsentWorkflowRoute Route(string tenant, string scopeRef) =>
        new(tenant, WorkflowRouteScopeKind.Domain, scopeRef, ConsentWorkflowMode.Internal, null, 30, 14, true, "S-1-5-21-ADMIN", DateTimeOffset.UnixEpoch);

    private static DefaultHttpContext Http(string tenant, string query = "")
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-ADMIN"),
            TenantId = new TenantId(tenant),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(["GovernanceAdmin"]),
            AuthenticationScheme = "Test"
        };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, "S-1-5-21-ADMIN")], "test"));
        ctx.Request.QueryString = new QueryString(query);
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<(int Status, string Body)> RunAsync(IResult result, HttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return (ctx.Response.StatusCode, await new StreamReader(ctx.Response.Body).ReadToEndAsync());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task List_UsesCallerTenantOnly_IgnoresTenantQuery()
    {
        // SEC-1626-3
        var repo = Substitute.For<IConsentWorkflowAdminRepository>();
        repo.ListWorkflowRoutesAsync(new TenantId("tenant-a"), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<ConsentWorkflowRoute>>([Route("tenant-a", "sales")]));
        repo.ListWorkflowRoutesAsync(new TenantId("tenant-b"), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<ConsentWorkflowRoute>>([Route("tenant-b", "secret")]));
        var ctx = Http("tenant-a", "?tenant=tenant-b&tenantId=tenant-b");

        var (status, body) = await RunAsync(await ConsentWorkflowAdminEndpoints.ListRoutesAsync(ctx, repo, CancellationToken.None), ctx);

        status.ShouldBe(200);
        body.ShouldContain("sales");
        body.ShouldNotContain("secret");
        await repo.Received(1).ListWorkflowRoutesAsync(new TenantId("tenant-a"), Arg.Any<CancellationToken>());
        await repo.DidNotReceive().ListWorkflowRoutesAsync(new TenantId("tenant-b"), Arg.Any<CancellationToken>());

        var routes = Autheris.Tests.Unit.Security.TenantOverrideTestSupport.MapRoutes(app => app.MapConsentWorkflowAdminEndpoints());
        var listRoute = routes.Single(e => e.RoutePattern.RawText == "/api/v1/admin/consent/routes");
        Autheris.Tests.Unit.Security.TenantOverrideTestSupport.ParameterNames(listRoute)
            .Select(n => n.ToLowerInvariant()).ShouldNotContain(n => n == "tenant" || n == "tenantid");
    }

    [Fact]
    public async Task List_ReturnsRouteViewsInEnvelope_AndIsBounded()
    {
        var repo = Substitute.For<IConsentWorkflowAdminRepository>();
        var many = Enumerable.Range(0, ConsentWorkflowAdminEndpoints.MaxListedRoutes + 3).Select(i => Route("tenant-a", $"d{i}")).ToList();
        repo.ListWorkflowRoutesAsync(new TenantId("tenant-a"), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<ConsentWorkflowRoute>>(many));
        var ctx = Http("tenant-a");

        var (status, body) = await RunAsync(await ConsentWorkflowAdminEndpoints.ListRoutesAsync(ctx, repo, CancellationToken.None), ctx);

        status.ShouldBe(200);
        using var json = JsonDocument.Parse(body);
        json.RootElement.GetProperty("items").GetArrayLength().ShouldBe(ConsentWorkflowAdminEndpoints.MaxListedRoutes);
        json.RootElement.GetProperty("truncated").GetBoolean().ShouldBeTrue();
    }
}

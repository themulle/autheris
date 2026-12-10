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

    /// <summary>Route store with the repository's guard: a blank scopeRef throws, every route is unknown.</summary>
    private sealed class EmptyRouteStore : IConsentWorkflowAdminRepository
    {
        public int Calls { get; private set; }

        public Task<ConsentWorkflowRoute?> GetWorkflowRouteAsync(TenantId tenantId, WorkflowRouteScopeKind scopeKind, string scopeRef, CancellationToken ct = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(scopeRef);
            Calls++;
            return Task.FromResult<ConsentWorkflowRoute?>(null);
        }

        public Task<bool> DeleteWorkflowRouteAsync(TenantId tenantId, WorkflowRouteScopeKind scopeKind, string scopeRef, CancellationToken ct = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(scopeRef);
            Calls++;
            return Task.FromResult(false);
        }

        public Task<ConsentWorkflowTableInputs> GetRoutingInputsForTableAsync(TenantId tenantId, TableIdentifier table, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<ConsentWorkflowRoute>> ListWorkflowRoutesAsync(TenantId tenantId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ConsentWorkflowRoute> UpsertWorkflowRouteAsync(ConsentWorkflowRoute route, long? expectedRowVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ExternalWorkflowSystem> UpsertExternalWorkflowSystemAsync(ExternalWorkflowSystem system, long? expectedRowVersion, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<(ExternalWorkflowSystem? System, ConsentRerouteResult RerouteResult)> DisableExternalWorkflowSystemAsync(
            TenantId tenantId, Guid systemId, string actorSid, DateTimeOffset disabledAt, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<ConsentRerouteResult> RerouteOpenRequestsAsync(
            TenantId tenantId, Guid? fromSystemId, ConsentWorkflowMode? fromMode, ConsentWorkflowMode targetMode, Guid? targetSystemId,
            string actorSid, DateTimeOffset occurredAt, IReadOnlyList<Guid>? requestIds = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(" ")]
    [InlineData("\r")]
    public async Task GetAndDelete_BlankScopeRef_ByteIdenticalToUnknownRoute(string blankRef)
    {
        var repo = new EmptyRouteStore();

        var unknownGetCtx = Http("tenant-a");
        var unknownGet = await RunAsync(await ConsentWorkflowAdminEndpoints.GetRouteAsync("domain", "no-such-domain", unknownGetCtx, repo, CancellationToken.None), unknownGetCtx);
        var blankGetCtx = Http("tenant-a");
        blankGetCtx.TraceIdentifier = unknownGetCtx.TraceIdentifier;
        var blankGet = await RunAsync(await ConsentWorkflowAdminEndpoints.GetRouteAsync("domain", blankRef, blankGetCtx, repo, CancellationToken.None), blankGetCtx);

        var unknownDeleteCtx = Http("tenant-a");
        var unknownDelete = await RunAsync(await ConsentWorkflowAdminEndpoints.DeleteRouteAsync("domain", "no-such-domain", unknownDeleteCtx, repo, CancellationToken.None), unknownDeleteCtx);
        var blankDeleteCtx = Http("tenant-a");
        blankDeleteCtx.TraceIdentifier = unknownDeleteCtx.TraceIdentifier;
        var blankDelete = await RunAsync(await ConsentWorkflowAdminEndpoints.DeleteRouteAsync("domain", blankRef, blankDeleteCtx, repo, CancellationToken.None), blankDeleteCtx);

        unknownGet.Status.ShouldBe(StatusCodes.Status404NotFound);
        blankGet.ShouldBe(unknownGet);
        unknownDelete.Status.ShouldBe(StatusCodes.Status404NotFound);
        blankDelete.ShouldBe(unknownDelete);
        repo.Calls.ShouldBe(2);
    }
}

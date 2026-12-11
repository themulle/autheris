namespace Autheris.Tests.Unit.Security;

using System;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Hosting;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.GraphQL.Catalog;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1816: module routes declare their tenant scope, routes with a global and a tenant form select the tenant in the handler and refuse a
/// tenant override for the global form, routes that decide administrative authority in the handler require the tenant header of a canonical
/// ClusterAdmin, and the GraphQL neutral product names resolve on the tenant a ClusterAdmin selected.
/// </summary>
[Trait("Category", "Security")]
public sealed class TenantSelectionDeclarationTests
{
    private static readonly IServiceProvider Services = new ServiceCollection().AddLogging().BuildServiceProvider();

    private static DefaultHttpContext Request(Endpoint? endpoint, string role, string? header = null, string method = "GET")
    {
        var ctx = TenantOverrideTestSupport.Context(Services, role, "tenant-a", header);
        ctx.Request.Method = method;
        if (endpoint is not null)
        {
            ctx.SetEndpoint(endpoint);
        }

        TenantOverrideTestSupport.Resolve(ctx);
        return ctx;
    }

    private static async Task<bool> PassesSelectionAsync(DefaultHttpContext ctx)
    {
        var called = false;
        await new TenantSelectionMiddleware(_ =>
        {
            called = true;
            return Task.CompletedTask;
        }).InvokeAsync(ctx);
        return called;
    }

    private static async Task<(int Status, string Code)> ExecuteAsync(IResult result, DefaultHttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        var body = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        return (ctx.Response.StatusCode, JsonDocument.Parse(body).RootElement.GetProperty("code").GetString()!);
    }

    private static RouteEndpoint ModuleRoute(Func<RouteGroupBuilder, RouteHandlerBuilder> map)
    {
        RouteHandlerBuilder? mapped = null;
        var endpoints = TenantOverrideTestSupport.MapRoutes(builder =>
        {
            mapped = map(new ModuleEndpointRegistrar(builder, "events").MapGroup(ApiRoutes.Cdc));
            return builder;
        });
        mapped.ShouldNotBeNull();
        return endpoints.Single();
    }

    [Fact]
    public async Task ModuleClusterWideScope_LetsAClusterAdminAdministerWithoutTheHeader()
    {
        var endpoint = ModuleRoute(group => group.MapGet("/streams", () => Results.Ok())
            .RequireAuthorization(GatewayPolicies.GovernanceAdmin)
            .WithModuleClusterWideScope("The streams are global."));

        TenantScopeEndpointExtensions.ResolveTenantScope(endpoint).ShouldBe(TenantScope.ClusterWide);
        (await PassesSelectionAsync(Request(endpoint, "ClusterAdmin"))).ShouldBeTrue();
    }

    [Fact]
    public async Task ModuleRoute_WithAnAdministrationPolicy_AndNoDeclaration_StillRequiresTheHeader()
    {
        var endpoint = ModuleRoute(group => group.MapGet("/streams", () => Results.Ok()).RequireAuthorization(GatewayPolicies.GovernanceAdmin));

        TenantScopeEndpointExtensions.ResolveTenantScope(endpoint).ShouldBe(TenantScope.SingleTenant);
        (await PassesSelectionAsync(Request(endpoint, "ClusterAdmin"))).ShouldBeFalse();
    }

    [Fact]
    public async Task ModuleSingleTenantScope_OnAHandlerGatedRoute_RequiresTheHeaderOfAClusterAdmin()
    {
        var endpoint = ModuleRoute(group => group.MapPost("/import", () => Results.Ok())
            .WithModuleSingleTenantScope("Imports into the request tenant."));

        (await PassesSelectionAsync(Request(endpoint, "ClusterAdmin", method: "POST"))).ShouldBeFalse();
        (await PassesSelectionAsync(Request(endpoint, "ClusterAdmin", header: "tenant-b", method: "POST"))).ShouldBeTrue();
        (await PassesSelectionAsync(Request(endpoint, "GovernanceAdmin", method: "POST"))).ShouldBeTrue();
    }

    [Fact]
    public void ModuleDeclaration_TranslatesOnlyTheDeclaredScope()
    {
        ModuleEndpointRegistrar.ToHostTenantScope(null).ShouldBeNull();
        ModuleEndpointRegistrar.ToHostTenantScope(new ModuleTenantScopeMetadata(ModuleTenantScope.ClusterWide, "r"))!.Scope.ShouldBe(TenantScope.ClusterWide);
        ModuleEndpointRegistrar.ToHostTenantScope(new ModuleTenantScopeMetadata(ModuleTenantScope.SingleTenant, "r"))!.Scope.ShouldBe(TenantScope.SingleTenant);
        ModuleEndpointRegistrar.ToHostTenantScope(new ModuleTenantScopeMetadata((ModuleTenantScope)42, "r")).ShouldBeNull();
    }

    [Fact]
    public async Task SingleTenantScope_OnAnAuthenticatedCallerRoute_RequiresTheHeaderOfAClusterAdminOnly()
    {
        var endpoint = new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(
            new AuthorizeAttribute(GatewayPolicies.AuthenticatedCaller),
            new TenantScopeMetadata(TenantScope.SingleTenant, "The handler decides the authority.")), "gdpr");

        var clusterAdmin = Request(endpoint, "ClusterAdmin");
        (await PassesSelectionAsync(clusterAdmin)).ShouldBeFalse();
        clusterAdmin.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        (await PassesSelectionAsync(Request(endpoint, "ClusterAdmin", header: "tenant-b"))).ShouldBeTrue();
        (await PassesSelectionAsync(Request(endpoint, "GovernanceAdmin"))).ShouldBeTrue();
        (await PassesSelectionAsync(Request(endpoint, "Reader"))).ShouldBeTrue();
    }

    [Fact]
    public void HandlerGatedRoutes_DeclareTheSingleTenantScope()
    {
        var routes = TenantOverrideTestSupport.MapRoutes(app =>
        {
            GovernanceEndpoints.MapGovernanceEndpoints(app);
            return app;
        });

        var gdpr = TenantOverrideTestSupport.Find(routes, "GET", "/api/v1/governance/gdpr/export-pdf");
        TenantScopeEndpointExtensions.ResolveTenantScope(gdpr).ShouldBe(TenantScope.SingleTenant);
        var audit = TenantOverrideTestSupport.Find(routes, "GET", "/api/v1/governance/audit");
        TenantScopeEndpointExtensions.ResolveTenantScope(audit).ShouldBe(TenantScope.SelectedInHandler);
    }

    [Fact]
    public async Task ClassificationTenantForm_ClusterAdminWithoutHeader_Is400_InvalidTenantId()
    {
        var ctx = Request(null, "ClusterAdmin");

        var result = ClassificationAdminEndpoints.RequireScopeTenantSelection(ctx, ClassificationAdminScope.Tenant);

        result.ShouldNotBeNull();
        (await ExecuteAsync(result, ctx)).ShouldBe((StatusCodes.Status400BadRequest, "INVALID_TENANT_ID"));
    }

    [Fact]
    public void ClassificationTenantForm_ClusterAdminWithHeader_OrTenantAdministrator_Passes()
    {
        ClassificationAdminEndpoints.RequireScopeTenantSelection(Request(null, "ClusterAdmin", header: "tenant-b"), ClassificationAdminScope.Tenant).ShouldBeNull();
        ClassificationAdminEndpoints.RequireScopeTenantSelection(Request(null, "GovernanceAdmin"), ClassificationAdminScope.Tenant).ShouldBeNull();
    }

    [Fact]
    public void ClassificationGlobalForm_ClusterAdminWithoutHeader_Passes()
    {
        ClassificationAdminEndpoints.RequireScopeTenantSelection(Request(null, "ClusterAdmin"), ClassificationAdminScope.Global).ShouldBeNull();
        ClassificationAdminEndpoints.RequireScopeTenantSelection(Request(null, "GovernanceAdmin", header: "tenant-a"), ClassificationAdminScope.Global).ShouldBeNull();
    }

    [Fact]
    public async Task ClassificationGlobalForm_WithATenantOverride_IsRefused_SoTheHeaderTenantNeverOwnsAGlobalChange()
    {
        var ctx = Request(null, "ClusterAdmin", header: "tenant-b");

        var result = ClassificationAdminEndpoints.RequireScopeTenantSelection(ctx, ClassificationAdminScope.Global);

        result.ShouldNotBeNull();
        (await ExecuteAsync(result, ctx)).ShouldBe((StatusCodes.Status400BadRequest, "BAD_REQUEST"));
    }

    [Fact]
    public void ClassificationAdminRoutes_DeclareTenantSelectionInHandler()
    {
        var routes = TenantOverrideTestSupport.MapRoutes(app => app.MapClassificationAdminEndpoints());

        routes.ShouldNotBeEmpty();
        routes.ShouldAllBe(r => TenantScopeEndpointExtensions.ResolveTenantScope(r) == TenantScope.SelectedInHandler);
    }

    [Fact]
    public async Task AuditList_TenantForm_ClusterAdminWithoutHeader_Is400_InvalidTenantId()
    {
        var ctx = Request(null, "ClusterAdmin");

        var result = await GovernanceEndpoints.ListAuditPageAsync(ctx, null!, objectId: null, actor: null, updatedAfter: null, scope: null);

        (await ExecuteAsync(result, ctx)).ShouldBe((StatusCodes.Status400BadRequest, "INVALID_TENANT_ID"));
    }

    [Fact]
    public void GraphQlNames_ClusterAdminSelectingATenant_ResolveOnTheSelectedTenant()
    {
        var ctx = Request(null, "ClusterAdmin", header: "tenant-b");

        ProductGraphQlNameScope.ResolveHttpTenant(ctx.User, ctx).Value.ShouldBe("tenant-b");
    }

    [Fact]
    public void GraphQlNames_WithoutSelection_ResolveOnTheClaimTenant()
    {
        var ctx = Request(null, "ClusterAdmin");

        ProductGraphQlNameScope.ResolveHttpTenant(ctx.User, ctx).Value.ShouldBe("tenant-a");
    }

    [Fact]
    public void GraphQlNames_ClaimAndRequestTenantMismatch_WithoutAClusterAdminSelection_ResolveNoTenant()
    {
        // A non-admin principal whose request tenant differs from its claim (or a forged selection flag) never resolves a tenant.
        var ctx = Request(null, "GovernanceAdmin");
        var resolved = (SecurityPrincipalContext)ctx.Items[SecurityPrincipalContext.ItemKey]!;
        ctx.Items[SecurityPrincipalContext.ItemKey] = resolved with { ResolvedTenant = new TenantId("tenant-b"), TenantSelectedByHeader = true };

        ProductGraphQlNameScope.ResolveHttpTenant(ctx.User, ctx).Value.ShouldBeNull();
    }

    [Fact]
    public void GraphQlNames_ClusterAdminWithAnInvalidClaim_ResolveNoTenant()
    {
        var ctx = Request(null, "ClusterAdmin", header: "tenant-b");
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", "S-1-5-21-TEST"), new Claim("tenant_id", "not a tenant!"), new Claim(ClaimTypes.Role, "ClusterAdmin")], "Bearer"));

        ProductGraphQlNameScope.ResolveHttpTenant(ctx.User, ctx).Value.ShouldBeNull();
    }
}

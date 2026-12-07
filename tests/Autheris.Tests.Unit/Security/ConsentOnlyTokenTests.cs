namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Api.Configuration.Validation;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ConsentOnlyTokenTests
{
    private static readonly IdentitySubjectResolver Resolver = new();

    private static ClaimsPrincipal DelegatedPrincipal(string scopes)
    {
        var identity = new ClaimsIdentity(
        [
            new Claim("oid", "user-oid-1"),
            new Claim("azp", "portal-client"),
            new Claim("scp", scopes)
        ], "Bearer");
        return new ClaimsPrincipal(identity);
    }

    [Fact]
    public void EntraTokenPolicy_TokenWithOnlyAccessReviewScope_IsMarkedConsentOnly_AndNotReadOnly()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["portal-client"],
            AccessReviewScopes = ["data.access.review"]
        };
        var principal = DelegatedPrincipal("data.access.review");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldBeNull();
        principal.IsConsentOnly().ShouldBeTrue();
        principal.IsReadOnly().ShouldBeFalse();
    }

    [Theory]
    [InlineData("data.access.review Data.ReadWrite")]
    [InlineData("data.access.review Agent.Read")]
    public void EntraTokenPolicy_TokenWithAccessReviewAndOtherScope_IsMarkedConsentOnly(string scopes)
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["portal-client"],
            ReadOnlyScopes = ["Agent.Read"],
            AccessReviewScopes = ["data.access.review"]
        };
        var principal = DelegatedPrincipal(scopes);

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldBeNull();
        principal.IsConsentOnly().ShouldBeTrue();
        principal.IsReadOnly().ShouldBeFalse();
    }

    [Fact]
    public void EntraTokenPolicy_TokenWithOnlyReadOnlyScope_IsMarkedReadOnly_AndNotConsentOnly()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["portal-client"],
            ReadOnlyScopes = ["Agent.Read"],
            AccessReviewScopes = ["data.access.review"]
        };
        var principal = DelegatedPrincipal("Agent.Read");

        var error = EntraTokenPolicy.Apply(principal, options, Resolver);

        error.ShouldBeNull();
        principal.IsReadOnly().ShouldBeTrue();
        principal.IsConsentOnly().ShouldBeFalse();
    }

    [Fact]
    public async Task MixedScopeToken_WithReviewAndReadOnlyScope_Gets403ConsentOnlyTokenOnDataPaths_AndStillDecidesAndReadsInbox()
    {
        var options = new EntraIdAuthOptions
        {
            AllowedClientIds = ["portal-client"],
            ReadOnlyScopes = ["Agent.Read"],
            AccessReviewScopes = ["data.access.review"]
        };
        var principal = DelegatedPrincipal("data.access.review Agent.Read");
        EntraTokenPolicy.Apply(principal, options, Resolver).ShouldBeNull();

        foreach (var (method, path) in new[] { ("POST", "/api/v1/sql"), ("POST", "/graphql"), ("POST", "/mcp") })
        {
            var passed = false;
            var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
            var ctx = new DefaultHttpContext { User = principal, Response = { Body = new MemoryStream() } };
            ctx.Request.Method = method;
            ctx.Request.Path = path;

            await middleware.InvokeAsync(ctx);

            passed.ShouldBeFalse();
            ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
            ctx.Response.Body.Position = 0;
            using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
            doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ConsentOnlyToken);
        }

        foreach (var (method, path) in new[]
        {
            ("GET", "/api/v1/me/inbox"),
            ("POST", "/api/v1/consent/requests/00000000-0000-0000-0000-000000000001/decision")
        })
        {
            var passed = false;
            var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
            var ctx = new DefaultHttpContext { User = principal, Response = { Body = new MemoryStream() } };
            ctx.Request.Method = method;
            ctx.Request.Path = path;

            await middleware.InvokeAsync(ctx);

            passed.ShouldBeTrue();
        }
    }

    [Theory]
    [InlineData("GET", "/api/v1/me/inbox")]
    [InlineData("POST", "/api/v1/consent/requests/00000000-0000-0000-0000-000000000001/decision")]
    [InlineData("GET", "/api/v1/grants")]
    [InlineData("GET", "/api/v1/catalog/search")]
    [InlineData("GET", "/api/auth/session")]
    [InlineData("GET", "/api/v1/governance/deputies")]
    [InlineData("HEAD", "/api/v1/governance/deputies")]
    [InlineData("GET", "/api/v1/governance/containers/domain/00000000-0000-0000-0000-000000000001/grants")]
    [InlineData("HEAD", "/api/v1/governance/containers/domain/00000000-0000-0000-0000-000000000001/grants")]
    public async Task ConsentOnlyToken_PermitsConsentApi_CatalogSearch_AuthSession_AndOwnerViews(string method, string path)
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeTrue();
    }

    [Theory]
    [InlineData("POST", "/graphql")]
    [InlineData("POST", "/api/v1/sql")]
    [InlineData("POST", "/mcp")]
    [InlineData("GET", "/api/v1/data/default/main/orders")]
    [InlineData("POST", "/api/v1/governance/queries/analyze")]
    [InlineData("PUT", "/api/v1/governance/deputies/sources/hr")]
    [InlineData("DELETE", "/api/v1/governance/deputies/sources/hr/relations/1")]
    [InlineData("POST", "/api/v1/governance/deputies")]
    [InlineData("POST", "/api/v1/governance/containers/domain/00000000-0000-0000-0000-000000000001/grants")]
    [InlineData("GET", "/api/v1/governance/containers/domain/not-a-guid/grants")]
    [InlineData("GET", "/api/v1/governance/containers/domain/00000000-0000-0000-0000-000000000001/grants/extra")]
    [InlineData("GET", "/api/v1/governance/audit")]
    [InlineData("GET", "/api/v1/governance/grants")]
    [InlineData("POST", "/api/v1/grants")]
    [InlineData("GET", "/api/v1/grants/")]
    [InlineData("GET", "/api/v1/grants/extra")]
    [InlineData("GET", "/api/v1/governance/domains")]
    public async Task ConsentOnlyToken_RefusesDataAndNonAllowedGovernanceEndpoints_With403ConsentOnlyToken(string method, string path)
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = method;
        ctx.Request.Path = path;

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ConsentOnlyToken);
    }

    [Theory]
    [InlineData("X-Original-Method", "PUT", "/api/v1/governance/deputies")]
    [InlineData("X-Forwarded-Method", "DELETE", "/api/v1/governance/containers/domain/00000000-0000-0000-0000-000000000001/grants")]
    public async Task ConsentOnlyToken_RefusesSpoofedProxyMethodHeadersOnOwnerViews(string headerName, string headerValue, string path)
    {
        var passed = false;
        var middleware = new ReadOnlyTokenMiddleware(_ => { passed = true; return Task.CompletedTask; }, "/graphql", "/mcp");
        var identity = new ClaimsIdentity([new Claim("oid", "u1")], "Bearer");
        TokenAccessScope.MarkConsentOnly(identity);
        var ctx = new DefaultHttpContext { User = new ClaimsPrincipal(identity), Response = { Body = new MemoryStream() } };
        ctx.Request.Method = "GET";
        ctx.Request.Path = path;
        ctx.Request.Headers[headerName] = headerValue;

        await middleware.InvokeAsync(ctx);

        passed.ShouldBeFalse();
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("code").GetString().ShouldBe(ApiErrorCodes.ConsentOnlyToken);
    }

    [Fact]
    public async Task ConsentOnlyToken_GetContainerGrants_AllowsOwnerAndDeniesNonOwner()
    {
        var tenant = new TenantId("tenant-a");
        var domainId = Guid.NewGuid();
        var ownerGroup = new Sid("group:S-1-5-21-OWNERS");

        var domains = NullFake.Create<IGovernanceDomainRepository>((m, args) =>
            m.Name == nameof(IGovernanceDomainRepository.GetAsync)
                ? Task.FromResult<GovernanceDomain?>(new GovernanceDomain(domainId, tenant, "Sales", null, null, ownerGroup, ProtectionClass.Confidential, CatalogVisibilityMode.Open, false, 1, DateTimeOffset.UnixEpoch, DateTimeOffset.UnixEpoch))
                : NullFake.UseDefault);
        var caps = new GovernanceCapabilities(domainRepository: domains);
        var resolver = new ApproverResolver(domains);
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, _) =>
            m.Name == nameof(IConsentApprovalRepository.QueryTenantConsentRequestsAsync)
                ? Task.FromResult(new ConsentRequestPage([], null))
                : NullFake.UseDefault);
        var consents = NullFake.Create<IConsentRepository>((m, _) =>
            m.Name == nameof(IConsentRepository.GetConsentPageAsync)
                ? Task.FromResult(new ConsentPage([], null))
                : NullFake.UseDefault);
        var inbox = new PermissionInboxService(approvals, consents, resolver, new ApproverEligibility(caps), new SeparationOfDutiesService(), caps, domains);
        var services = new ServiceCollection().AddLogging().BuildServiceProvider();

        DefaultHttpContext BuildContext(string sid, Sid[] groups)
        {
            var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid), new Claim("tenant_id", tenant.Value)], "Bearer");
            TokenAccessScope.MarkConsentOnly(identity);
            var principal = new ClaimsPrincipal(identity);
            var security = new SecurityPrincipalContext
            {
                UserSid = new Sid(sid),
                TenantId = tenant,
                GroupSids = groups.ToHashSet(),
                GroupResolutionStatus = GroupResolutionStatus.Complete,
                TenantRoles = new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                ClusterRoles = new HashSet<string>(),
                AuthenticationScheme = "Bearer",
                Principal = principal
            };
            var ctx = new DefaultHttpContext { RequestServices = services, User = principal, Response = { Body = new MemoryStream() } };
            ctx.Request.Method = "GET";
            ctx.Request.Path = $"/api/v1/governance/containers/domain/{domainId:D}/grants";
            ctx.Items[SecurityPrincipalContext.ItemKey] = security;
            return ctx;
        }

        async Task<int> InvokeThroughMiddlewareAsync(DefaultHttpContext ctx)
        {
            var middleware = new ReadOnlyTokenMiddleware(async innerCtx =>
            {
                var result = await ConsentApiEndpoints.GetContainerGrantsAsync("domain", domainId, innerCtx, inbox);
                await result.ExecuteAsync(innerCtx);
            }, "/graphql", "/mcp");
            await middleware.InvokeAsync(ctx);
            return ctx.Response.StatusCode;
        }

        var ownerCtx = BuildContext("user:owner", [ownerGroup]);
        (await InvokeThroughMiddlewareAsync(ownerCtx)).ShouldBe(StatusCodes.Status200OK);

        var nonOwnerCtx = BuildContext("user:stranger", []);
        (await InvokeThroughMiddlewareAsync(nonOwnerCtx)).ShouldBe(StatusCodes.Status404NotFound);
    }

    [Fact]
    public void StartupValidation_RejectsScopeInBothReadOnlyScopesAndAccessReviewScopes()
    {
        var validator = new GatewayCoreOptionsValidator(new Autheris.Tests.Common.TestHostEnvironment("Production"));
        var options = new GatewayOptions
        {
            Authentication = new AuthenticationOptions
            {
                EntraId = new EntraIdAuthOptions
                {
                    ReadOnlyScopes = ["Agent.Read", "data.access.review"],
                    AccessReviewScopes = ["data.access.review"]
                }
            }
        };

        var result = validator.Validate(null, options);

        result.Failed.ShouldBeTrue();
        result.FailureMessage.ShouldNotBeNull();
        result.FailureMessage.ShouldContain("AccessReviewScopes");
    }
}

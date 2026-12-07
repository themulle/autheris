namespace Autheris.Tests.Unit.Hosting;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Api.Hosting;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

/// <summary>The module request context is a 1:1 forwarder: every member returns what the host helper returns.</summary>
public sealed class ModuleRequestContextTests
{
    private readonly IModuleRequestContext _sut = new ModuleRequestContext();

    private static HttpContext ContextWith(params Claim[] claims)
    {
        var ctx = new DefaultHttpContext();
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
        return ctx;
    }

    private static SecurityPrincipalContext Principal(string tenant) => new()
    {
        UserSid = new Sid("S-1-5-21-CTX"),
        GroupSids = new HashSet<Sid>(),
        ResolvedTenant = new TenantId(tenant),
        TenantRoles = new HashSet<string>(),
        ClusterRoles = new HashSet<string>(),
        AuthenticationScheme = "Bearer",
    };

    private static readonly ListCursorCodec Codec = new(
        Options.Create(new GatewayOptions
        {
            RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = "module-list-page-test-key-0123456789ab" } },
        }),
        new TestHostEnvironment("Production"));

    private static DefaultHttpContext ListCtx(string? tenant = "t1", string? sid = "S-1-5-21-ME", string? cursor = null, string? limit = null)
    {
        var services = new ServiceCollection().AddLogging().AddSingleton<IListCursorCodec>(Codec).BuildServiceProvider();
        var ctx = new DefaultHttpContext { RequestServices = services };
        var claims = new List<Claim>();
        if (sid is not null)
        {
            claims.Add(new Claim(ClaimTypes.PrimarySid, sid));
        }

        if (tenant is not null)
        {
            claims.Add(new Claim("tenant_id", tenant));
            ctx.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId(tenant);
        }

        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
        var query = new Dictionary<string, StringValues>();
        if (cursor is not null)
        {
            query["cursor"] = cursor;
        }

        if (limit is not null)
        {
            query["limit"] = limit;
        }

        ctx.Request.Query = new QueryCollection(query);
        return ctx;
    }

    private static int StatusOf(IResult? result) => result.ShouldBeOfType<ProblemHttpResult>().StatusCode;

    [Fact]
    [Trait("Category", "Security")]
    public void ListPage_ForeignModuleListPageSubclass_IsRefused()
    {
        var ctx = ListCtx();

        Should.Throw<ArgumentException>(() => _sut.OkListPage(ctx, new ForeignListPage(), new[] { "a" }, static r => r));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ListPage_CursorFromOtherRouteOrTenant_Rejected()
    {
        var first = ListCtx(limit: "1");
        _sut.TryReadListPage(first, "route-a", out var page, out var problem).ShouldBeTrue();
        problem.ShouldBeNull();
        var ok = _sut.OkListPage(first, page!, new[] { "a", "b", "c" }, static r => r).ShouldBeAssignableTo<IValueHttpResult>();
        var cursor = ok.Value.ShouldBeOfType<Page<string>>().NextCursor.ShouldNotBeNull();

        // Same route, same caller and tenant: accepted.
        _sut.TryReadListPage(ListCtx(cursor: cursor, limit: "1"), "route-a", out _, out _).ShouldBeTrue();

        // Another route, another tenant, another caller: one uniform 400.
        _sut.TryReadListPage(ListCtx(cursor: cursor, limit: "1"), "route-b", out var otherRoute, out var routeProblem).ShouldBeFalse();
        otherRoute.ShouldBeNull();
        StatusOf(routeProblem).ShouldBe(StatusCodes.Status400BadRequest);
        _sut.TryReadListPage(ListCtx(tenant: "t2", cursor: cursor, limit: "1"), "route-a", out _, out var tenantProblem).ShouldBeFalse();
        StatusOf(tenantProblem).ShouldBe(StatusCodes.Status400BadRequest);
        _sut.TryReadListPage(ListCtx(sid: "S-1-5-21-OTHER", cursor: cursor, limit: "1"), "route-a", out _, out var callerProblem).ShouldBeFalse();
        StatusOf(callerProblem).ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ListPage_AboveRowCeiling_Returns400()
    {
        var ctx = ListCtx();
        _sut.TryReadListPage(ctx, "route-a", out var page, out _).ShouldBeTrue();
        var rows = Enumerable.Range(0, 10_001).Select(static i => i.ToString("D6", System.Globalization.CultureInfo.InvariantCulture)).ToList();

        StatusOf(_sut.OkListPage(ctx, page!, rows, static r => r)).ShouldBe(StatusCodes.Status400BadRequest);
        _sut.OkListPage(ctx, page!, rows.Take(10_000).ToList(), static r => r).ShouldBeAssignableTo<IValueHttpResult>();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ListPage_EmptyTenantOrCaller_RejectedBeforeCursorWork()
    {
        // A malformed cursor would be a 400 if cursor work ran first.
        _sut.TryReadListPage(ListCtx(tenant: null, cursor: "garbage"), "route-a", out var noTenant, out var tenantProblem).ShouldBeFalse();
        noTenant.ShouldBeNull();
        StatusOf(tenantProblem).ShouldBe(StatusCodes.Status403Forbidden);

        _sut.TryReadListPage(ListCtx(sid: null, cursor: "garbage"), "route-a", out var noCaller, out var callerProblem).ShouldBeFalse();
        noCaller.ShouldBeNull();
        StatusOf(callerProblem).ShouldBe(StatusCodes.Status401Unauthorized);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Request_tenant_matches_endpoint_security()
    {
        var withPrincipal = new DefaultHttpContext();
        withPrincipal.Items[SecurityPrincipalContext.ItemKey] = Principal("tenant-a");
        _sut.GetRequestTenant(withPrincipal).ShouldBe(EndpointSecurity.GetRequestTenant(withPrincipal));

        var withItem = new DefaultHttpContext();
        withItem.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-b");
        _sut.GetRequestTenant(withItem).ShouldBe(EndpointSecurity.GetRequestTenant(withItem));
        _sut.GetRequestTenant(withItem).Value.ShouldBe("tenant-b");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Request_tenant_matches_endpoint_security_for_claim_empty_and_blank_shapes()
    {
        var claimOnly = ContextWith(new Claim("tenant_id", "tenant-c"));
        _sut.GetRequestTenant(claimOnly).ShouldBe(EndpointSecurity.GetRequestTenant(claimOnly));
        _sut.GetRequestTenant(claimOnly).Value.ShouldBe("tenant-c");

        var empty = new DefaultHttpContext();
        var emptyExpected = Should.Throw<Exception>(() => EndpointSecurity.GetRequestTenant(empty));
        Should.Throw<Exception>(() => _sut.GetRequestTenant(empty)).GetType().ShouldBe(emptyExpected.GetType());

        var blank = new DefaultHttpContext();
        blank.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-CTX"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
        };
        blank.Items[SecurityPrincipalContext.TenantIdItemKey] = new TenantId("tenant-from-items");
        var blankExpected = Should.Throw<Exception>(() => EndpointSecurity.GetRequestTenant(blank));
        Should.Throw<Exception>(() => _sut.GetRequestTenant(blank)).GetType().ShouldBe(blankExpected.GetType());
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Malformed_tenant_claim_fails_closed()
    {
        var ctx = ContextWith(new Claim("tenant_id", "not a valid tenant!!"));

        Should.Throw<Exception>(() => EndpointSecurity.GetRequestTenant(ctx));
        Should.Throw<Exception>(() => _sut.GetRequestTenant(ctx));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Malformed_tenant_claim_propagates_security_exception()
    {
        var ctx = ContextWith(new Claim("tenant_id", "not a valid tenant!!"));

        Exception expected = Should.Throw<Exception>(() => EndpointSecurity.GetRequestTenant(ctx));
        Exception actual = Should.Throw<Exception>(() => _sut.GetRequestTenant(ctx));

        actual.GetType().ShouldBe(expected.GetType());
        actual.Message.ShouldBe(expected.Message);
        (actual is SecurityException or GatewaySecurityException).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Security_context_matches_endpoint_security()
    {
        var ctx = new DefaultHttpContext();
        var principal = Principal("tenant-a");
        ctx.Items[SecurityPrincipalContext.ItemKey] = principal;

        _sut.GetSecurityContext(ctx).ShouldBeSameAs(EndpointSecurity.GetSecurityContext(ctx));
        _sut.GetSecurityContext(ctx).ShouldBeSameAs(principal);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Caller_identity_matches_endpoint_security()
    {
        var anonymous = new DefaultHttpContext();
        var named = ContextWith(new Claim(ClaimTypes.NameIdentifier, "user-1"), new Claim("sub", "user-1"));

        foreach (var ctx in new[] { anonymous, named })
        {
            _sut.GetCallerIdentity(ctx).ShouldBe(EndpointSecurity.GetCallerIdentity(ctx));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Admin_checks_match_endpoint_security()
    {
        var principals = new ClaimsPrincipal?[]
        {
            null,
            new ClaimsPrincipal(new ClaimsIdentity()),
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "ClusterAdmin")], "test")),
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "GovernanceAdmin")], "test")),
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("roles", "ClusterAdmin")], "test", "name", "roles")),
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Role, "Reader")], "test")),
        };

        foreach (var principal in principals)
        {
            _sut.IsCanonicalClusterAdmin(principal).ShouldBe(EndpointSecurity.IsCanonicalClusterAdmin(principal));
            _sut.IsGlobalGovernanceAdmin(principal).ShouldBe(EndpointSecurity.IsGlobalGovernanceAdmin(principal));
        }
    }

    [Fact]
    public async Task Body_over_limit_returns_413_problem()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(new string('x', 64)));

        var (body, error) = await _sut.TryReadBodyAsync(ctx.Request, 16, "Too large.", default);

        body.ShouldBeNull();
        error.ShouldBeOfType<ProblemHttpResult>().StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);

        var declared = new DefaultHttpContext();
        declared.Request.ContentLength = 1024;
        _sut.TryApplyBodyLimit(declared.Request, 16, "Too large.").ShouldBeOfType<ProblemHttpResult>()
            .StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);

        var wrapped = await _sut.WithBodyLimitAsync(
            () => throw new BadHttpRequestException("limit", StatusCodes.Status413PayloadTooLarge),
            "Too large.");
        wrapped.ShouldBeOfType<ProblemHttpResult>().StatusCode.ShouldBe(StatusCodes.Status413PayloadTooLarge);
    }

    [Fact]
    public void Problem_results_match_api_problems()
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Path = "/modules/x/y";

        Same(_sut.NotFound("missing", ctx), ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "missing", ctx));
        Same(_sut.BadRequest(ApiErrorCodes.BadRequest, "bad", ctx), ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "bad", ctx));
        Same(_sut.Forbidden(ctx), ApiProblems.Forbidden(httpContext: ctx));
        Same(_sut.ServiceUnavailable("down", ctx), ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, "down", ctx));
        Same(_sut.Problem(StatusCodes.Status409Conflict, ApiErrorCodes.Conflict, "conflict", ctx), ApiProblems.Problem(StatusCodes.Status409Conflict, ApiErrorCodes.Conflict, "conflict", ctx));
        Same(_sut.NotFound("missing"), ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, "missing"));
    }

    private static void Same(IResult actual, IResult expected)
    {
        var a = actual.ShouldBeOfType<ProblemHttpResult>().ProblemDetails;
        var e = expected.ShouldBeOfType<ProblemHttpResult>().ProblemDetails;
        a.Status.ShouldBe(e.Status);
        a.Title.ShouldBe(e.Title);
        a.Detail.ShouldBe(e.Detail);
        a.Type.ShouldBe(e.Type);
        a.Instance.ShouldBe(e.Instance);
        a.Extensions.OrderBy(kv => kv.Key).ToList().ShouldBe(e.Extensions.OrderBy(kv => kv.Key).ToList());
    }

    private sealed class ForeignListPage : ModuleListPage;
}

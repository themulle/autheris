namespace Autheris.Tests.Unit.Security.SingleDomain;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Shouldly;
using Xunit;

/// <summary>
/// The former tenant selector header is refused before authentication with 400 TENANT_HEADER_NOT_SUPPORTED, in any casing, empty or
/// repeated, and its value is never echoed. The Envoy ext_authz check route forwards upstream headers and is exempt.
/// </summary>
[Trait("Category", "Security")]
public sealed class TenantHeaderRejectionMiddlewareSecurityTests
{
    private const string SecretLookingValue = "tenant-7f3c9e-do-not-echo";

    private static TenantHeaderRejectionMiddleware Create(RequestDelegate next) =>
        new(next, Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions()), new Autheris.Infrastructure.RateLimiting.InMemoryRateLimiterService());

    public static TheoryData<string, string[]> TenantHeaderForms => new()
    {
        { "X-Tenant-ID", ["contoso"] },
        { "x-tenant-id", ["contoso"] },
        { "X-TENANT-ID", ["contoso"] },
        { "x-Tenant-iD", ["contoso"] },
        { "X-Tenant-ID", [string.Empty] },
        { "X-Tenant-ID", ["contoso", "fabrikam"] },
        { "x-tenant-id", [string.Empty, "fabrikam"] },
    };

    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(TenantHeaderForms))]
    public async Task TenantHeaderRejection_AnyCasingOrEmptyOrMultiValue_Returns400_BeforeAuth(string headerName, string[] values)
    {
        var context = NewAnonymousContext("/api/v1/sql/query");

        // Set the header store directly: the HeaderDictionary indexer drops an empty value, while Kestrel keeps an empty header.
        var headers = new Dictionary<string, StringValues>(StringComparer.OrdinalIgnoreCase) { [headerName] = new StringValues(values) };
        context.Features.Get<IHttpRequestFeature>()!.Headers = new HeaderDictionary(headers);
        var downstreamRan = false;
        var middleware = Create(_ =>
        {
            // Stands in for authentication, authorization and the endpoint, which run after this middleware.
            downstreamRan = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context);

        downstreamRan.ShouldBeFalse("the request must be refused before authentication runs");
        (context.User.Identity?.IsAuthenticated ?? false).ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        var body = await ReadBodyAsync(context);
        body.ShouldContain(ApiErrorCodes.TenantHeaderNotSupported);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TenantHeaderRejection_DoesNotEchoValue()
    {
        var context = NewAnonymousContext("/api/v1/governance/consents");
        context.Request.Headers["X-Tenant-ID"] = SecretLookingValue;
        var middleware = Create(_ => Task.CompletedTask);

        await middleware.InvokeAsync(context);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        var body = await ReadBodyAsync(context);
        body.ShouldNotContain(SecretLookingValue);
        body.ShouldNotContain("7f3c9e");
        foreach (var header in context.Response.Headers)
        {
            header.Value.ToString().ShouldNotContain(SecretLookingValue);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TenantHeaderRejection_RequestWithoutTenantHeader_ReachesAuthentication()
    {
        var context = NewAnonymousContext("/api/v1/sql/query");
        context.Request.Headers["X-Tenant-Name"] = "not-the-selector";
        var downstreamRan = false;
        var middleware = Create(_ =>
        {
            downstreamRan = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context);

        downstreamRan.ShouldBeTrue();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("tenant")]
    [InlineData("TENANT")]
    [InlineData("tenantId")]
    [InlineData("TenantID")]
    public async Task RetiredTenantQuerySelector_Returns400_BeforeAuth_WithoutEcho(string selector)
    {
        var context = NewAnonymousContext("/api/v1/governance/consents");
        context.Request.QueryString = new QueryString("?" + selector + "=" + SecretLookingValue);
        var downstreamRan = false;
        var middleware = Create(_ =>
        {
            downstreamRan = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context);

        downstreamRan.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        var body = await ReadBodyAsync(context);
        body.ShouldContain(ApiErrorCodes.InvalidQuery);
        body.ShouldNotContain(SecretLookingValue);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/envoy/check")]
    [InlineData("/api/v1/envoy/check/orders")]
    [InlineData("/API/V1/Envoy/Check")]
    public async Task EnvoyCheck_UpstreamTenantHeader_NotRejected(string path)
    {
        var context = NewAnonymousContext(path);
        context.Request.Headers["X-Tenant-ID"] = "upstream-tenant";
        var downstreamRan = false;
        var middleware = Create(_ =>
        {
            downstreamRan = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context);

        downstreamRan.ShouldBeTrue("the ext_authz check forwards the headers of the checked upstream request");
        context.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("/api/v1/envoy")]
    [InlineData("/api/v1/envoy/checker")]
    [InlineData("/api/v1/sql/envoy/check")]
    public async Task EnvoyCheck_ExemptionIsSegmentExact_OtherRoutesStillRejected(string path)
    {
        var context = NewAnonymousContext(path);
        context.Request.Headers["X-Tenant-ID"] = "contoso";
        var downstreamRan = false;
        var middleware = Create(_ =>
        {
            downstreamRan = true;
            return Task.CompletedTask;
        });

        await middleware.InvokeAsync(context);

        downstreamRan.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    private static DefaultHttpContext NewAnonymousContext(string path)
    {
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity()),
        };
        context.Request.Method = HttpMethods.Get;
        context.Request.Path = path;
        context.Response.Body = new MemoryStream();
        return context;
    }

    private static async Task<string> ReadBodyAsync(HttpContext context)
    {
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var reader = new StreamReader(context.Response.Body, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        return await reader.ReadToEndAsync();
    }
}

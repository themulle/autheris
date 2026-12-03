namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Databricks;
using Microsoft.AspNetCore.Http;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

[Trait("Category", "Security")]
public sealed class HttpDelegationContextProviderTests
{
    [Theory]
    [InlineData("corr\r\nInjected: value")]
    [InlineData("corr\nnewline")]
    [InlineData("corr\0nullbyte")]
    [InlineData("corr\ttab")]
    [InlineData("has space inside")]
    [InlineData("")]
    [InlineData("   ")]
    public void ResolveDelegationContext_UnsafeControlOrWhitespaceCorrelationHeader_FallsBackToSafeId(string rawHeader)
    {
        var context = new DefaultHttpContext { TraceIdentifier = "safe-trace-id-01" };
        context.Request.Headers[CorrelationIdMiddleware.HeaderName] = rawHeader;
        var provider = new HttpDelegationContextProvider(new HttpContextAccessor { HttpContext = context });

        var delegation = provider.ResolveDelegationContext();

        delegation.ShouldNotBeNull();
        delegation.CorrelationId.ShouldNotBe(rawHeader);
        delegation.CorrelationId.ShouldBe(Activity.Current?.TraceId.ToString() ?? "safe-trace-id-01");
    }

    [Fact]
    public void ResolveDelegationContext_OverlongCorrelationHeader_FallsBackToSafeId()
    {
        var overlong = new string('x', 10_000);
        var context = new DefaultHttpContext { TraceIdentifier = "safe-trace-id-02" };
        context.Request.Headers[CorrelationIdMiddleware.HeaderName] = overlong;
        var provider = new HttpDelegationContextProvider(new HttpContextAccessor { HttpContext = context });

        var delegation = provider.ResolveDelegationContext();

        delegation.ShouldNotBeNull();
        delegation.CorrelationId.ShouldNotBeNull();
        delegation.CorrelationId!.Length.ShouldBeLessThanOrEqualTo(128);
        delegation.CorrelationId.ShouldBe(Activity.Current?.TraceId.ToString() ?? "safe-trace-id-02");
    }

    [Fact]
    public void ResolveDelegationContext_ValidCorrelationHeader_IsAcceptedAndTrimmed()
    {
        var context = new DefaultHttpContext { TraceIdentifier = "fallback-trace" };
        context.Request.Headers[CorrelationIdMiddleware.HeaderName] = "  req-12345_abc  ";
        var provider = new HttpDelegationContextProvider(new HttpContextAccessor { HttpContext = context });

        var delegation = provider.ResolveDelegationContext();

        delegation.ShouldNotBeNull();
        delegation.CorrelationId.ShouldBe("req-12345_abc");
    }

    [Fact]
    public void ResolveDelegationContext_UsesPreValidatedItemFromCorrelationIdMiddleware()
    {
        var context = new DefaultHttpContext { TraceIdentifier = "fallback-trace" };
        context.Items[CorrelationIdMiddleware.ItemKey] = "mw-validated-id";
        context.Request.Headers[CorrelationIdMiddleware.HeaderName] = "untrusted\r\nheader";
        var provider = new HttpDelegationContextProvider(new HttpContextAccessor { HttpContext = context });

        var delegation = provider.ResolveDelegationContext();

        delegation.ShouldNotBeNull();
        delegation.CorrelationId.ShouldBe("mw-validated-id");
    }

    [Fact]
    public async Task OverlongOrControlCharCorrelationId_DoesNotReachDatabricksQueryTags()
    {
        var context = new DefaultHttpContext { TraceIdentifier = "safe-trace-id-03" };
        context.Request.Headers[CorrelationIdMiddleware.HeaderName] = new string('a', 512) + "\r\nevil";
        context.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid("S-1-5-21-USER-1"),
            TenantId = new TenantId("tenant-1"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer"
        };
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER-1")], "Bearer"));

        var delegationProvider = new HttpDelegationContextProvider(new HttpContextAccessor { HttpContext = context });
        var delegation = delegationProvider.ResolveDelegationContext();

        string? capturedBody = null;
        var handler = new FakeDatabricksHandler(Router(r =>
        {
            if (r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/")
            {
                capturedBody = r.Body;
                return Ok(Succeeded(StatementId, "[]"));
            }

            return null;
        }));
        var client = Client(handler);

        await client.ExecuteAsync(
            new Autheris.Infrastructure.Databricks.DatabricksStatementRequest("SELECT 1", [], "main", "default", TimeSpan.FromSeconds(10), Delegation: delegation),
            CancellationToken.None);

        capturedBody.ShouldNotBeNull();
        using var doc = JsonDocument.Parse(capturedBody);
        var tagValue = doc.RootElement.GetProperty("query_tags").GetProperty("autheris_correlation_id").GetString();
        tagValue.ShouldBe(Activity.Current?.TraceId.ToString() ?? "safe-trace-id-03");
        tagValue!.Length.ShouldBeLessThanOrEqualTo(128);
        tagValue.ShouldNotContain("\r");
        tagValue.ShouldNotContain("\n");
    }
}

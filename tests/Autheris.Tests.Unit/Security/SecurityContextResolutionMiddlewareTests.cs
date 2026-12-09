namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SecurityContextResolutionMiddlewareTests
{
    private sealed class CapturingAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public bool Fail { get; set; }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordBestEffortAsync(entry, ct);

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordBestEffortAsync(entry, ct);

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("audit sink down");
            }

            Entries.Add(entry);
            return Task.CompletedTask;
        }
    }

    private sealed record Harness(CapturingAuditWriter Audit, FakeTimeProvider Time, SecurityContextResolutionMiddleware Middleware, Func<bool> NextCalled, IServiceProvider Services);

    private static Harness CreateHarness()
    {
        var audit = new CapturingAuditWriter();
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var called = false;
        var middleware = new SecurityContextResolutionMiddleware(_ => { called = true; return Task.CompletedTask; });
        var services = new ServiceCollection().AddLogging().AddSingleton<IAuditWriter>(audit).AddSingleton<TimeProvider>(time).BuildServiceProvider();
        return new Harness(audit, time, middleware, () => called, services);
    }

    private static DefaultHttpContext Request(Harness h, string sid, string role, string homeTenant, string headerValue)
    {
        var ctx = new DefaultHttpContext { RequestServices = h.Services };
        ctx.Request.Headers["X-Tenant-ID"] = headerValue;
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", sid), new Claim("tenant_id", homeTenant), new Claim(ClaimTypes.Role, role)], "Bearer"));
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static (int Status, string Code, string Detail) Read(DefaultHttpContext ctx)
    {
        ctx.Response.Body.Position = 0;
        using var doc = JsonDocument.Parse(ctx.Response.Body);
        return (ctx.Response.StatusCode, doc.RootElement.GetProperty("code").GetString()!, doc.RootElement.GetProperty("detail").GetString()!);
    }

    [Fact]
    public async Task CrossTenantHeader_IsAuditedAndAnswered403()
    {
        // SEC-1625-05, SEC-1625-09
        var h = CreateHarness();
        var ctx = Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", "tenant-b");

        await h.Middleware.InvokeAsync(ctx);

        Read(ctx).Code.ShouldBe("CROSS_TENANT_ACCESS_FORBIDDEN");
        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        h.NextCalled().ShouldBeFalse();
        var entry = h.Audit.Entries.ShouldHaveSingleItem();
        entry.EventType.ShouldBe(AuditEventTypes.CrossTenantAccessDenied);
        entry.TenantId.Value.ShouldBe("tenant-a");
        entry.Decision.ShouldBe("DENY");
        entry.ActorSid.Value.ShouldBe("S-1-5-21-A");
        using var details = JsonDocument.Parse(entry.DetailsJson!);
        details.RootElement.GetProperty("reason").GetString().ShouldBe("differs");
    }

    [Fact]
    public async Task UnknownAndExistingForeignTenant_IdenticalResponse()
    {
        // SEC-1625-05: no tenant oracle; unknown, existing and malformed-but-differing values answer the same
        var h = CreateHarness();
        var answers = new List<(int, string, string)>();
        foreach (var header in new[] { "tenant-b", "no-such-tenant", "bad id!;DROP" })
        {
            var ctx = Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", header);
            await h.Middleware.InvokeAsync(ctx);
            answers.Add(Read(ctx));
        }

        answers.Distinct().Count().ShouldBe(1);
        answers[0].Item1.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task DenialAudit_NeverContainsHeaderValue()
    {
        // SEC-1625-09
        var h = CreateHarness();
        var ctx = Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", "evil-SECRETVALUE\"}");

        await h.Middleware.InvokeAsync(ctx);

        var entry = h.Audit.Entries.ShouldHaveSingleItem();
        JsonSerializer.Serialize(entry).ShouldNotContain("SECRETVALUE");
        Read(ctx).Detail.ShouldNotContain("SECRETVALUE");
    }

    [Fact]
    public async Task DenialAudit_RateLimitedPerPrincipal()
    {
        // SEC-1625-10
        var h = CreateHarness();

        await h.Middleware.InvokeAsync(Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", "tenant-b"));
        await h.Middleware.InvokeAsync(Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", "tenant-c"));
        h.Audit.Entries.Count.ShouldBe(1);

        await h.Middleware.InvokeAsync(Request(h, "S-1-5-21-B", "TenantAdmin", "tenant-a", "tenant-b"));
        h.Audit.Entries.Count.ShouldBe(2);

        h.Time.Advance(TimeSpan.FromSeconds(61));
        await h.Middleware.InvokeAsync(Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", "tenant-b"));
        h.Audit.Entries.Count.ShouldBe(3);
    }

    [Fact]
    public async Task AuditSinkFailure_StillAnswers403()
    {
        // SEC-1625-09
        var h = CreateHarness();
        h.Audit.Fail = true;
        var ctx = Request(h, "S-1-5-21-A", "TenantAdmin", "tenant-a", "tenant-b");

        await h.Middleware.InvokeAsync(ctx);

        Read(ctx).Code.ShouldBe("CROSS_TENANT_ACCESS_FORBIDDEN");
        h.NextCalled().ShouldBeFalse();
    }

    [Fact]
    public async Task ClusterAdmin_InvalidHeader_Answers400InvalidTenantId()
    {
        // SEC-1625-03
        var h = CreateHarness();
        foreach (var header in new[] { "_platform", "bad id!" })
        {
            var ctx = Request(h, "S-1-5-21-ROOT", "ClusterAdmin", "tenant-a", header);
            await h.Middleware.InvokeAsync(ctx);
            Read(ctx).Code.ShouldBe("INVALID_TENANT_ID");
            ctx.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        }

        h.NextCalled().ShouldBeFalse();
        h.Audit.Entries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(true, "POST", true)]
    [InlineData(true, "post", true)]
    [InlineData(false, "POST", false)]
    [InlineData(true, "GET", false)]
    [InlineData(true, "PUT", false)]
    [InlineData(true, "DELETE", false)]
    public void CollisionGateBypass_OnlyClusterAdminPostOnV1ResolveCollision(bool clusterAdmin, string method, bool expected)
    {
        // SEC-1624-03
        const string path = "/api/v1/admin/tenant-registry/tenant-a/resolve-collision";

        SecurityContextResolutionMiddleware.AllowsCollisionGateBypass(clusterAdmin, method, path).ShouldBe(expected);
        SecurityContextResolutionMiddleware.IsTenantRegistryResolveCollisionPath(path).ShouldBeTrue();
        SecurityContextResolutionMiddleware.IsTenantRegistryResolveCollisionPath("/API/V1/ADMIN/TENANT-REGISTRY/Tenant-A/RESOLVE-COLLISION").ShouldBeTrue();
    }

    [Theory]
    [InlineData("/api/admin/tenant-registry/tenant-a/resolve-collision")]
    [InlineData("/api/v1/admin/tenant-registry/a/b/resolve-collision")]
    [InlineData("/api/v1/admin/tenant-registry//resolve-collision")]
    [InlineData("/api/v1/admin/tenant-registry/resolve-collision")]
    [InlineData("/api/v1/admin/tenant-registry/tenant-a/resolve-collision/")]
    [InlineData("/api/v1/admin/tenant-registry/tenant-a/resolve-collision/extra")]
    [InlineData("/api/v1/admin/tenant-registry/tenant-a")]
    [InlineData("/api/v1/admin/tenant-registryx/tenant-a/resolve-collision")]
    [InlineData("/api/v1/admin/tokens/tenant-a/resolve-collision")]
    [InlineData("/api/v1/admin/tenant-registry/a\\b/resolve-collision")]
    [InlineData("/api/v1/admin/tenant-registry/../tokens/resolve-collision")]
    [InlineData("")]
    public void CollisionGateBypass_DeniedOnOldPrefixAndExtraSegments(string path)
    {
        // SEC-1624-03: the retired prefix and every other shape never bypass the gate, not even for a ClusterAdmin POST.
        SecurityContextResolutionMiddleware.IsTenantRegistryResolveCollisionPath(path).ShouldBeFalse();
        SecurityContextResolutionMiddleware.AllowsCollisionGateBypass(true, "POST", path).ShouldBeFalse();
    }
}

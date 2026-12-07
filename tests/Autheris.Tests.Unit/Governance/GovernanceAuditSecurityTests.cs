namespace Autheris.Tests.Unit.Governance;

using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Security;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GovernanceAuditSecurityTests
{
    private static DefaultHttpContext Ctx(string role, string? header = null)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ME"), new Claim("tenant_id", "t1")], "test"));
        if (header is not null)
        {
            ctx.Request.Headers["X-Tenant-ID"] = header;
        }

        ctx.Items[SecurityPrincipalContext.ItemKey] = SecurityContextFactory.CreateFromHttpContext(ctx);
        return ctx;
    }

    private static int StatusOf(IResult result) => result is IStatusCodeHttpResult s ? s.StatusCode ?? 200 : 200;

    private static IAuditLogRepository Repo(Action<AuditLogPageQuery> capture, out Autheris.Tests.Unit.Security.TenantOverrideTestSupport.RecordingProxy proxy) =>
        Autheris.Tests.Unit.Security.TenantOverrideTestSupport.RecordingProxy.Create<IAuditLogRepository>(out proxy, (m, args) =>
        {
            if (m.Name != nameof(IAuditLogRepository.QueryAuditLogPageAsync))
            {
                return null;
            }

            capture((AuditLogPageQuery)args[0]!);
            return Task.FromResult(new AuditLogPage([], null));
        });

    private static bool Queried(Autheris.Tests.Unit.Security.TenantOverrideTestSupport.RecordingProxy proxy) =>
        proxy.Calls.Exists(c => c.Name == nameof(IAuditLogRepository.QueryAuditLogPageAsync));

    [Fact]
    public async Task ScopePlatform_NonClusterAdmin_Is403()
    {
        // SEC-1625-08
        var repo = Repo(_ => { }, out var proxy);

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), repo, null, null, null, null, null, "platform")).ShouldBe(403);

        Queried(proxy).ShouldBeFalse();
    }

    [Fact]
    public async Task ScopePlatform_ClusterAdmin_ReadsPlatformBucket()
    {
        // SEC-1625-08
        AuditLogPageQuery? seen = null;
        var repo = Repo(q => seen = q, out _);

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("ClusterAdmin"), repo, null, null, null, null, null, "platform")).ShouldBe(200);

        seen!.Tenant.ShouldBe(TenantId.Platform);
    }

    [Theory]
    [InlineData("Platform")]
    [InlineData("_platform")]
    [InlineData("tenant")]
    [InlineData("")]
    public async Task ScopeUnknownValue_Is400(string scope)
    {
        // SEC-1625-08
        var repo = Repo(_ => { }, out var proxy);

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("ClusterAdmin"), repo, null, null, null, null, null, scope)).ShouldBe(400);

        Queried(proxy).ShouldBeFalse();
    }

    [Fact]
    public async Task ScopePlatformWithHeader_Is400()
    {
        // SEC-1625-08: ambiguous, and a header tenant never reads the platform bucket
        var repo = Repo(_ => { }, out var proxy);

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("ClusterAdmin", header: "t2"), repo, null, null, null, null, null, "platform")).ShouldBe(400);

        Queried(proxy).ShouldBeFalse();
    }

    [Fact]
    public async Task Audit_platform_scope_messages_unchanged()
    {
        var repo = Repo(_ => { }, out _);

        var forbidden = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), repo, null, null, null, null, null, "platform");
        var forbiddenCtx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        forbiddenCtx.Response.Body = new System.IO.MemoryStream();
        await forbidden.ExecuteAsync(forbiddenCtx);
        forbiddenCtx.Response.Body.Position = 0;
        var forbiddenBody = await new System.IO.StreamReader(forbiddenCtx.Response.Body).ReadToEndAsync();
        forbiddenCtx.Response.StatusCode.ShouldBe(403);
        forbiddenBody.ShouldContain("CROSS_TENANT_ACCESS_FORBIDDEN");
        forbiddenBody.ShouldContain("The caller may not read the audit log of another tenant.");

        var bad = await GovernanceEndpoints.ListAuditPageAsync(Ctx("ClusterAdmin"), repo, null, null, null, null, null, "tenant");
        var badCtx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        badCtx.Response.Body = new System.IO.MemoryStream();
        await bad.ExecuteAsync(badCtx);
        badCtx.Response.Body.Position = 0;
        var badBody = await new System.IO.StreamReader(badCtx.Response.Body).ReadToEndAsync();
        badCtx.Response.StatusCode.ShouldBe(400);
        badBody.ShouldContain("BAD_REQUEST");
        badBody.ShouldContain("Supported scope: platform (not combinable with a tenant override).");
    }

    private sealed class CapturingExporter : Autheris.Application.Governance.Interfaces.IEuAiActAuditExporter
    {
        public string? Tenant { get; private set; }

        public Task<EuAiActArticle10Certificate> GenerateCertificateAsync(string tenantId, CancellationToken ct = default)
        {
            Tenant = tenantId;
            throw new OperationCanceledException();
        }

        public string ExportCertificateToJson(EuAiActArticle10Certificate certificate) => throw new NotSupportedException();
    }

    [Fact]
    public async Task LegacyTenantBodyOrQuery_IsNotHonoured()
    {
        // SEC-1625-01: the article-10 certificate takes its tenant from the request tenant only; ?tenantId= selects nothing.
        var exporter = new CapturingExporter();
        var ctx = Ctx("GovernanceAdmin");
        ((ClaimsIdentity)ctx.User.Identity!).AddClaim(new Claim(ClaimTypes.Role, "ClusterAdmin"));
        ctx.Items[SecurityPrincipalContext.ItemKey] = SecurityContextFactory.CreateFromHttpContext(ctx);
        ctx.Request.QueryString = new QueryString("?tenantId=other-tenant");

        await Should.ThrowAsync<OperationCanceledException>(() => GovernanceEndpoints.GetArticle10CertificateAsync(exporter, ctx));

        exporter.Tenant.ShouldBe("t1");
    }
}

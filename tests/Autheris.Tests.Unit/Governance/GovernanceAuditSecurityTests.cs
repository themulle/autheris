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
    private static DefaultHttpContext Ctx(string role)
    {
        var ctx = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Role, role), new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ME")], "test"));
        ctx.Items[SecurityPrincipalContext.ItemKey] = SecurityContextFactory.CreateFromHttpContext(ctx);
        return ctx;
    }

    private static int StatusOf(IResult result) => result is IStatusCodeHttpResult s ? s.StatusCode ?? 200 : 200;

    [Fact]
    public async Task ScopePlatform_NonGatewayAdmin_Is403()
    {
        // SEC-1625-08
        var repo = new RecordingAuditRepository();

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), repo, null, null, null, "platform")).ShouldBe(403);

        repo.PageQueries.ShouldBe(0);
    }

    [Fact]
    public async Task ScopePlatform_GatewayAdmin_ReadsWholeLog()
    {
        // SEC-1625-08
        var repo = new RecordingAuditRepository();

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("GatewayAdmin"), repo, null, null, null, "platform")).ShouldBe(200);
    }

    [Theory]
    [InlineData("Platform")]
    [InlineData("_platform")]
    [InlineData("tenant")]
    [InlineData("")]
    public async Task ScopeUnknownValue_Is400(string scope)
    {
        // SEC-1625-08
        var repo = new RecordingAuditRepository();

        StatusOf(await GovernanceEndpoints.ListAuditPageAsync(Ctx("GatewayAdmin"), repo, null, null, null, scope)).ShouldBe(400);

        repo.PageQueries.ShouldBe(0);
    }

    [Fact]
    public async Task Audit_platform_scope_messages_unchanged()
    {
        var repo = new RecordingAuditRepository();

        var forbidden = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GovernanceAdmin"), repo, null, null, null, "platform");
        var forbiddenCtx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        forbiddenCtx.Response.Body = new System.IO.MemoryStream();
        await forbidden.ExecuteAsync(forbiddenCtx);
        forbiddenCtx.Response.Body.Position = 0;
        var forbiddenBody = await new System.IO.StreamReader(forbiddenCtx.Response.Body).ReadToEndAsync();
        forbiddenCtx.Response.StatusCode.ShouldBe(403);
        forbiddenBody.ShouldContain("ACCESS_DENIED");
        forbiddenBody.ShouldContain("The caller may not read the whole audit log.");

        var bad = await GovernanceEndpoints.ListAuditPageAsync(Ctx("GatewayAdmin"), repo, null, null, null, "tenant");
        var badCtx = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        badCtx.Response.Body = new System.IO.MemoryStream();
        await bad.ExecuteAsync(badCtx);
        badCtx.Response.Body.Position = 0;
        var badBody = await new System.IO.StreamReader(badCtx.Response.Body).ReadToEndAsync();
        badCtx.Response.StatusCode.ShouldBe(400);
        badBody.ShouldContain("BAD_REQUEST");
        badBody.ShouldContain("Supported scope: platform.");
    }

    private sealed class RecordingAuditRepository : IAuditLogRepository
    {
        public int PageQueries { get; private set; }

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;

        public Task RecordAuditEventAsync(AuditLogEntry entry, System.Data.Common.DbTransaction existingTx, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(
            string? targetTable = null,
            Sid? actorSid = null,
            DateTimeOffset? since = null,
            int limit = 1000,
            CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);

        public Task<AuditLogPage> QueryAuditLogPageAsync(AuditLogPageQuery query, CancellationToken ct = default)
        {
            PageQueries++;
            return Task.FromResult(new AuditLogPage([], null));
        }
    }
}

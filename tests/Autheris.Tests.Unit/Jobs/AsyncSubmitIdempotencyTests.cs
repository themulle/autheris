namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Serialization;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Idempotency;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The optional <c>Idempotency-Key</c> on the creating POSTs of async operations: a retried job submit never creates a second job.</summary>
public sealed class AsyncSubmitIdempotencyTests
{
    private sealed class CountingJobManager : IAsyncQueryJobManager
    {
        public int Submits;

        public Task<AsyncJobDescriptor> SubmitJobAsync(
            AsyncQueryJobRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            Autheris.Domain.Options.DataSources.DataSourceTransportFlags ingress = Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None,
            CancellationToken ct = default)
        {
            var n = Interlocked.Increment(ref Submits);
            return Task.FromResult(new AsyncJobDescriptor(
                $"00000000-0000-0000-0000-{n:D12}", tenantId.Value, "S-1-5-21-1", request.Query, "json", AsyncJobState.Queued, DateTimeOffset.UtcNow));
        }

        public Task<AsyncJobDescriptor?> GetJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) =>
            Task.FromResult<AsyncJobDescriptor?>(null);

        public Task<Stream?> GetJobResultStreamAsync(
            string jobId,
            TenantId tenantId,
            ClaimsPrincipal user,
            IAccessDecisionPoint decisionPoint,
            ITableMetadataRepository metadataRepository,
            TrinoSqlEngine.ISqlEngine? sqlEngine = null,
            CancellationToken ct = default) => Task.FromResult<Stream?>(null);

        public Task<IReadOnlyList<AsyncJobDescriptor>> ListOwnJobsAsync(TenantId tenantId, string userSid, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AsyncJobDescriptor>>([]);

        public Task<bool> CancelJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) => Task.FromResult(false);

        public Task PurgeExpiredJobsAsync(TimeSpan retentionPeriod, CancellationToken ct = default) => Task.CompletedTask;
    }

    private static DefaultHttpContext Ctx(IIdempotencyStore store, string key, string sid = "S-1-5-21-1")
    {
        var services = new ServiceCollection().AddLogging().AddGatewayHttpJson().AddSingleton(store).BuildServiceProvider();
        var ctx = new DefaultHttpContext { RequestServices = services };
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.Path = "/api/v1/jobs/query";
        ctx.Request.Headers[IdempotentResponses.HeaderName] = key;
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"query\":\"SELECT 1\"}"));
        ctx.Response.Body = new MemoryStream();
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid), new Claim("tenant_id", "tenant_a")], "Bearer"));
        ctx.Items[SecurityPrincipalContext.ItemKey] = new SecurityPrincipalContext
        {
            UserSid = new Sid(sid),
            TenantId = new TenantId("tenant_a"),
            GroupSids = new HashSet<Sid>(),
            TenantRoles = new HashSet<string>(),
            ClusterRoles = new HashSet<string>(),
            AuthenticationScheme = "Bearer",
            GroupResolutionStatus = GroupResolutionStatus.Complete
        };
        return ctx;
    }

    private static async Task<IResult> SubmitAsync(HttpContext ctx, CountingJobManager manager)
    {
        var result = await new IdempotencyKeyEndpointFilter().InvokeAsync(
            new DefaultEndpointFilterInvocationContext(ctx),
            async invocation => await AsyncJobEndpoints.SubmitJobHandler(new AsyncQueryJobRequest("SELECT 1"), manager, invocation.HttpContext, CancellationToken.None));
        return (IResult)result!;
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RetriedJobSubmit_WithTheSameKey_ReplaysTheFirstJobAndSubmitsOnce()
    {
        var store = new InMemoryIdempotencyStore();
        var manager = new CountingJobManager();

        var firstCtx = Ctx(store, "submit-1");
        await (await SubmitAsync(firstCtx, manager)).ExecuteAsync(firstCtx);
        var retryCtx = Ctx(store, "submit-1");
        await (await SubmitAsync(retryCtx, manager)).ExecuteAsync(retryCtx);
        var otherCallerCtx = Ctx(store, "submit-1", sid: "S-1-5-21-2");
        await (await SubmitAsync(otherCallerCtx, manager)).ExecuteAsync(otherCallerCtx);

        manager.Submits.ShouldBe(2);
        retryCtx.Response.StatusCode.ShouldBe(StatusCodes.Status202Accepted);
        retryCtx.Response.Headers["Idempotent-Replayed"].ToString().ShouldBe("true");
        retryCtx.Response.Headers.Location.ToString().ShouldBe(firstCtx.Response.Headers.Location.ToString());
        Body(retryCtx).ShouldBe(Body(firstCtx));
        otherCallerCtx.Response.Headers.Location.ToString().ShouldNotBe(firstCtx.Response.Headers.Location.ToString());
    }

    private static string Body(HttpContext ctx)
    {
        ctx.Response.Body.Position = 0;
        return new StreamReader(ctx.Response.Body).ReadToEnd();
    }
}

namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Serialization;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;
using Xunit;

/// <summary>The one polling model of query jobs: 202 + Location + Retry-After on submit, Retry-After only while active, state-bound links.</summary>
public sealed class AsyncJobOperationShapeTests
{
    private sealed class SingleJobManager(AsyncJobDescriptor job) : IAsyncQueryJobManager
    {
        public AsyncJobDescriptor Job { get; set; } = job;

        public Task<AsyncJobDescriptor> SubmitJobAsync(
            AsyncQueryJobRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            Autheris.Domain.Options.DataSources.DataSourceTransportFlags ingress = Autheris.Domain.Options.DataSources.DataSourceTransportFlags.None,
            CancellationToken ct = default) => Task.FromResult(Job);

        public Task<AsyncJobDescriptor?> GetJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) =>
            Task.FromResult<AsyncJobDescriptor?>(jobId == Job.JobId ? Job : null);

        public Task<Stream?> GetJobResultStreamAsync(
            string jobId,
            TenantId tenantId,
            ClaimsPrincipal user,
            IAccessDecisionPoint decisionPoint,
            ITableMetadataRepository metadataRepository,
            TrinoSqlEngine.ISqlEngine? sqlEngine = null,
            CancellationToken ct = default) => Task.FromResult<Stream?>(null);

        public Task<IReadOnlyList<AsyncJobDescriptor>> ListOwnJobsAsync(TenantId tenantId, string userSid, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AsyncJobDescriptor>>([Job]);

        public Task<bool> CancelJobAsync(string jobId, TenantId tenantId, string userSid, CancellationToken ct = default) => Task.FromResult(false);

        public Task PurgeExpiredJobsAsync(TimeSpan retentionPeriod, CancellationToken ct = default) => Task.CompletedTask;
    }

    private static AsyncJobDescriptor Job(AsyncJobState state) => new(
        "11111111-2222-3333-4444-555555555555", "tenant-a", "S-1-USER", "SELECT 1", "json", state, DateTimeOffset.Parse("2026-12-01T10:00:00Z"),
        ErrorCode: "STEP_UP_REQUIRED", StepUpTicketId: "ticket-1");

    private static DefaultHttpContext NewContext()
    {
        var ctx = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().AddGatewayHttpJson().BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-USER"), new Claim("tenant_id", "tenant-a")], "Test"))
        };
        ctx.Response.Body = new MemoryStream();
        return ctx;
    }

    private static async Task<JsonElement> ExecuteAsync(IResult result, DefaultHttpContext ctx)
    {
        await result.ExecuteAsync(ctx);
        ctx.Response.Body.Position = 0;
        return JsonDocument.Parse(await new StreamReader(ctx.Response.Body).ReadToEndAsync()).RootElement.Clone();
    }

    [Fact]
    public async Task Submit_Returns202LocationRetryAfter()
    {
        var job = Job(AsyncJobState.Queued);
        var ctx = NewContext();

        var body = await ExecuteAsync(
            await AsyncJobEndpoints.SubmitJobHandler(new AsyncQueryJobRequest("SELECT 1"), new SingleJobManager(job), ctx, CancellationToken.None), ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status202Accepted);
        ctx.Response.Headers.Location.ToString().ShouldBe($"/api/v1/jobs/{job.JobId}");
        ctx.Response.Headers.RetryAfter.ToString().ShouldBe("2");
        body.GetProperty("id").GetString().ShouldBe(job.JobId);
        body.GetProperty("kind").GetString().ShouldBe("QUERY_JOB");
        body.GetProperty("state").GetString().ShouldBe("QUEUED");
        body.TryGetProperty("createdAt", out _).ShouldBeTrue();
        body.GetProperty("links").GetProperty("self").GetString().ShouldBe($"/api/v1/jobs/{job.JobId}");
    }

    [Theory]
    [InlineData(AsyncJobState.Queued, true)]
    [InlineData(AsyncJobState.Running, true)]
    [InlineData(AsyncJobState.Completed, false)]
    [InlineData(AsyncJobState.Failed, false)]
    [InlineData(AsyncJobState.Cancelled, false)]
    public async Task Running_HasRetryAfter_TerminalHasNot(AsyncJobState state, bool expectRetryAfter)
    {
        var job = Job(state);
        var ctx = NewContext();

        await ExecuteAsync(await AsyncJobEndpoints.GetJobStatusHandler(job.JobId, new SingleJobManager(job), ctx, CancellationToken.None), ctx);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        ctx.Response.Headers.ContainsKey("Retry-After").ShouldBe(expectRetryAfter);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(AsyncJobState.Queued)]
    [InlineData(AsyncJobState.Running)]
    [InlineData(AsyncJobState.Completed)]
    [InlineData(AsyncJobState.Failed)]
    [InlineData(AsyncJobState.Cancelled)]
    public async Task Links_ResultOnlyWhenCompleted_CancelOnlyWhileActive(AsyncJobState state)
    {
        var job = Job(state);
        var ctx = NewContext();

        var body = await ExecuteAsync(await AsyncJobEndpoints.GetJobStatusHandler(job.JobId, new SingleJobManager(job), ctx, CancellationToken.None), ctx);

        var links = body.GetProperty("links");
        HasLink(links, "result").ShouldBe(state == AsyncJobState.Completed);
        HasLink(links, "cancel").ShouldBe(state is AsyncJobState.Queued or AsyncJobState.Running);
        if (state == AsyncJobState.Completed)
        {
            links.GetProperty("result").GetString().ShouldBe($"/api/v1/jobs/{job.JobId}/result");
        }

        // The error code and step-up ticket are shown for the owner's failed job only.
        HasValue(body, "ticketId").ShouldBe(state == AsyncJobState.Failed);
        HasValue(body, "errorCode").ShouldBe(state == AsyncJobState.Failed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnknownAndMalformedIds_AnswerTheSameProblem()
    {
        var manager = new SingleJobManager(Job(AsyncJobState.Running));
        var unknownCtx = NewContext();
        var malformedCtx = NewContext();

        var unknown = await ExecuteAsync(await AsyncJobEndpoints.GetJobStatusHandler("00000000-0000-0000-0000-000000000000", manager, unknownCtx, CancellationToken.None), unknownCtx);
        var malformed = await ExecuteAsync(await AsyncJobEndpoints.GetJobStatusHandler("a/../b", manager, malformedCtx, CancellationToken.None), malformedCtx);

        unknownCtx.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
        malformedCtx.Response.StatusCode.ShouldBe(StatusCodes.Status404NotFound);
        unknown.GetProperty("code").GetString().ShouldBe("RESOURCE_NOT_FOUND");
        malformed.GetProperty("code").GetString().ShouldBe("RESOURCE_NOT_FOUND");
        malformed.GetProperty("detail").GetString().ShouldBe(unknown.GetProperty("detail").GetString());
        unknownCtx.Response.Headers.ContainsKey("Retry-After").ShouldBeFalse();
    }

    private static bool HasLink(JsonElement links, string name) =>
        links.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String;

    private static bool HasValue(JsonElement body, string name) =>
        body.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null;
}

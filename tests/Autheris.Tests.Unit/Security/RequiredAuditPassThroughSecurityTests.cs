namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipelines;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class RequiredAuditPassThroughSecurityTests
{
    [Fact]
    public async Task LargeResponseOver16MiB_WhenAuditStoreUnavailable_Returns503WithZeroBytesDelivered()
    {
        var auditWriter = new FailingRequiredAuditWriter();
        var totalSize = 17 * 1024 * 1024;
        var chunk = new byte[1024 * 1024];

        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json";
                var remaining = totalSize;
                while (remaining > 0)
                {
                    var count = Math.Min(remaining, chunk.Length);
                    await ctx.Response.Body.WriteAsync(chunk.AsMemory(0, count));
                    remaining -= count;
                }
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        var context = CreateContext(AuditLevel.Full, out var auditContext, out var innerBody);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        auditWriter.RequiredCalls.ShouldBe(1);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
        innerBody.Length.ShouldBe(0);
    }

    [Fact]
    public async Task LargeResponseOver16MiB_ViaPipeWriter_WhenAuditStoreUnavailable_Returns503WithZeroBytesDelivered()
    {
        var auditWriter = new FailingRequiredAuditWriter();
        var totalSize = 17 * 1024 * 1024;
        var chunk = new byte[1024 * 1024];

        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json";
                var remaining = totalSize;
                while (remaining > 0)
                {
                    var count = Math.Min(remaining, chunk.Length);
                    await ctx.Response.BodyWriter.WriteAsync(chunk.AsMemory(0, count));
                    remaining -= count;
                }
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        var context = CreateContext(AuditLevel.Summarized, out var auditContext, out var innerBody);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        auditWriter.RequiredCalls.ShouldBe(1);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        innerBody.Length.ShouldBe(0);
    }

    [Theory]
    [InlineData("text/event-stream")]
    [InlineData("application/x-ndjson")]
    [InlineData("multipart/mixed; boundary=test")]
    public async Task StreamingContentType_WhenAuditStoreUnavailable_Returns503WithZeroBytesDelivered(string contentType)
    {
        var auditWriter = new FailingRequiredAuditWriter();

        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = contentType;
                await ctx.Response.WriteAsync("data: secret-stream-chunk\n\n");
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        var context = CreateContext(AuditLevel.Full, out var auditContext, out var innerBody);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        auditWriter.RequiredCalls.ShouldBe(1);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
        innerBody.Length.ShouldBe(0);
    }

    [Fact]
    public async Task LargeResponseOver16MiB_WhenAuditStoreAvailable_RecordsPendingIntentBeforeFirstByteFlushes()
    {
        var context = CreateContext(AuditLevel.Full, out var auditContext, out var innerBody);
        var auditWriter = new RecordingSnapshotAuditWriter(() => innerBody.Length);
        var totalSize = 17 * 1024 * 1024;
        var chunk = new byte[1024 * 1024];

        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/octet-stream";
                var remaining = totalSize;
                while (remaining > 0)
                {
                    var count = Math.Min(remaining, chunk.Length);
                    await ctx.Response.Body.WriteAsync(chunk.AsMemory(0, count));
                    remaining -= count;
                }
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        innerBody.Length.ShouldBe(totalSize);
        auditWriter.Records.Count.ShouldBe(2);
        auditWriter.Records[0].Entry.Decision.ShouldBe(AuditDecisions.Pending);
        auditWriter.Records[0].InnerBodyLengthAtWrite.ShouldBe(0);
        auditWriter.Records[0].Entry.DetailsJson.ShouldContain("BufferLimitExceeded");
        auditWriter.Records[0].Entry.DetailsJson.ShouldContain("\"intent\":true");

        auditWriter.Records[1].Entry.Decision.ShouldBe(AuditDecisions.Allow);
        auditWriter.Records[1].InnerBodyLengthAtWrite.ShouldBe(totalSize);
    }

    [Theory]
    [InlineData("text/event-stream")]
    [InlineData("application/x-ndjson")]
    public async Task StreamingContentType_WhenAuditStoreAvailable_RecordsPendingIntentBeforeFirstByteFlushes(string contentType)
    {
        var context = CreateContext(AuditLevel.Full, out var auditContext, out var innerBody);
        var auditWriter = new RecordingSnapshotAuditWriter(() => innerBody.Length);
        const string payload = "data: {\"ok\":true}\n\n";

        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = contentType;
                await ctx.Response.WriteAsync(payload);
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        Encoding.UTF8.GetString(innerBody.ToArray()).ShouldBe(payload);
        auditWriter.Records.Count.ShouldBe(2);
        auditWriter.Records[0].Entry.Decision.ShouldBe(AuditDecisions.Pending);
        auditWriter.Records[0].InnerBodyLengthAtWrite.ShouldBe(0);
        auditWriter.Records[0].Entry.DetailsJson.ShouldContain("StreamingContentType");
        auditWriter.Records[1].Entry.Decision.ShouldBe(AuditDecisions.Allow);
    }

    [Fact]
    public async Task GlobalBufferBudgetExhausted_RecordsIntentBeforePassThrough_AndFailsClosedWhenAuditStoreUnavailable()
    {
        var budget = new AuditBufferBudget(1024);
        var firstBuffered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var firstContext = CreateContext(AuditLevel.Full, out var firstAuditContext, out var firstInnerBody);
        var firstAuditWriter = new RecordingSnapshotAuditWriter(() => firstInnerBody.Length);
        var firstMiddleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                await ctx.Response.Body.WriteAsync(new byte[900]);
                firstBuffered.TrySetResult();
                await releaseFirst.Task;
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance,
            authFailureAggregator: null,
            bufferBudget: budget,
            maxAuditResponseBufferBytes: 4096);

        var firstTask = firstMiddleware.InvokeAsync(firstContext, firstAuditWriter, firstAuditContext);
        await firstBuffered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        budget.UsedBytes.ShouldBe(900);

        // Concurrent request exceeds remaining global budget (1024 - 900 < 512): fails closed with 503 when audit fails.
        var secondFailingContext = CreateContext(AuditLevel.Full, out var secondFailingAuditContext, out var secondFailingBody);
        var failingWriter = new FailingRequiredAuditWriter();
        var secondFailingMiddleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                await ctx.Response.Body.WriteAsync(new byte[512]);
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance,
            authFailureAggregator: null,
            bufferBudget: budget,
            maxAuditResponseBufferBytes: 4096);

        await secondFailingMiddleware.InvokeAsync(secondFailingContext, failingWriter, secondFailingAuditContext);
        secondFailingContext.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        secondFailingBody.Length.ShouldBe(0);
        failingWriter.RequiredCalls.ShouldBe(1);

        // With a working audit writer, concurrent request exceeding global budget records intent before pass-through flush.
        var thirdContext = CreateContext(AuditLevel.Full, out var thirdAuditContext, out var thirdBody);
        var thirdWriter = new RecordingSnapshotAuditWriter(() => thirdBody.Length);
        var thirdMiddleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                await ctx.Response.Body.WriteAsync(new byte[512]);
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance,
            authFailureAggregator: null,
            bufferBudget: budget,
            maxAuditResponseBufferBytes: 4096);

        await thirdMiddleware.InvokeAsync(thirdContext, thirdWriter, thirdAuditContext);
        thirdBody.Length.ShouldBe(512);
        thirdWriter.Records.Count.ShouldBe(2);
        thirdWriter.Records[0].Entry.Decision.ShouldBe(AuditDecisions.Pending);
        thirdWriter.Records[0].InnerBodyLengthAtWrite.ShouldBe(0);
        thirdWriter.Records[0].Entry.DetailsJson.ShouldContain("GlobalBufferBudgetExceeded");
        thirdWriter.Records[1].Entry.Decision.ShouldBe(AuditDecisions.Allow);

        releaseFirst.SetResult();
        await firstTask.WaitAsync(TimeSpan.FromSeconds(30));
        firstInnerBody.Length.ShouldBe(900);
        budget.UsedBytes.ShouldBe(0);
    }

    private static DefaultHttpContext CreateContext(AuditLevel level, out AuditContext auditContext, out MemoryStream innerBody)
    {
        innerBody = new MemoryStream();
        auditContext = new AuditContext();
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().BuildServiceProvider()
        };
        context.Request.Method = HttpMethods.Post;
        context.Request.Path = "/api/v1/usage/reports";
        context.Response.Body = innerBody;
        context.User = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim("sid", "S-1-5-21-ANALYST"),
            new Claim("tid", "tenant-alpha")
        ], "TestAuth"));
        context.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new AuditPolicy(level, AuditEventTypes.TableQuery)),
            "required-audit-route"));
        return context;
    }

    private sealed class FailingRequiredAuditWriter : IAuditWriter
    {
        public int RequiredCalls { get; private set; }

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            RequiredCalls++;
            throw new AuditUnavailableException("WORM store offline", new InvalidOperationException("simulated outage"));
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private sealed class RecordingSnapshotAuditWriter(Func<long> observeBodyLength) : IAuditWriter
    {
        public List<(AuditLogEntry Entry, long InnerBodyLengthAtWrite)> Records { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Records.Add((entry, observeBodyLength()));
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Records.Add((entry, observeBodyLength()));
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }
}

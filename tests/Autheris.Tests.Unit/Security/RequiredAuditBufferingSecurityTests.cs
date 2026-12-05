namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Domain.Audit;
using Autheris.Domain.Diagnostics;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class RequiredAuditBufferingSecurityTests
{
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

    private sealed class ObservingRequiredAuditWriter(Action onRecordRequired) : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            onRecordRequired();
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => RecordRequiredAsync(entry, ct);
    }

    private static Endpoint RequiredAuditEndpoint(AuditLevel level = AuditLevel.Full) =>
        new(
            _ => Task.CompletedTask,
            new EndpointMetadataCollection(new AuditPolicy(level, AuditEventTypes.TableQuery)),
            "required-audit-route");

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
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.User = new ClaimsPrincipal(new ClaimsIdentity([
            new Claim("sid", "S-1-5-21-ANALYST"),
            new Claim("tid", "tenant-alpha")
        ], "TestAuth"));
        context.SetEndpoint(RequiredAuditEndpoint(level));
        return context;
    }

    [Theory]
    [InlineData(AuditLevel.Full)]
    [InlineData(AuditLevel.Summarized)]
    public async Task RequiredAuditRoute_WhenAuditStoreUnavailable_Returns503WithZeroResponseBody(AuditLevel level)
    {
        var auditWriter = new FailingRequiredAuditWriter();
        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync("""{"confidential":"rows-that-must-not-leak"}""");
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        var context = CreateContext(level, out var auditContext, out var innerBody);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        auditWriter.RequiredCalls.ShouldBe(1);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
        context.Response.Headers["X-Content-Type-Options"].ToString().ShouldBe("nosniff");
        innerBody.Length.ShouldBe(0);
    }

    [Fact]
    public async Task RequiredAuditRoute_WhenWritingViaPipeWriter_AuditUnavailableReturns503WithZeroResponseBody()
    {
        var auditWriter = new FailingRequiredAuditWriter();
        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                await ctx.Response.WriteAsJsonAsync(new { secret = "pipe-writer-payload" });
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        var context = CreateContext(AuditLevel.Summarized, out var auditContext, out var innerBody);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        auditWriter.RequiredCalls.ShouldBe(1);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        innerBody.Length.ShouldBe(0);
    }

    [Fact]
    public async Task RequiredAuditRoute_WhenAuditSucceeds_AuditRunsBeforeBytesReachUnderlyingStream()
    {
        long? streamLengthDuringAudit = null;
        var context = CreateContext(AuditLevel.Full, out var auditContext, out var innerBody);

        var auditWriter = new ObservingRequiredAuditWriter(() =>
        {
            streamLengthDuringAudit = innerBody.Length;
        });

        const string payload = """{"ok":true,"count":42}""";
        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
                ctx.Response.ContentType = "application/json";
                await ctx.Response.WriteAsync(payload);
            },
            Options.Create(new GatewayOptions()),
            NullLogger<AccessAuditMiddleware>.Instance);

        await middleware.InvokeAsync(context, auditWriter, auditContext);

        streamLengthDuringAudit.ShouldBe(0);
        auditWriter.Entries.Count.ShouldBe(1);
        Encoding.UTF8.GetString(innerBody.ToArray()).ShouldBe(payload);
    }

    [Fact]
    public async Task RequiredAuditRoute_WhenPayloadExceedsBufferCap_FallsBackToPassThroughAndRecordsMetric()
    {
        long observedAlreadyStartedMetric = 0;
        using var meterListener = new MeterListener();
        meterListener.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter == GatewayDiagnostics.Meter &&
                instrument.Name == "autheris_audit_response_already_started_total")
            {
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meterListener.SetMeasurementEventCallback<long>((_, measurement, _, _) =>
        {
            Interlocked.Add(ref observedAlreadyStartedMetric, measurement);
        });
        meterListener.Start();

        var context = CreateContext(AuditLevel.Full, out var auditContext, out var innerBody);
        long? lengthDuringFirstAudit = null;
        var auditWriter = new ObservingRequiredAuditWriter(() =>
        {
            lengthDuringFirstAudit ??= innerBody.Length;
        });
        var totalSize = (16 * 1024 * 1024) + 1024;
        var chunk = new byte[1024 * 1024];

        var middleware = new AccessAuditMiddleware(
            async ctx =>
            {
                ctx.Response.StatusCode = StatusCodes.Status200OK;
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
        lengthDuringFirstAudit.ShouldBe(0);
        auditWriter.Entries.Count.ShouldBe(2);
        auditWriter.Entries[0].Decision.ShouldBe(AuditDecisions.Pending);
        auditWriter.Entries[1].Decision.ShouldBe(AuditDecisions.Allow);
        observedAlreadyStartedMetric.ShouldBeGreaterThanOrEqualTo(1);
    }
}

namespace Autheris.Tests.Unit.Jobs;

using System;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.State;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class AsyncQueryJobManagerHardeningTests : IDisposable
{
    private readonly string _scratchRoot;
    private readonly IHostEnvironment _environment;
    private readonly IAuditLogRepository _auditRepo;

    public AsyncQueryJobManagerHardeningTests()
    {
        _scratchRoot = Path.Combine(Path.GetTempPath(), "autheris-job-hardening-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_scratchRoot);
        _environment = Substitute.For<IHostEnvironment>();
        _environment.ContentRootPath.Returns(_scratchRoot);
        _auditRepo = Substitute.For<IAuditLogRepository>();
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_scratchRoot))
            {
                Directory.Delete(_scratchRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
    }

    private static ClaimsPrincipal CreateUser(string sid = "S-1-5-21-ALICE") =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid), new Claim("sub", sid)], "TestAuth"));

    [Fact]
    public async Task CancelJobAsync_UsesInjectedTimeProvider_ForCompletedAtTimestamp()
    {
        var start = new DateTimeOffset(2030, 1, 15, 10, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var manager = new AsyncQueryJobManager(
            _auditRepo,
            NullLogger<AsyncQueryJobManager>.Instance,
            _environment,
            timeProvider: clock);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", "json"), CreateUser());
        clock.Advance(TimeSpan.FromMinutes(3));

        var cancelled = await manager.CancelJobAsync(job.JobId, "S-1-5-21-ALICE");
        cancelled.ShouldBeTrue();

        var fetched = await manager.GetJobAsync(job.JobId, "S-1-5-21-ALICE");
        fetched.ShouldNotBeNull();
        fetched.State.ShouldBe(AsyncJobState.Cancelled);
        fetched.CompletedAt.ShouldBe(start.AddMinutes(3));
    }

    [Fact]
    public async Task PurgeExpiredJobsAsync_UsesInjectedTimeProvider()
    {
        var start = new DateTimeOffset(2030, 1, 15, 10, 0, 0, TimeSpan.Zero);
        var clock = new FakeTimeProvider(start);
        var manager = new AsyncQueryJobManager(
            _auditRepo,
            NullLogger<AsyncQueryJobManager>.Instance,
            _environment,
            timeProvider: clock);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", "json"), CreateUser());
        await manager.TryTransitionAsync(job with { State = AsyncJobState.Completed, CompletedAt = start }, CancellationToken.None);

        clock.Advance(TimeSpan.FromHours(2));
        await manager.PurgeExpiredJobsAsync(TimeSpan.FromHours(1));

        (await manager.GetJobAsync(job.JobId, "S-1-5-21-ALICE")).ShouldBeNull();
    }

    [Fact]
    public async Task CancelJobAsync_DoesNotDisposeCts_WhileWorkerMayReadToken()
    {
        var manager = new AsyncQueryJobManager(
            _auditRepo,
            NullLogger<AsyncQueryJobManager>.Instance,
            _environment);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", "json"), CreateUser());
        var dequeued = await manager.Reader.ReadAsync();

        var cancelled = await manager.CancelJobAsync(job.JobId, "S-1-5-21-ALICE");
        cancelled.ShouldBeTrue();

        // Worker reads Item.Cts.Token and links against it after cancellation occurs concurrently.
        Should.NotThrow(() =>
        {
            var token = dequeued.Cts.Token;
            token.IsCancellationRequested.ShouldBeTrue();
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(token);
        });

        dequeued.Cts.Dispose();
    }

    [Fact]
    public async Task CancelJobAsync_ClearsResultFileAndBytes_BeforePersistingClusterRecord()
    {
        var cluster = new CapturingClusterStateProvider();
        var topology = Substitute.For<IClusterStateTopology>();
        topology.IsClusterWide.Returns(true);

        var manager = new AsyncQueryJobManager(
            _auditRepo,
            NullLogger<AsyncQueryJobManager>.Instance,
            _environment,
            clusterState: cluster,
            topology: topology);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1", "json"), CreateUser());
        var resultFile = Path.Combine(manager.ScratchDirectory, $"{job.JobId}.json");
        await File.WriteAllTextAsync(resultFile, "[]");

        // Seed running state that already references a scratch file before cancel wins.
        await manager.TryTransitionAsync(
            job with { State = AsyncJobState.Running, ResultFilePath = resultFile, BytesProduced = 2 },
            CancellationToken.None);
        cluster.WrittenRecords.Clear();

        var cancelled = await manager.CancelJobAsync(job.JobId, "S-1-5-21-ALICE");
        cancelled.ShouldBeTrue();

        File.Exists(resultFile).ShouldBeFalse();
        cluster.WrittenRecords.Count.ShouldBeGreaterThan(0);
        var lastRecord = cluster.WrittenRecords[^1];
        lastRecord.State.ShouldBe(AsyncJobState.Cancelled);
        lastRecord.ResultFileName.ShouldBeNull();
        lastRecord.BytesProduced.ShouldBeNull();
    }

    private sealed class CapturingClusterStateProvider : InMemoryClusterStateProvider, IDistributedClusterStateProvider
    {
        public System.Collections.Generic.List<AsyncJobClusterRecord> WrittenRecords { get; } = [];

        public new ValueTask SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default)
        {
            if (value is AsyncJobClusterRecord record)
            {
                WrittenRecords.Add(record);
            }

            return base.SetAsync(key, value, ttl, ct);
        }
    }
}

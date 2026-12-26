using Autheris.Tests.Common;
namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Runtime.Jobs.Interfaces;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class AsyncQueryJobManagerTests : IDisposable
{
    private readonly string _testScratchDir;
    private readonly IHostEnvironment _environment;
    private readonly IAuditLogRepository _auditLogRepo;

    public AsyncQueryJobManagerTests()
    {
        _testScratchDir = Path.Combine(Path.GetTempPath(), "autheris-test-scratch-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_testScratchDir);

        _environment = Substitute.For<IHostEnvironment>();
        _environment.ContentRootPath.Returns(_testScratchDir);

        _auditLogRepo = Substitute.For<IAuditLogRepository>();
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_testScratchDir))
            {
                Directory.Delete(_testScratchDir, recursive: true);
            }
        }
        catch { }
    }

    private static ClaimsPrincipal CreateUser(string userSid)
    {
        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, userSid),
            new Claim("sub", userSid)
        };
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    [Fact]
    public async Task SubmitJob_EnqueuesSuccessfully_AndIsRetrievable()
    {
        // Arrange
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var user = CreateUser("alice");
        var request = new AsyncQueryJobRequest("SELECT * FROM sales.orders", Format: "json");

        // Act
        var descriptor = await manager.SubmitJobAsync(request, user);

        // Assert
        descriptor.ShouldNotBeNull();
        descriptor.JobId.ShouldNotBeNullOrWhiteSpace();
        descriptor.SubmittedByUserId.ShouldBe("alice");
        descriptor.Query.ShouldBe("SELECT * FROM sales.orders");
        descriptor.Format.ShouldBe("json");
        descriptor.State.ShouldBe(AsyncJobState.Queued);

        var retrieved = await manager.GetJobAsync(descriptor.JobId, "alice");
        retrieved.ShouldNotBeNull();
        retrieved.JobId.ShouldBe(descriptor.JobId);
    }

    [Fact]
    public async Task GetJob_ZeroIdor_DifferentUser_ReturnsNull()
    {
        // Arrange
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var user = CreateUser("alice");
        var request = new AsyncQueryJobRequest("SELECT 1");
        var descriptor = await manager.SubmitJobAsync(request, user);

        // Act & Assert: a different user gets null (404)
        var crossUser = await manager.GetJobAsync(descriptor.JobId, "mallory");
        crossUser.ShouldBeNull();
    }

    [Fact]
    public async Task GetJob_PathTraversalJobId_ThrowsArgumentException()
    {
        // Arrange
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);

        // Act & Assert
        await Should.ThrowAsync<ArgumentException>(() =>
            manager.GetJobAsync("../../etc/passwd", "alice"));

        await Should.ThrowAsync<ArgumentException>(() =>
            manager.GetJobAsync("job/sub", "alice"));

        await Should.ThrowAsync<ArgumentException>(() =>
            manager.GetJobAsync("job\\sub", "alice"));
    }

    [Fact]
    public async Task CancelJob_AbortsRunningExecution_AndUpdatesState()
    {
        // Arrange
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var user = CreateUser("alice");
        var request = new AsyncQueryJobRequest("SELECT * FROM huge_table");
        var descriptor = await manager.SubmitJobAsync(request, user);

        // Act
        var cancelled = await manager.CancelJobAsync(descriptor.JobId, "alice");

        // Assert
        cancelled.ShouldBeTrue();
        var updated = await manager.GetJobAsync(descriptor.JobId, "alice");
        updated.ShouldNotBeNull();
        updated.State.ShouldBe(AsyncJobState.Cancelled);
        updated.ErrorMessage.ShouldNotBeNull();
        updated.ErrorMessage.ShouldContain("cancelled");

        // Calling cancel again on cancelled job returns false
        var repeatCancel = await manager.CancelJobAsync(descriptor.JobId, "alice");
        repeatCancel.ShouldBeFalse();
    }

    [Fact]
    public async Task PurgeExpiredJobs_RemovesTerminalOldJobs()
    {
        // Arrange
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var user = CreateUser("alice");
        var request = new AsyncQueryJobRequest("SELECT 1");
        var descriptor = await manager.SubmitJobAsync(request, user);

        // Simulate completed job 3 hours ago
        var oldCompleted = descriptor with
        {
            State = AsyncJobState.Completed,
            CompletedAt = DateTimeOffset.UtcNow.AddHours(-3)
        };
        manager.UpdateJob(oldCompleted);

        // Act: purge jobs older than 2 hours
        await manager.PurgeExpiredJobsAsync(TimeSpan.FromHours(2));

        // Assert
        var purged = await manager.GetJobAsync(descriptor.JobId, "alice");
        purged.ShouldBeNull();
    }

    private async Task<AsyncJobDescriptor?> RunWorkerWithFailingSqlAsync(Exception failure)
    {
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var sqlService = Substitute.For<IGovernedSqlExecutionService>();
        sqlService.ExecuteGovernedQueryAsync(
            Arg.Any<GovernedSqlQueryRequest>(),
            Arg.Any<ClaimsPrincipal>(),
            Arg.Any<Func<System.Data.Common.DbDataReader, Autheris.Application.Sql.GovernedResultInfo, CancellationToken, Task>>(),
            Arg.Any<CancellationToken>())
            .Returns(Task.FromException(failure));
        var services = new ServiceCollection();
        services.AddScoped(_ => sqlService);
        var scopeFactory = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
        var worker = new AsyncQueryJobBackgroundWorker(manager, manager, scopeFactory, _auditLogRepo, logger: NullLogger<AsyncQueryJobBackgroundWorker>.Instance);
        var descriptor = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELEC 1", Format: "json"), CreateUser("alice"));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await worker.StartAsync(cts.Token);
        AsyncJobDescriptor? job = null;
        await WaitHelper.WaitUntil(async () =>
        {
            job = await manager.GetJobAsync(descriptor.JobId, "alice");
            return job is { State: AsyncJobState.Failed or AsyncJobState.Cancelled or AsyncJobState.Completed };
        }, TimeSpan.FromSeconds(10), pollInterval: TimeSpan.FromMilliseconds(50));

        await worker.StopAsync(CancellationToken.None);
        return job;
    }

    [Fact]
    public async Task BackgroundWorker_StatementThatDoesNotParse_IsFailedWithTheSyntaxMessage_NotCancelled()
    {
        var job = await RunWorkerWithFailingSqlAsync(new Antlr4.Runtime.Misc.ParseCanceledException("line 1:0: mismatched input"));

        job.ShouldNotBeNull();
        job.State.ShouldBe(AsyncJobState.Failed);
        job.ErrorMessage.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.SyntaxError));
    }

    [Fact]
    public async Task BackgroundWorker_ParserTimeout_IsFailedWithTheLimitMessage_NotCancelled()
    {
        var job = await RunWorkerWithFailingSqlAsync(new Antlr4.Runtime.Misc.ParseCanceledException("budget", new TimeoutException()));

        job.ShouldNotBeNull();
        job.State.ShouldBe(AsyncJobState.Failed);
        job.ErrorMessage.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.FixedMessage(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded));
    }

    [Fact]
    public async Task BackgroundWorker_PlainCancellation_StaysCancelled()
    {
        var job = await RunWorkerWithFailingSqlAsync(new OperationCanceledException());

        job.ShouldNotBeNull();
        job.State.ShouldBe(AsyncJobState.Cancelled);
    }

    [Fact]
    public async Task BackgroundWorker_ExecutesGovernedSql_AndProducesResultFileWithDdm()
    {
        // Arrange
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var user = CreateUser("alice");

        var sqlService = Substitute.For<IGovernedSqlExecutionService>();
        sqlService.ExecuteGovernedQueryAsync(
            Arg.Any<GovernedSqlQueryRequest>(),
            Arg.Any<ClaimsPrincipal>(),
            Arg.Any<Func<System.Data.Common.DbDataReader, Autheris.Application.Sql.GovernedResultInfo, CancellationToken, Task>>(),
            Arg.Any<CancellationToken>())
            .Returns(async call =>
            {
                var writer = call.ArgAt<Func<System.Data.Common.DbDataReader, Autheris.Application.Sql.GovernedResultInfo, CancellationToken, Task>>(2);
                var ct = call.ArgAt<CancellationToken>(3);
                await using var reader = new Autheris.Tests.Common.Fakes.StubDbDataReader(["id", "email"], [[1, "a***@example.com"]]);
                await writer(
                    reader,
                    new Autheris.Application.Sql.GovernedResultInfo(
                        [new Autheris.Application.Sql.SqlResultColumn("id", typeof(int)), new Autheris.Application.Sql.SqlResultColumn("email", typeof(string))],
                        System.Collections.Immutable.ImmutableArray<bool>.Empty),
                    ct);
            });

        var services = new ServiceCollection();
        services.AddScoped(_ => sqlService);
        var serviceProvider = services.BuildServiceProvider();
        var scopeFactory = serviceProvider.GetRequiredService<IServiceScopeFactory>();

        var worker = new AsyncQueryJobBackgroundWorker(
            manager,
            manager,
            scopeFactory,
            _auditLogRepo,
            logger: NullLogger<AsyncQueryJobBackgroundWorker>.Instance);

        var request = new AsyncQueryJobRequest("SELECT id, email FROM users", Format: "json");
        var descriptor = await manager.SubmitJobAsync(request, user);

        // Act: run worker loop in background
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var workerTask = worker.StartAsync(cts.Token);

        // Wait until job is completed
        AsyncJobDescriptor? completedJob = null;
        await WaitHelper.WaitUntil(async () =>
        {
            var job = await manager.GetJobAsync(descriptor.JobId, "alice");
            if (job?.State != AsyncJobState.Completed)
            {
                return false;
            }

            completedJob = job;
            return true;
        }, TimeSpan.FromSeconds(10), pollInterval: TimeSpan.FromMilliseconds(50));

        await worker.StopAsync(CancellationToken.None);

        // Assert
        completedJob.ShouldNotBeNull();
        completedJob.State.ShouldBe(AsyncJobState.Completed);
        completedJob.RowsProduced.ShouldBe(1);
        completedJob.BytesProduced.ShouldNotBeNull();
        completedJob.BytesProduced.Value.ShouldBeGreaterThan(0);
        completedJob.ResultFilePath.ShouldNotBeNull();

        // Download result stream
        using var stream = await manager.GetJobResultStreamAsync(descriptor.JobId, "alice");
        stream.ShouldNotBeNull();
        using var reader = new StreamReader(stream);
        var content = await reader.ReadToEndAsync();
        content.ShouldContain("a***@example.com");
    }

    [Fact]
    public async Task GetJob_ForeignOwner_RecordsDenyAuditWithoutLeakingOwner()
    {
        var recorded = new List<AuditLogEntry>();
        _auditLogRepo.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(recorded.Add), Arg.Any<CancellationToken>()).Returns(Task.CompletedTask);
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var descriptor = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), CreateUser("alice"));
        recorded.Clear();

        var result = await manager.GetJobAsync(descriptor.JobId, "mallory");

        result.ShouldBeNull();
        var deny = recorded.ShouldHaveSingleItem();
        deny.Decision.ShouldBe("DENY");
        deny.EventType.ShouldBe("ASYNC_JOB_ACCESS_DENIED");
        deny.TargetTable.ShouldBe($"job:{descriptor.JobId}");
        deny.ActorSid.Value.ShouldBe("mallory");
        deny.DetailsJson.ShouldNotContain("alice");
    }

    [Fact]
    public async Task GetJobResultStream_WhenAllowAuditFails_ThrowsAndReturnsNoStream()
    {
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var descriptor = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), CreateUser("alice"));
        var resultFile = Path.Combine(manager.ScratchDirectory, descriptor.JobId + ".json");
        await File.WriteAllTextAsync(resultFile, "[]");
        manager.UpdateJob(descriptor with { State = AsyncJobState.Completed, ResultFilePath = resultFile });

        _auditLogRepo.RecordAuditEventAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException(new InvalidOperationException("audit store down")));

        await Should.ThrowAsync<InvalidOperationException>(() =>
            manager.GetJobResultStreamAsync(descriptor.JobId, "alice"));
    }

    private static ClaimsPrincipal CreateUserWithSidClaims(string primarySid, string sub) =>
        new(new ClaimsIdentity(new[]
        {
            new Claim(ClaimTypes.PrimarySid, primarySid),
            new Claim("sub", sub)
        }, "TestAuth"));

    [Fact]
    public async Task SubmitJob_OwnerWithPrimarySid_IsAccessibleWithCanonicalOwnerResolution()
    {
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var owner = CreateUserWithSidClaims("S-1-5-21-ALICE", "sub-alice");

        var descriptor = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), owner);

        // The endpoints resolve the caller with AsyncJobOwner.Resolve for status/result/cancel.
        descriptor.SubmittedByUserId.ShouldBe("S-1-5-21-ALICE");
        var ownerKey = AsyncJobOwner.Resolve(owner)!;
        (await manager.GetJobAsync(descriptor.JobId, ownerKey)).ShouldNotBeNull();
        (await manager.CancelJobAsync(descriptor.JobId, ownerKey)).ShouldBeTrue();
    }

    [Fact]
    public async Task SubmitJob_DifferentPrincipalSharingOnlySub_CannotAccessJob()
    {
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var owner = CreateUserWithSidClaims("S-1-5-21-ALICE", "shared-sub");
        var other = CreateUserWithSidClaims("S-1-5-21-MALLORY", "shared-sub");

        var descriptor = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), owner);

        (await manager.GetJobAsync(descriptor.JobId, AsyncJobOwner.Resolve(other)!)).ShouldBeNull();
        (await manager.CancelJobAsync(descriptor.JobId, AsyncJobOwner.Resolve(other)!)).ShouldBeFalse();
    }

    [Fact]
    public async Task SubmitJob_PrincipalWithoutIdentity_IsRejected()
    {
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment);
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity(Array.Empty<Claim>(), "TestAuth"));

        var ex = await Should.ThrowAsync<Autheris.Domain.Exceptions.GatewaySecurityException>(() =>
            manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), anonymous));
        ex.ErrorCode.ShouldBe("ASYNC_JOB_OWNER_UNRESOLVABLE");
    }

    [Theory]
    [InlineData("=cmd|'/C calc'!A0", "'=cmd|'/C calc'!A0")]
    [InlineData("+1+2", "'+1+2")]
    [InlineData("-1+2", "'-1+2")]
    [InlineData("@SUM(A1:A10)", "'@SUM(A1:A10)")]
    [InlineData("\tmalicious", "'\tmalicious")]
    [InlineData("normal text", "normal text")]
    [InlineData("-5", "-5")]
    [InlineData("-12.34", "-12.34")]
    [InlineData("+42", "+42")]
    [InlineData("=HYPERLINK(\"http://evil.example\")", "\"'=HYPERLINK(\"\"http://evil.example\"\")\"")]
    public void EscapeCsv_NeutralizesFormulaInjection(string input, string expected)
    {
        var result = AsyncQueryJobBackgroundWorker.EscapeCsv(input);
        result.ShouldBe(expected);
    }

    [Fact]
    public async Task CancelDuringAStart_LeavesTheCancelledRecordInTheCluster()
    {
        var cluster = new Autheris.Tests.Common.Fakes.StubClusterStateProvider();
        var topology = new Autheris.Application.State.ClusterStateTopology(Autheris.Application.State.ClusterStateMode.External);
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment, clusterState: cluster, topology: topology);
        var owner = CreateUser("starter");
        var queued = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), owner);
        var running = queued with { State = AsyncJobState.Running, StartedAt = DateTimeOffset.UtcNow };
        var cancelled = queued with { State = AsyncJobState.Cancelled, CompletedAt = DateTimeOffset.UtcNow, ErrorMessage = "Job cancelled by user request." };
        var moved = false;
        cluster.OnBeforeSet = _ =>
        {
            if (!moved)
            {
                moved = true;
                manager.UpdateJob(cancelled);
            }

            return ValueTask.CompletedTask;
        };

        await manager.TryTransitionAsync(running, CancellationToken.None);

        var remote = new AsyncQueryJobManager(_auditLogRepo, environment: _environment, clusterState: cluster, topology: topology);
        var seen = await remote.GetJobAsync(queued.JobId, "starter");
        seen.ShouldNotBeNull();
        seen.State.ShouldBe(AsyncJobState.Cancelled);
    }

    [Fact]
    public async Task OpaqueOwnerIdsDifferingOnlyByCase_CannotReadOrCancelEachOthersJobs()
    {
        var cluster = new Autheris.Application.State.InMemoryClusterStateProvider();
        var topology = new Autheris.Application.State.ClusterStateTopology(Autheris.Application.State.ClusterStateMode.External);
        var manager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment, clusterState: cluster, topology: topology);
        var owner = CreateUser("opaque-Sub-AbC");

        var descriptor = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), owner);

        // Different case on an opaque subject ID must be rejected on local lookup, cancellation, and broadcast cancel signals.
        (await manager.GetJobAsync(descriptor.JobId, "opaque-sub-abc")).ShouldBeNull();
        (await manager.CancelJobAsync(descriptor.JobId, "opaque-sub-abc")).ShouldBeFalse();

        await manager.ApplyCancelSignalAsync(
            new AsyncJobCancelSignal(descriptor.JobId, "opaque-sub-abc"),
            CancellationToken.None);
        var stillQueued = await manager.GetJobAsync(descriptor.JobId, "opaque-Sub-AbC");
        stillQueued.ShouldNotBeNull();
        stillQueued.State.ShouldBe(AsyncJobState.Queued);

        // Cluster-backed record lookup from another replica also enforces Sid.Equals case-sensitivity on opaque IDs.
        var remoteManager = new AsyncQueryJobManager(_auditLogRepo, environment: _environment, clusterState: cluster, topology: topology);
        (await remoteManager.GetJobAsync(descriptor.JobId, "opaque-sub-abc")).ShouldBeNull();
        (await remoteManager.GetJobAsync(descriptor.JobId, "opaque-Sub-AbC")).ShouldNotBeNull();

        // Canonical Windows SIDs still compare case-insensitively per Sid.Equals semantics.
        var windowsOwner = CreateUserWithSidClaims("S-1-5-21-1000-2000-3000-4000", "win-sub");
        var windowsJob = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 2"), windowsOwner);
        (await manager.GetJobAsync(windowsJob.JobId, "s-1-5-21-1000-2000-3000-4000")).ShouldNotBeNull();
    }
}

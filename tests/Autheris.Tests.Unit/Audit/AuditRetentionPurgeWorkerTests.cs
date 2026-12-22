#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using System;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;
using Microsoft.Extensions.Logging.Abstractions;

namespace Autheris.Tests.Unit.Audit;

/// <summary>
/// SEC-AUD161-03 / SEC-AUD161-06 / SEC-AUD161-07: Worker unit tests covering distributed fencing,
/// bounded multi-batch execution, lease cancellation, and zero-payload Tier A self-audit emission.
/// </summary>
[Trait("Category", "Security")]
public sealed class AuditRetentionPurgeWorkerTests
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly IDistributedClusterStateProvider _clusterState;
    private readonly IOptionsMonitor<AuditRetentionOptions> _optionsMonitor;
    private readonly IAuditWriter _auditWriter;
    private readonly IAuditChainAnchorStore _anchorStore;
    private readonly IAuditPurgeKeyProvider _keyProvider;
    private readonly IAuditLogRepository _repository;
    private readonly ILogger<AuditRetentionPurgeWorker> _logger;
    private readonly FakeTimeProvider _timeProvider;
    private readonly byte[] _hmacKey;

    public AuditRetentionPurgeWorkerTests()
    {
        _scopeFactory = Substitute.For<IServiceScopeFactory>();
        var scope = Substitute.For<IServiceScope>();
        var sp = Substitute.For<IServiceProvider>();
        _scopeFactory.CreateScope().Returns(scope);
        scope.ServiceProvider.Returns(sp);

        _repository = Substitute.For<IAuditLogRepository>();
        sp.GetService(typeof(IAuditLogRepository)).Returns(_repository);
        sp.GetService(typeof(IAuditPurgeKeyProvider)).Returns(null);

        _clusterState = Substitute.For<IDistributedClusterStateProvider>();
        _optionsMonitor = Substitute.For<IOptionsMonitor<AuditRetentionOptions>>();
        _auditWriter = Substitute.For<IAuditWriter>();
        _anchorStore = Substitute.For<IAuditChainAnchorStore>();
        _keyProvider = Substitute.For<IAuditPurgeKeyProvider>();
        _logger = NullLogger<AuditRetentionPurgeWorker>.Instance;
        _timeProvider = new FakeTimeProvider(DateTimeOffset.UtcNow);

        _hmacKey = RandomNumberGenerator.GetBytes(32);
        _keyProvider.GetAuditHmacKey().Returns(_hmacKey);

        _optionsMonitor.CurrentValue.Returns(new AuditRetentionOptions
        {
            Enabled = true,
            RetentionDays = 90,
            BatchSize = 100,
            InterBatchDelay = TimeSpan.Zero
        });
    }

    private AuditRetentionPurgeWorker CreateWorker() => new(
        _scopeFactory,
        _clusterState,
        _optionsMonitor,
        _auditWriter,
        _anchorStore,
        _logger,
        _keyProvider,
        null,
        _timeProvider);

    [Fact]
    public async Task ExecutePurgeCycle_EligibleRows_ExecutesPurgeAndEmitsZeroPayloadAudit()
    {
        var worker = CreateWorker();
        var options = new AuditRetentionOptions
        {
            Enabled = true,
            RetentionDays = 90,
            BatchSize = 100,
            InterBatchDelay = TimeSpan.Zero
        };

        // Plan returns 50 eligible entries (sequences 1..50, first surviving 51)
        _repository.PlanPurgePrefixAsync(Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns((50L, 51L, "prev-hash-51", 50L));

        _repository.ExecutePurgeBatchAsync(50L, 100, Arg.Any<CancellationToken>())
            .Returns(50);

        AuditLogEntry? emittedAudit = null;
        await _auditWriter.RecordRequiredAsync(Arg.Do<AuditLogEntry>(e => emittedAudit = e), Arg.Any<CancellationToken>());

        await worker.ExecutePurgeCycleAsync(options, CancellationToken.None);

        // Verify anchor store and DB persistence
        // The repository anchors and stores the checkpoint; the worker saves nothing to the anchor store itself.
        _anchorStore.DidNotReceive().SavePurgeCheckpoint(Arg.Any<AuditPurgeCheckpoint>());
        await _repository.Received(1).SavePurgeCheckpointAsync(Arg.Is<AuditPurgeCheckpoint>(cp =>
            cp.FirstSurvivingSequence == 51 &&
            cp.SurvivingPrevHash == "prev-hash-51" &&
            cp.PurgedCount == 50 &&
            !string.IsNullOrEmpty(cp.Signature)), Arg.Any<CancellationToken>());
        await _repository.Received(1).ExecutePurgeBatchAsync(50L, 100, Arg.Any<CancellationToken>());

        // Verify Zero-Payload Tier A self-audit entry (AC-161-07, AC-161-08)
        emittedAudit.ShouldNotBeNull();
        emittedAudit.EventType.ShouldBe(AuditEventTypes.AuditRetentionPurge);
        emittedAudit.ActorSid.ShouldBe(new Sid("S-1-5-18"));
        emittedAudit.Decision.ShouldBe("PURGED");

        using var doc = JsonDocument.Parse(emittedAudit.DetailsJson);
        var root = doc.RootElement;
        root.GetProperty("purgedCount").GetInt64().ShouldBe(50);
        root.GetProperty("firstSurvivingSequence").GetInt64().ShouldBe(51);
        root.GetProperty("lastPurgedSequence").GetInt64().ShouldBe(50);
        root.TryGetProperty("query", out _).ShouldBeFalse("Zero-payload rule: no query text allowed.");
        root.TryGetProperty("actorSid", out _).ShouldBeFalse("Zero-payload rule: no user actor SID allowed.");
    }

    [Fact]
    public async Task ExecutePurgeCycle_MultiBatch_LoopsUntilAllPurged()
    {
        var worker = CreateWorker();
        var options = new AuditRetentionOptions
        {
            Enabled = true,
            RetentionDays = 90,
            BatchSize = 100,
            InterBatchDelay = TimeSpan.Zero
        };

        // 250 rows eligible
        _repository.PlanPurgePrefixAsync(Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns((250L, 251L, "prev-hash-251", 250L));

        _repository.ExecutePurgeBatchAsync(250L, 100, Arg.Any<CancellationToken>())
            .Returns(100, 100, 50);

        await worker.ExecutePurgeCycleAsync(options, CancellationToken.None);

        await _repository.Received(3).ExecutePurgeBatchAsync(250L, 100, Arg.Any<CancellationToken>());
        await _auditWriter.Received(1).RecordRequiredAsync(
            Arg.Is<AuditLogEntry>(e => e.DetailsJson.Contains("\"purgedCount\":250")),
            Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RunPurgeCycleWithLease_LeaseUnavailable_SkipsGracefully()
    {
        var worker = CreateWorker();
        var options = new AuditRetentionOptions { Enabled = true };

        _clusterState.TryAcquireLeaseAsync(AuditRetentionPurgeWorker.LeaseKey, Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<IDistributedLease?>(null));

        await worker.RunPurgeCycleWithLeaseAsync(options, CancellationToken.None);

        await _repository.DidNotReceive().PlanPurgePrefixAsync(Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task RunPurgeCycleWithLease_LeaseLost_AbortsExecution()
    {
        var worker = CreateWorker();
        var options = new AuditRetentionOptions
        {
            Enabled = true,
            BatchSize = 50,
            InterBatchDelay = TimeSpan.Zero
        };

        var leaseCts = new CancellationTokenSource();
        var lease = Substitute.For<IDistributedLease>();
        lease.LeaseLost.Returns(leaseCts.Token);

        _clusterState.TryAcquireLeaseAsync(AuditRetentionPurgeWorker.LeaseKey, Arg.Any<TimeSpan>(), Arg.Any<CancellationToken>())
            .Returns(ValueTask.FromResult<IDistributedLease?>(lease));

        _repository.PlanPurgePrefixAsync(Arg.Any<DateTimeOffset>(), Arg.Any<CancellationToken>())
            .Returns((500L, 501L, "prev-hash", 500L));

        _repository.ExecutePurgeBatchAsync(500L, 50, Arg.Any<CancellationToken>())
            .Returns(_ =>
            {
                // Simulate lease loss mid-purge
                leaseCts.Cancel();
                return Task.FromException<int>(new OperationCanceledException(leaseCts.Token));
            });

        await worker.RunPurgeCycleWithLeaseAsync(options, CancellationToken.None);

        // Verification: did not record audit completion because it aborted early
        await _auditWriter.DidNotReceive().RecordRequiredAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task ExecutePurgeCycle_IncludesAuditLogRetentionDaysInEffectiveThreshold()
    {
        var fixedNow = new DateTimeOffset(2026, 11, 20, 12, 0, 0, TimeSpan.Zero);
        var timeProvider = new FakeTimeProvider(fixedNow);
        var gatewayOptionsMonitor = Substitute.For<IOptionsMonitor<GatewayOptions>>();
        gatewayOptionsMonitor.CurrentValue.Returns(new GatewayOptions
        {
            Audit = new AuditOptions
            {
                AuditLogRetentionDays = 5000
            }
        });

        var worker = new AuditRetentionPurgeWorker(
            _scopeFactory,
            _clusterState,
            _optionsMonitor,
            _auditWriter,
            _anchorStore,
            _logger,
            _keyProvider,
            null,
            timeProvider,
            gatewayOptionsMonitor);

        var options = new AuditRetentionOptions
        {
            Enabled = true,
            RetentionDays = 3650,
            SecurityDays = 3650,
            DataAccessDays = 400,
            OperationsDays = 30,
            AggregatedDays = 90,
            BatchSize = 100,
            InterBatchDelay = TimeSpan.Zero
        };

        DateTimeOffset? capturedThreshold = null;
        _repository.PlanPurgePrefixAsync(
                Arg.Do<DateTimeOffset>(t => capturedThreshold = t),
                Arg.Any<CancellationToken>())
            .Returns(((long, long, string, long)?)null);

        await worker.ExecutePurgeCycleAsync(options, CancellationToken.None);

        capturedThreshold.ShouldBe(fixedNow - TimeSpan.FromDays(5000));
    }

    [Fact]
    public async Task ExecutePurgeCycle_LogsLinearChainFloorWarning_WhenCategoryHorizonBelowEffectiveMax()
    {
        var fixedNow = new DateTimeOffset(2026, 11, 20, 12, 0, 0, TimeSpan.Zero);
        var timeProvider = new FakeTimeProvider(fixedNow);
        var capturingLogger = new Autheris.Tests.Common.CapturingLogger<AuditRetentionPurgeWorker>();

        var worker = new AuditRetentionPurgeWorker(
            _scopeFactory,
            _clusterState,
            _optionsMonitor,
            _auditWriter,
            _anchorStore,
            capturingLogger,
            _keyProvider,
            null,
            timeProvider);

        var options = new AuditRetentionOptions
        {
            Enabled = true,
            RetentionDays = 3650,
            SecurityDays = 3650,
            DataAccessDays = 400,
            OperationsDays = 30,
            AggregatedDays = 90,
            BatchSize = 100,
            InterBatchDelay = TimeSpan.Zero
        };

        DateTimeOffset? capturedThreshold = null;
        _repository.PlanPurgePrefixAsync(
                Arg.Do<DateTimeOffset>(t => capturedThreshold = t),
                Arg.Any<CancellationToken>())
            .Returns(((long, long, string, long)?)null);

        await worker.ExecutePurgeCycleAsync(options, CancellationToken.None);

        capturedThreshold.ShouldBe(fixedNow - TimeSpan.FromDays(3650));
        capturingLogger.Warnings.ShouldContain(w =>
            w.Contains("linear hash chain", StringComparison.OrdinalIgnoreCase) &&
            w.Contains("OperationsDays=30d", StringComparison.Ordinal) &&
            w.Contains("AggregatedDays=90d", StringComparison.Ordinal) &&
            w.Contains("DataAccessDays=400d", StringComparison.Ordinal) &&
            w.Contains("3650", StringComparison.Ordinal));
    }
}

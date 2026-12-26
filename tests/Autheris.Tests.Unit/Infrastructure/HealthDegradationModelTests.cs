namespace Autheris.Tests.Unit.Infrastructure;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Health;
using Autheris.Api.Errors;
using Autheris.Api.Hosting.Warmup;
using Autheris.Api.Middleware;
using Autheris.Application.Common;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Health;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// The degradation model of issue #1853: readiness reflects pod-local conditions only; a dependency shared by all replicas
/// (governance DB, Redis, audit store, data sources) is reported as degraded and its requests fail closed per request.
/// </summary>
[Trait("Category", "Security")]
public sealed class HealthDegradationModelTests
{
    private const string Secret = "Server=gov-db-internal;Password=hunter2";

    private static GatewayHealthCheckService SharedOutageService(GovernanceSchemaVersionReadinessCheck? schema = null, string environment = "Production") =>
        new(
            Options.Create(new GatewayOptions { Caching = new CachingOptions { Redis = new RedisOptions { Enabled = true } } }),
            NullLogger<GatewayHealthCheckService>.Instance,
            governanceRepository: UnreachableGovernanceRepository.Create(),
            redisMultiplexer: null,
            environment: new TestHostEnvironment(environment),
            schemaReadinessCheck: schema);

    [Fact]
    public async Task Shared_dependency_outage_keeps_readiness_and_reports_degraded_components()
    {
        var service = SharedOutageService();

        var readiness = await service.CheckReadinessAsync();
        readiness.IsReady.ShouldBeTrue();
        readiness.Components.ShouldNotContain(c => c.Name == "GovernanceDb" || c.Name == "Redis");

        var health = await service.CheckHealthAsync();
        health.IsReady.ShouldBeTrue();
        health.IsHealthy.ShouldBeFalse();
        foreach (var name in new[] { "GovernanceDb", "Redis" })
        {
            var component = health.Components.Single(c => c.Name == name);
            component.IsHealthy.ShouldBeFalse();
            component.AffectsReadiness.ShouldBeFalse();
            component.Description!.ShouldNotContain("gov-db-internal");
            component.Description!.ShouldNotContain("hunter2");
        }
    }

    [Fact]
    public async Task Ready_endpoint_answers_200_while_shared_dependencies_are_down()
    {
        var probe = new ReadinessProbe(SharedOutageService(), NullLogger<ReadinessProbe>.Instance);

        var (status, _) = await ExecuteReadyAsync(probe);

        status.ShouldBe(StatusCodes.Status200OK);
    }

    [Fact]
    public async Task Local_condition_still_fails_readiness_schema_newer_than_binary()
    {
        var schema = new GovernanceSchemaVersionReadinessCheck(_ => Task.FromResult(9), highestKnownVersion: 5);
        var service = SharedOutageService(schema);

        var readiness = await service.CheckReadinessAsync();

        readiness.IsReady.ShouldBeFalse();
        var component = readiness.Components.Single(c => c.Name == GovernanceSchemaVersionReadinessCheck.ComponentName);
        component.IsHealthy.ShouldBeFalse();
        component.AffectsReadiness.ShouldBeTrue();

        var (status, _) = await ExecuteReadyAsync(new ReadinessProbe(service, NullLogger<ReadinessProbe>.Instance));
        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
    }

    [Theory]
    [InlineData(true, StatusCodes.Status200OK)]
    [InlineData(false, StatusCodes.Status503ServiceUnavailable)]
    public async Task Ready_endpoint_follows_AllowNewerSchema_for_a_newer_schema(bool allowNewerSchema, int expected)
    {
        var dialect = new Autheris.Infrastructure.Persistence.Dialects.PostgreSqlGovernanceDialect("Host=unused");
        var options = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Migrations = new GovernanceMigrationOptions { AllowNewerSchema = allowNewerSchema } }
        });
        var schema = new GovernanceSchemaVersionReadinessCheck(new NewerSchemaStore(dialect), dialect, options);
        var service = SharedOutageService(schema);

        var (status, _) = await ExecuteReadyAsync(new ReadinessProbe(service, NullLogger<ReadinessProbe>.Instance));

        status.ShouldBe(expected);
        var component = (await service.CheckReadinessAsync()).Components.Single(c => c.Name == GovernanceSchemaVersionReadinessCheck.ComponentName);
        component.IsHealthy.ShouldBe(allowNewerSchema);
        component.Description!.StartsWith("degraded:", StringComparison.Ordinal).ShouldBe(allowNewerSchema);
    }

    [Fact]
    public async Task AllowNewerSchema_does_not_replace_the_first_verification()
    {
        var schema = new GovernanceSchemaVersionReadinessCheck(_ => throw new InvalidOperationException(Secret), highestKnownVersion: 5) { AllowNewerSchema = true };

        (await schema.EvaluateAsync()).IsHealthy.ShouldBeFalse();
    }

    [Fact]
    public async Task Schema_never_verified_is_not_ready_but_a_later_db_outage_keeps_the_last_verdict()
    {
        var down = true;
        var schema = new GovernanceSchemaVersionReadinessCheck(
            _ => down ? throw new InvalidOperationException(Secret) : Task.FromResult(3),
            highestKnownVersion: 5);

        var beforeFirstRead = await schema.EvaluateAsync();
        beforeFirstRead.IsHealthy.ShouldBeFalse();
        beforeFirstRead.AffectsReadiness.ShouldBeTrue();
        beforeFirstRead.Description!.ShouldNotContain("hunter2");

        down = false;
        (await schema.EvaluateAsync()).IsHealthy.ShouldBeTrue();

        down = true;
        var duringOutage = await schema.EvaluateAsync();
        duringOutage.IsHealthy.ShouldBeTrue();
        duringOutage.Description!.ShouldStartWith("degraded:");
        duringOutage.Description!.ShouldNotContain("gov-db-internal");
    }

    [Theory]
    [InlineData(0, StatusCodes.Status200OK, "every newer step states")] // every newer step states that this build may keep serving
    [InlineData(1, StatusCodes.Status503ServiceUnavailable, "(brings_a_rule) states that only builds from schema version")] // one of them needs a build that knows it
    [InlineData(null, StatusCodes.Status503ServiceUnavailable, "does not state which older builds")] // the history does not say
    public async Task Ready_endpoint_follows_the_stated_compatibility_of_a_newer_schema(int? requiredAboveKnown, int expected, string detail)
    {
        var dialect = new Autheris.Infrastructure.Persistence.Dialects.PostgreSqlGovernanceDialect("Host=unused");
        var known = GovernanceSchemaVersionReadinessCheck.ResolveHighestKnownVersion(dialect);
        var store = new NewerCompatibleSchemaStore(dialect, known + 2, requiredAboveKnown is { } above ? known + above : null);
        var service = SharedOutageService(new GovernanceSchemaVersionReadinessCheck(store, dialect, Options.Create(new GatewayOptions())));

        var (status, _) = await ExecuteReadyAsync(new ReadinessProbe(service, NullLogger<ReadinessProbe>.Instance));

        status.ShouldBe(expected);
        store.AskedFor.ShouldBe(known);
        var component = (await service.CheckReadinessAsync()).Components.Single(c => c.Name == GovernanceSchemaVersionReadinessCheck.ComponentName);
        component.Description!.StartsWith("degraded:", StringComparison.Ordinal).ShouldBe(expected == StatusCodes.Status200OK);
        component.Description!.ShouldContain(detail);
    }

    [Theory]
    [InlineData(13, true)] // the step says that this build is too old: the operator decides, the replica says so
    [InlineData(null, false)] // the step says nothing: nothing to contradict
    public async Task AllowNewerSchema_next_to_a_step_that_refuses_this_build_names_the_step_and_logs_an_error_once(int? stated, bool logsError)
    {
        var logger = new RecordingLogger<GovernanceSchemaVersionReadinessCheck>();
        var schema = new GovernanceSchemaVersionReadinessCheck(_ => Task.FromResult(14), highestKnownVersion: 12, logger)
        {
            AllowNewerSchema = true,
            ReadNewerStepsAsync = (_, _) => Task.FromResult<IReadOnlyList<NewerSchemaStep>>([new(13, "brings_a_rule", stated, stated is null ? null : "older builds do not mask it"), new(14, "adds_a_table", stated, "adds a table")])
        };

        var first = await schema.EvaluateAsync();
        await schema.EvaluateAsync();

        first.IsHealthy.ShouldBeTrue();
        first.Description!.ShouldStartWith("degraded:");
        first.Description!.ShouldContain("step 0013 (brings_a_rule)");
        first.Description!.Contains("older builds do not mask it", StringComparison.Ordinal).ShouldBe(logsError);
        logger.Entries.Count(e => e.Level == LogLevel.Error && e.Message.Contains("step 0013 (brings_a_rule)", StringComparison.Ordinal)).ShouldBe(logsError ? 1 : 0);
    }

    [Fact]
    public async Task Unreadable_compatibility_of_a_newer_schema_keeps_the_last_verdict_and_is_not_ready_before_one()
    {
        var applied = 6;
        GovernanceSchemaVersionReadinessCheck Create() => new(_ => Task.FromResult(applied), highestKnownVersion: 5)
        {
            ReadNewerStepsAsync = (_, _) => throw new InvalidOperationException(Secret)
        };

        (await Create().EvaluateAsync()).IsHealthy.ShouldBeFalse();

        applied = 5;
        var verified = Create();
        (await verified.EvaluateAsync()).IsHealthy.ShouldBeTrue();
        applied = 6;
        (await verified.EvaluateAsync()).IsHealthy.ShouldBeTrue();
    }

    [Fact]
    public async Task Schema_read_that_hangs_is_bounded_and_keeps_the_last_verdict()
    {
        var hang = false;
        var schema = new GovernanceSchemaVersionReadinessCheck(
            _ => hang ? new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously).Task : Task.FromResult(4),
            highestKnownVersion: 5)
        {
            ReadTimeout = TimeSpan.FromMilliseconds(50)
        };
        (await schema.EvaluateAsync()).IsHealthy.ShouldBeTrue();

        hang = true;
        var result = await schema.EvaluateAsync().WaitAsync(TimeSpan.FromSeconds(10));

        result.IsHealthy.ShouldBeTrue();
        result.Description!.ShouldStartWith("degraded:");
    }

    [Fact]
    public async Task Governance_store_unavailable_request_fails_closed_with_503_and_code()
    {
        var failure = new FakeProviderException("connect failed: " + Secret);
        GovernanceStoreFailure.Mark(failure).ShouldBeFalse("the filter only marks, it never catches");

        var (status, body, retryAfter) = await HandleAsync(new InvalidOperationException("wrapped", failure), "/api/v1/governance/tables");

        status.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        retryAfter.ShouldNotBeNullOrEmpty();
        body.ShouldContain(ApiErrorCodes.GovernanceStoreUnavailable);
        body.ShouldNotContain("gov-db-internal");
        body.ShouldNotContain("hunter2");
        GatewayExceptionStatusMapper.MapStatus(failure).ShouldBe(StatusCodes.Status503ServiceUnavailable);
    }

    [Fact]
    public async Task Unmarked_provider_failure_keeps_its_previous_mapping()
    {
        var (status, body, _) = await HandleAsync(new FakeProviderException("boom"), "/api/v1/governance/tables");

        status.ShouldBe(StatusCodes.Status500InternalServerError);
        body.ShouldNotContain(ApiErrorCodes.GovernanceStoreUnavailable);
    }

    [Fact]
    public void Cancellation_is_never_marked_as_a_governance_store_outage()
    {
        var cancelled = new OperationCanceledException();
        GovernanceStoreFailure.Mark(cancelled);
        GovernanceStoreFailure.IsMarked(cancelled).ShouldBeFalse();
    }

    [Fact]
    public async Task Governance_connection_open_failure_is_marked_and_propagates_unchanged()
    {
        var failure = new FakeProviderException("open failed");
        var connection = new FailingConnection(failure);

        var thrown = await Should.ThrowAsync<FakeProviderException>(() => connection.OpenGovernanceAsync(CancellationToken.None));
        thrown.ShouldBeSameAs(failure);
        GovernanceStoreFailure.IsMarked(thrown).ShouldBeTrue();

        var syncFailure = new FakeProviderException("open failed");
        Should.Throw<FakeProviderException>(() => new FailingConnection(syncFailure).OpenGovernance()).ShouldBeSameAs(syncFailure);
        GovernanceStoreFailure.IsMarked(syncFailure).ShouldBeTrue();
    }

    [Fact]
    public async Task Dependency_monitor_reports_gauge_and_logs_each_state_change_once()
    {
        var component = "TestDependency-" + Guid.NewGuid().ToString("N");
        var healthy = true;
        var service = new FixedHealthService(() => new GatewayHealthReport(true, [new HealthCheckComponentResult(component, healthy, healthy ? "ok" : "down (see gateway logs).")]));
        var logger = new RecordingLogger<DependencyHealthMonitor>();
        var monitor = new DependencyHealthMonitor(service, logger);

        await monitor.EvaluateOnceAsync();
        DependencyHealthMonitor.GaugeValue(component).ShouldBe(1);
        logger.Entries.ShouldBeEmpty();

        healthy = false;
        await monitor.EvaluateOnceAsync();
        await monitor.EvaluateOnceAsync();
        DependencyHealthMonitor.GaugeValue(component).ShouldBe(0);
        logger.Entries.Count(e => e.Level == LogLevel.Warning).ShouldBe(1);

        healthy = true;
        await monitor.EvaluateOnceAsync();
        DependencyHealthMonitor.GaugeValue(component).ShouldBe(1);
        logger.Entries.Count(e => e.Level == LogLevel.Information).ShouldBe(1);
    }

    private static async Task<(int Status, string Body)> ExecuteReadyAsync(ReadinessProbe probe)
    {
        var result = await HealthEndpoints.HandleReadyAsync(
            new NotDraining(),
            probe,
            new ReadyGate(),
            new ReadyWarmup(),
            new GatewayOptions(),
            new TestHostEnvironment("Production"),
            CancellationToken.None);
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        var body = new MemoryStream();
        context.Response.Body = body;
        await result.ExecuteAsync(context);
        body.Seek(0, SeekOrigin.Begin);
        return (context.Response.StatusCode, await new StreamReader(body).ReadToEndAsync());
    }

    private static async Task<(int Status, string Body, string? RetryAfter)> HandleAsync(Exception exception, string path)
    {
        var handler = new GatewayExceptionHandler(NullLogger<GatewayExceptionHandler>.Instance);
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Request.Path = path;
        var body = new MemoryStream();
        context.Response.Body = body;

        (await handler.TryHandleAsync(context, exception, CancellationToken.None)).ShouldBeTrue();

        body.Seek(0, SeekOrigin.Begin);
        return (context.Response.StatusCode, await new StreamReader(body).ReadToEndAsync(), context.Response.Headers.RetryAfter.ToString());
    }

    private sealed class FakeProviderException(string message) : DbException(message);

    private sealed class FailingConnection(Exception failure) : DbConnection
    {
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "governance";
        public override string DataSource => "governance";
        public override string ServerVersion => "0";
        public override ConnectionState State => ConnectionState.Closed;
        public override void ChangeDatabase(string databaseName) => throw new NotSupportedException();
        public override void Close() { }
        public override void Open() => throw failure;
        public override Task OpenAsync(CancellationToken cancellationToken) => Task.FromException(failure);
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => throw new NotSupportedException();
        protected override DbCommand CreateDbCommand() => throw new NotSupportedException();
    }

    /// <summary>An <see cref="IGovernanceRepository"/> whose every call fails like an unreachable database.</summary>
    public class UnreachableGovernanceRepository : DispatchProxy
    {
        public static IGovernanceRepository Create() => Create<IGovernanceRepository, UnreachableGovernanceRepository>();

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => throw new InvalidOperationException(Secret);
    }

    private sealed class FixedHealthService(Func<GatewayHealthReport> report) : IGatewayHealthCheckService
    {
        public Task<GatewayHealthReport> CheckReadinessAsync(CancellationToken ct = default) => Task.FromResult(report());
        public Task<GatewayHealthReport> CheckHealthAsync(CancellationToken ct = default) => Task.FromResult(report());
    }

    private sealed class RecordingLogger<T> : ILogger<T>
    {
        private readonly List<(LogLevel Level, string Message)> _entries = [];

        public IReadOnlyList<(LogLevel Level, string Message)> Entries
        {
            get
            {
                lock (_entries)
                {
                    return [.. _entries];
                }
            }
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (_entries)
            {
                _entries.Add((logLevel, formatter(state, exception)));
            }
        }
    }

    private sealed class NotDraining : ITrafficDrainController
    {
        public bool IsDraining => false;
        public int ActiveQueryCount => 0;
        public void InitiateGracefulShutdown() { }
        public void MarkCompleted() { }
        public IDisposable TrackQuery() => new NoopDisposable();
        public Task WaitForCompletionAsync(TimeSpan timeout, CancellationToken cancellationToken = default) => Task.CompletedTask;

        private sealed class NoopDisposable : IDisposable
        {
            public void Dispose() { }
        }
    }

    private sealed class ReadyGate : IGraphQlExecutorGate
    {
        public ExecutorGateState State => ExecutorGateState.Ready;
    }

    private sealed class ReadyWarmup : IStartupWarmupState
    {
        public WarmupPhase Phase => WarmupPhase.Ready;
    }

    /// <summary>A database two steps ahead of this build; both steps state <paramref name="oldest"/>.</summary>
    private sealed class NewerCompatibleSchemaStore(Autheris.Infrastructure.Persistence.Dialects.IGovernanceSqlDialect dialect, int applied, int? oldest)
        : MigrationPurgeStore(dialect)
    {
        public int AskedFor { get; private set; }

        public override Task<int> GetAppliedSchemaMaxVersionAsync(CancellationToken ct = default) => Task.FromResult(applied);

        public override Task<IReadOnlyList<NewerSchemaStep>> GetNewerSchemaStepsAsync(int knownVersion, CancellationToken ct = default)
        {
            AskedFor = knownVersion;
            return Task.FromResult<IReadOnlyList<NewerSchemaStep>>([new(applied - 1, "brings_a_rule", oldest, "why"), new(applied, "adds_a_table", oldest, "why")]);
        }
    }

    /// <summary>A database one step ahead of this build.</summary>
    private sealed class NewerSchemaStore(Autheris.Infrastructure.Persistence.Dialects.IGovernanceSqlDialect dialect) : MigrationPurgeStore(dialect)
    {
        private readonly int _version = GovernanceSchemaVersionReadinessCheck.ResolveHighestKnownVersion(dialect) + 1;

        public override Task<int> GetAppliedSchemaMaxVersionAsync(CancellationToken ct = default) => Task.FromResult(_version);

        public override Task<IReadOnlyList<NewerSchemaStep>> GetNewerSchemaStepsAsync(int knownVersion, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<NewerSchemaStep>>([new(_version, "newer", null, null)]);
    }
}

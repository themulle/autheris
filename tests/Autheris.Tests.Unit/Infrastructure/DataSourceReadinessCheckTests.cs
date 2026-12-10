namespace Autheris.Tests.Unit.Infrastructure;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Health;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class DataSourceReadinessCheckTests
{
    private const string Secret = "Server=infor-db.corp.local;Password=hunter2";

    private static GatewayOptions Gateway(params (string Name, string Provider)[] sources)
    {
        var connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase);
        var allowlist = new List<string>();
        foreach (var (name, provider) in sources)
        {
            connections[name] = new DataSourceConnectionOptions { Provider = provider, ConnectionString = "Host=h;Database=" + name };
            allowlist.Add(name);
        }

        return new GatewayOptions
        {
            WebSql = new WebSqlOptions { DefaultDataSourceName = sources.Length > 0 ? sources[0].Name : "main" },
            DataSources = new SqlDataSourceOptions { Connections = connections, Allowlist = allowlist }
        };
    }

    private static DataSourceReadinessCheck Check(GatewayOptions gateway, ISqlConnectionFactory factory, TimeProvider? time = null, TimeSpan? probeTimeout = null, bool failReadiness = true) =>
        new(Options.Create(gateway), factory, NullLogger<DataSourceReadinessCheck>.Instance, timeProvider: time)
        {
            ProbeTimeout = probeTimeout ?? TimeSpan.FromSeconds(3),
            FailReadinessOnDefaultSource = failReadiness
        };

    private static Task<DbConnection> Ok() => Task.FromResult<DbConnection>(new SpyDbConnection());

    [Fact]
    public async Task All_sources_reachable_is_healthy()
    {
        var factory = new DelegateFactory((_, _) => Ok());
        var check = Check(Gateway(("main", "SqlServer"), ("infor", "PostgreSql")), factory);

        var result = (await check.EvaluateAsync())!.Value;

        result.FailsReadiness.ShouldBeFalse();
        result.Component.IsHealthy.ShouldBeTrue();
        result.Component.Name.ShouldBe(DataSourceReadinessCheck.ComponentName);
        factory.Calls.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Readiness_component_never_contains_connection_details()
    {
        var factory = new DelegateFactory((o, _) => o.ConnectionString.EndsWith("infor", StringComparison.Ordinal)
            ? throw new InvalidOperationException(Secret)
            : Ok());
        var check = Check(Gateway(("main", "SqlServer"), ("infor", "SqlServer")), factory);

        var result = (await check.EvaluateAsync())!.Value;

        result.FailsReadiness.ShouldBeFalse();
        result.Component.IsHealthy.ShouldBeTrue();
        result.Component.Description.ShouldBe("degraded: data sources not reachable: infor (see gateway logs).");
        var description = result.Component.Description!;
        description.ShouldNotContain("infor-db", Case.Insensitive);
        description.ShouldNotContain("hunter2");
        description.ShouldNotContain("Host=");
    }

    [Fact]
    public async Task Default_source_fails_readiness_only_after_the_failure_threshold()
    {
        var time = new FakeTimeProvider();
        var factory = new DelegateFactory((_, _) => throw new InvalidOperationException("down"));
        var check = Check(Gateway(("main", "SqlServer")), factory, time);

        for (int i = 1; i <= 2; i++)
        {
            var early = (await check.EvaluateAsync())!.Value;
            early.FailsReadiness.ShouldBeFalse();
            early.Component.Description!.ShouldStartWith("degraded:");
            time.Advance(TimeSpan.FromSeconds(11));
        }

        var third = (await check.EvaluateAsync())!.Value;
        third.FailsReadiness.ShouldBeTrue();
        third.Component.IsHealthy.ShouldBeFalse();
        third.Component.Description.ShouldBe("Default data source not reachable: main (see gateway logs).");
    }

    [Fact]
    public async Task Default_source_stays_degraded_when_readiness_failure_is_off()
    {
        var time = new FakeTimeProvider();
        var factory = new DelegateFactory((_, _) => throw new InvalidOperationException("down"));
        var check = Check(Gateway(("main", "SqlServer")), factory, time, failReadiness: false);

        for (int i = 0; i < DataSourceReadinessCheck.FailureThreshold + 1; i++)
        {
            (await check.EvaluateAsync())!.Value.FailsReadiness.ShouldBeFalse();
            time.Advance(TimeSpan.FromSeconds(11));
        }
    }

    [Fact]
    public async Task Recovery_resets_the_failure_count()
    {
        var time = new FakeTimeProvider();
        bool down = true;
        var factory = new DelegateFactory((_, _) => down ? throw new InvalidOperationException("down") : Ok());
        var check = Check(Gateway(("main", "SqlServer")), factory, time);

        for (int i = 0; i < DataSourceReadinessCheck.FailureThreshold; i++)
        {
            await check.EvaluateAsync();
            time.Advance(TimeSpan.FromSeconds(11));
        }

        down = false;
        time.Advance(TimeSpan.FromSeconds(11));

        var recovered = (await check.EvaluateAsync())!.Value;
        recovered.FailsReadiness.ShouldBeFalse();
        recovered.Component.IsHealthy.ShouldBeTrue();
    }

    [Fact]
    public async Task Results_are_cached_within_the_cache_window()
    {
        var time = new FakeTimeProvider();
        var factory = new DelegateFactory((_, _) => Ok());
        var check = Check(Gateway(("main", "SqlServer")), factory, time);

        await check.EvaluateAsync();
        time.Advance(TimeSpan.FromSeconds(5));
        await check.EvaluateAsync();
        factory.Calls.ShouldBe(1);

        time.Advance(TimeSpan.FromSeconds(6));
        await check.EvaluateAsync();
        factory.Calls.ShouldBe(2);
    }

    [Fact]
    public async Task Hanging_source_is_reported_after_the_probe_timeout()
    {
        var factory = new DelegateFactory(async (_, ct) =>
        {
            await new TaskCompletionSource().Task.WaitAsync(ct);
            return new SpyDbConnection();
        });
        var check = Check(Gateway(("main", "SqlServer")), factory, probeTimeout: TimeSpan.FromMilliseconds(200), failReadiness: false);

        var result = (await check.EvaluateAsync().WaitAsync(TimeSpan.FromSeconds(10)))!.Value;

        result.Component.Description!.ShouldContain("main");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Readiness_probe_honours_open_login_breaker()
    {
        var time = new FakeTimeProvider();
        var factory = new DelegateFactory((_, _) => throw new SqlSourceLoginBlockedException(TimeSpan.FromSeconds(250), "SqlNumber=18456"));
        var check = Check(Gateway(("main", "SqlServer")), factory, time);

        for (int i = 0; i < 5; i++)
        {
            (await check.EvaluateAsync())!.Value.Component.Description!.ShouldContain("main");
        }

        // a blocked source is reported, never retried around the breaker within the cache window
        factory.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task Unprobed_providers_report_nothing()
    {
        var factory = new DelegateFactory((_, _) => Ok());
        (await Check(Gateway(("lake", "Databricks")), factory).EvaluateAsync()).ShouldBeNull();
        factory.Calls.ShouldBe(0);
    }

    [Fact]
    public async Task Sources_outside_the_allowlist_are_not_probed()
    {
        var factory = new DelegateFactory((_, _) => Ok());
        var gateway = Gateway(("main", "SqlServer"));
        gateway.DataSources.Connections["hidden"] = new DataSourceConnectionOptions { Provider = "SqlServer", ConnectionString = "Server=x" };

        await Check(gateway, factory).EvaluateAsync();

        factory.Calls.ShouldBe(1);
    }

    [Fact]
    public async Task Recent_connection_eviction_degrades_the_source_and_invalidates_the_cached_probe()
    {
        var time = new FakeTimeProvider();
        var failures = new Autheris.Infrastructure.Persistence.SourceConnectionFailureTracker(time);
        var factory = new DelegateFactory((_, _) => Ok());
        var check = new DataSourceReadinessCheck(Options.Create(Gateway(("main", "SqlServer"), ("infor", "SqlServer"))), factory,
            NullLogger<DataSourceReadinessCheck>.Instance, timeProvider: time, failures: failures);

        (await check.EvaluateAsync())!.Value.Component.IsHealthy.ShouldBeTrue();
        factory.Calls.ShouldBe(2);

        time.Advance(TimeSpan.FromSeconds(1));
        failures.RecordEviction("infor");
        var degraded = (await check.EvaluateAsync())!.Value;

        factory.Calls.ShouldBe(3, "the evicted source is probed again although its result is still cached");
        degraded.FailsReadiness.ShouldBeFalse();
        degraded.Component.IsHealthy.ShouldBeTrue();
        degraded.Component.Description.ShouldBe("degraded: recent connection errors on data sources: infor (see gateway logs).");

        time.Advance(DataSourceReadinessCheck.RecentEvictionWindow);
        (await check.EvaluateAsync())!.Value.Component.Description.ShouldStartWith("All 2 data sources reachable");
    }

    private sealed class DelegateFactory(Func<DataSourceConnectionOptions, CancellationToken, Task<DbConnection>> open) : ISqlConnectionFactory
    {
        public int Calls;

        public async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            Interlocked.Increment(ref Calls);
            var connection = await open(options, ct);
            if (connection is SpyDbConnection spy)
            {
                spy.Enqueue(new SpyDbCommand());
            }

            return connection;
        }
    }
}

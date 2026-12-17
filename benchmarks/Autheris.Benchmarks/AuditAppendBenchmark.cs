using System.Data.Common;
using System.Diagnostics;
using System.Globalization;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;

namespace Autheris.Benchmarks;

/// <summary>
/// Audited-write throughput and latency against a real governance database (issue #1855). Every replica is its own
/// <see cref="GovernanceRepository"/> instance (own process-local append lock, own connection pool) on one shared database, so
/// the database chain lock is the only cluster-wide serialization point, as in a multi-replica deployment.
/// <list type="bullet">
/// <item><c>tier-a</c>: each operation is one synchronous Tier-A audit append (<c>RecordAuditEventAsync(entry)</c>).</item>
/// <item><c>enrolled</c>: each operation is a business transaction that enlists its audit entry first, then does
/// <c>business-ms</c> of further work in the transaction, then commits (the audit commits atomically with the change). Before
/// #1855 the store appended the entry at that first audit write, so the chain lock covered the business work.</item>
/// </list>
/// After each run the chain is checked: gap-free sequence and a full hash-chain verification on a fresh repository.
/// The server connection strings come from <c>AUTHERIS_BENCH_POSTGRES</c> and <c>AUTHERIS_BENCH_SQLSERVER</c> (a login that may
/// create databases); each run uses a fresh database that is dropped afterwards. See <c>benchmarks/load/run_audit_append.sh</c>.
/// </summary>
public static class AuditAppendBenchmark
{
    private sealed record Settings(string[] Engines, int[] Replicas, int[] Writers, int[] BusinessMs, string[] Scenarios, int Seconds);

    public static async Task RunAsync(string[] args)
    {
        var s = Parse(args);
        Console.WriteLine("engine,scenario,replicas,writers,business_ms,ops,ops_per_s,p50_ms,p95_ms,p99_ms,max_ms,errors,chain");
        foreach (var engine in s.Engines)
        {
            var server = Environment.GetEnvironmentVariable(engine == "postgres" ? "AUTHERIS_BENCH_POSTGRES" : "AUTHERIS_BENCH_SQLSERVER");
            if (string.IsNullOrWhiteSpace(server))
            {
                Console.Error.WriteLine($"audit-append: no server connection string for {engine}; skipped.");
                continue;
            }

            foreach (var scenario in s.Scenarios)
            {
                var businessMsValues = scenario == "enrolled" ? s.BusinessMs : [0];
                foreach (var businessMs in businessMsValues)
                foreach (var replicas in s.Replicas)
                foreach (var writers in s.Writers)
                {
                    await RunOneAsync(engine, server, scenario, replicas, writers, businessMs, s.Seconds).ConfigureAwait(false);
                }
            }
        }
    }

    private static Settings Parse(string[] args)
    {
        string[] engines = ["postgres", "sqlserver"];
        int[] replicas = [1, 3];
        int[] writers = [1, 8, 32];
        int[] businessMs = [0, 20];
        string[] scenarios = ["tier-a", "enrolled"];
        int seconds = 10;
        for (int i = 1; i + 1 < args.Length; i += 2)
        {
            var v = args[i + 1];
            switch (args[i])
            {
                case "--engine": engines = v == "both" ? engines : [v]; break;
                case "--replicas": replicas = Ints(v); break;
                case "--writers": writers = Ints(v); break;
                case "--business-ms": businessMs = Ints(v); break;
                case "--scenario": scenarios = v == "both" ? scenarios : [v]; break;
                case "--seconds": seconds = int.Parse(v, CultureInfo.InvariantCulture); break;
                default: throw new ArgumentException($"audit-append: unknown argument {args[i]}");
            }
        }

        foreach (var e in engines)
        {
            if (e is not ("postgres" or "sqlserver")) throw new ArgumentException("audit-append: --engine must be postgres, sqlserver or both");
        }

        foreach (var sc in scenarios)
        {
            if (sc is not ("tier-a" or "enrolled")) throw new ArgumentException("audit-append: --scenario must be tier-a, enrolled or both");
        }

        return new Settings(engines, replicas, writers, businessMs, scenarios, Math.Clamp(seconds, 1, 600));

        static int[] Ints(string v) => Array.ConvertAll(v.Split(',', StringSplitOptions.RemoveEmptyEntries), x => int.Parse(x, CultureInfo.InvariantCulture));
    }

    private static async Task RunOneAsync(string engine, string server, string scenario, int replicaCount, int writers, int businessMs, int seconds)
    {
        var dbName = "audit_bench_" + Guid.NewGuid().ToString("N");
        await CreateDatabaseAsync(engine, server, dbName).ConfigureAwait(false);
        var repos = new List<GovernanceRepository>();
        try
        {
            var connStr = engine == "postgres"
                ? new NpgsqlConnectionStringBuilder(server) { Database = dbName, MaxPoolSize = 200 }.ConnectionString
                : new SqlConnectionStringBuilder(server) { InitialCatalog = dbName, MaxPoolSize = 200 }.ConnectionString;
            for (int r = 0; r < replicaCount; r++)
            {
                repos.Add(await CreateRepositoryAsync(engine, connStr, migrate: r == 0).ConfigureAwait(false));
            }

            // Warm-up: pools, JIT and plan caches.
            await DriveAsync(repos, scenario, writers, businessMs, TimeSpan.FromSeconds(1)).ConfigureAwait(false);
            var (latencies, errors, elapsed) = await DriveAsync(repos, scenario, writers, businessMs, TimeSpan.FromSeconds(seconds)).ConfigureAwait(false);

            var chain = await CheckChainAsync(engine, connStr).ConfigureAwait(false);
            latencies.Sort();
            double P(double q) => latencies.Count == 0 ? 0 : latencies[Math.Min(latencies.Count - 1, (int)(latencies.Count * q))];
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{engine},{scenario},{replicaCount},{writers},{businessMs},{latencies.Count},{latencies.Count / elapsed.TotalSeconds:F1},{P(0.50):F2},{P(0.95):F2},{P(0.99):F2},{(latencies.Count == 0 ? 0 : latencies[^1]):F2},{errors},{chain}"));
        }
        finally
        {
            foreach (var repo in repos)
            {
                await repo.DisposeAsync().ConfigureAwait(false);
            }

            NpgsqlConnection.ClearAllPools();
            SqlConnection.ClearAllPools();
            await DropDatabaseAsync(engine, server, dbName).ConfigureAwait(false);
        }
    }

    private static async Task<(List<double> Latencies, int Errors, TimeSpan Elapsed)> DriveAsync(
        List<GovernanceRepository> repos, string scenario, int writers, int businessMs, TimeSpan duration)
    {
        var all = new List<double>[repos.Count * writers];
        int errors = 0;
        var sw = Stopwatch.StartNew();
        var tasks = new Task[all.Length];
        for (int i = 0; i < all.Length; i++)
        {
            var repo = repos[i % repos.Count];
            var mine = all[i] = new List<double>(4096);
            tasks[i] = Task.Run(async () =>
            {
                while (sw.Elapsed < duration)
                {
                    long t0 = Stopwatch.GetTimestamp();
                    try
                    {
                        if (scenario == "tier-a")
                        {
                            await repo.RecordAuditEventAsync(Entry()).ConfigureAwait(false);
                        }
                        else
                        {
                            await EnrolledWriteAsync(repo, businessMs).ConfigureAwait(false);
                        }

                        mine.Add(Stopwatch.GetElapsedTime(t0).TotalMilliseconds);
                    }
                    catch (Exception ex)
                    {
                        if (Interlocked.Increment(ref errors) <= 3)
                        {
                            Console.Error.WriteLine($"audit-append: operation failed: {ex.GetType().Name}: {ex.Message}");
                        }
                    }
                }
            });
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        var elapsed = sw.Elapsed;
        var merged = new List<double>();
        foreach (var l in all) merged.AddRange(l);
        return (merged, errors, elapsed);
    }

    /// <summary>
    /// A business transaction with an audit entry, as the governance store writes one: the entry is enlisted first, then the rest of
    /// the change runs, then the transaction commits through <c>CommitTransactionAsync</c> (which appends the entry).
    /// </summary>
    private static async Task EnrolledWriteAsync(GovernanceRepository repo, int businessMs)
    {
        await using var conn = await repo.OpenConnectionAsync().ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync().ConfigureAwait(false);
        try
        {
            await repo.EnlistAuditEventAsync(Entry(), tx).ConfigureAwait(false);
            if (businessMs > 0)
            {
                await Task.Delay(businessMs).ConfigureAwait(false);
            }

            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = "SELECT 1";
                await cmd.ExecuteScalarAsync().ConfigureAwait(false);
            }

            await repo.CommitTransactionAsync(tx, CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            await repo.RollbackTransactionAsync(tx).ConfigureAwait(false);
            throw;
        }
    }

    private static AuditLogEntry Entry() => new()
    {
        Id = Guid.NewGuid(),
        OccurredAt = DateTimeOffset.UtcNow,
        EventType = "BENCH_GOVERNANCE_WRITE",
        ActorSid = new Sid("S-1-5-21-1-2-3-1001"),
        TargetTable = "bench.audit.append",
        Decision = "ALLOW",
        TraceId = Guid.NewGuid().ToString("N"),
        DetailsJson = "{\"bench\":true}"
    };

    private static async Task<GovernanceRepository> CreateRepositoryAsync(string engine, string connStr, bool migrate)
    {
        var options = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions
            {
                Provider = engine == "postgres" ? "PostgreSql" : "SqlServer",
                ConnectionString = connStr,
                SeedDemoData = false
            }
        });
        IGovernanceSqlDialect dialect = engine == "postgres" ? new PostgreSqlGovernanceDialect(connStr) : new SqlServerGovernanceDialect(connStr);
        var env = new BenchHostEnvironment();
        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        var repo = new GovernanceRepository(
            dialect,
            Substitute.For<IEpochValidationService>(),
            options,
            env,
            secrets,
            AuditChainAnchorStoreFactory.CreateForGovernance(options.Value, env, secrets, null, null),
            Substitute.For<ICallerContextProvider>());
        if (migrate)
        {
            GovernanceMigrationRunnerBase runner = engine == "postgres"
                ? new PostgreSqlGovernanceMigrationRunner(repo, options)
                : new SqlServerGovernanceMigrationRunner(repo, options);
            await runner.RunAsync().ConfigureAwait(false);
        }

        await repo.InitializeAsync().ConfigureAwait(false);
        return repo;
    }

    /// <summary>Gap-free sequence (count equals the sequence span) plus a full verification on a fresh repository.</summary>
    private static async Task<string> CheckChainAsync(string engine, string connStr)
    {
        await using (var conn = engine == "postgres" ? (DbConnection)new NpgsqlConnection(connStr) : new SqlConnection(connStr))
        {
            await conn.OpenAsync().ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(*), COALESCE(MIN(seq), 0), COALESCE(MAX(seq), 0), COUNT(DISTINCT seq) FROM AUDIT_LOG_ENTRIES";
            await using var reader = await cmd.ExecuteReaderAsync().ConfigureAwait(false);
            await reader.ReadAsync().ConfigureAwait(false);
            long count = Convert.ToInt64(reader.GetValue(0), CultureInfo.InvariantCulture);
            long min = Convert.ToInt64(reader.GetValue(1), CultureInfo.InvariantCulture);
            long max = Convert.ToInt64(reader.GetValue(2), CultureInfo.InvariantCulture);
            long distinct = Convert.ToInt64(reader.GetValue(3), CultureInfo.InvariantCulture);
            if (count > 0 && (count != max - min + 1 || distinct != count))
            {
                return "GAP";
            }
        }

        await using var verifier = await CreateRepositoryAsync(engine, connStr, migrate: false).ConfigureAwait(false);
        return await verifier.VerifyAuditHashChainAsync().ConfigureAwait(false) ? "valid" : "INVALID";
    }

    private static async Task CreateDatabaseAsync(string engine, string server, string name)
    {
        await using var conn = engine == "postgres" ? (DbConnection)new NpgsqlConnection(server) : new SqlConnection(server);
        await conn.OpenAsync().ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // The name is generated here (fixed prefix plus a GUID), never input.
        cmd.CommandText = engine == "postgres" ? $"CREATE DATABASE \"{name}\"" : $"CREATE DATABASE [{name}]";
        await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
    }

    private static async Task DropDatabaseAsync(string engine, string server, string name)
    {
        await using var conn = engine == "postgres" ? (DbConnection)new NpgsqlConnection(server) : new SqlConnection(server);
        await conn.OpenAsync().ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = engine == "postgres"
            ? $"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
            : $"ALTER DATABASE [{name}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{name}]";
        await cmd.ExecuteNonQueryAsync().ConfigureAwait(false);
    }

    private sealed class BenchHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Development";
        public string ApplicationName { get; set; } = "Autheris.Benchmarks";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}

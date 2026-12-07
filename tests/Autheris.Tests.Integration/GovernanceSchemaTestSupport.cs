namespace Autheris.Tests.Integration;

using Autheris.Tests.Common;
using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Helpers for the governance schema shape, post-condition and least-privilege integration tests (issue #94, stream A).</summary>
internal static class GovernanceSchemaTestSupport
{
    public static IOptions<GatewayOptions> PostgreSqlOptions(string connectionString, GovernanceMigrationMode mode) => Options.Create(new GatewayOptions
    {
        GovernanceDb = new GovernanceDbOptions
        {
            Provider = "PostgreSql",
            ConnectionString = connectionString,
            SeedDemoData = false,
            Migrations = new GovernanceMigrationOptions { Mode = mode }
        }
    });

    public static IOptions<GatewayOptions> SqlServerOptions(string connectionString, GovernanceMigrationMode mode) => Options.Create(new GatewayOptions
    {
        GovernanceDb = new GovernanceDbOptions
        {
            Provider = "SqlServer",
            ConnectionString = connectionString,
            SeedDemoData = false,
            Migrations = new GovernanceMigrationOptions { Mode = mode }
        }
    });

    private static IHostEnvironment Env()
    {
        IHostEnvironment env = new TestHostEnvironment("Test");
        return env;
    }

    public static PostgreSqlGovernanceRepository UnmigratedPostgreSql(IOptions<GatewayOptions> options)
    {
        var env = Env();
        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        return new PostgreSqlGovernanceRepository(
            Substitute.For<IEpochValidationService>(), options, env, secrets,
            AuditChainAnchorStoreFactory.CreateForGovernance(options.Value, env, secrets, null, null), Substitute.For<ICallerContextProvider>(),
            grantWriter: GovernanceStoreFactory.CreateGrantWriter(new PostgreSqlGovernanceDialect(options.Value.GovernanceDb.ConnectionString)));
    }

    public static SqlServerGovernanceRepository UnmigratedSqlServer(IOptions<GatewayOptions> options)
    {
        var env = Env();
        var secrets = Substitute.For<IKeyVaultSecretProvider>();
        return new SqlServerGovernanceRepository(
            Substitute.For<IEpochValidationService>(), options, env, secrets,
            AuditChainAnchorStoreFactory.CreateForGovernance(options.Value, env, secrets, null, null), Substitute.For<ICallerContextProvider>(),
            grantWriter: GovernanceStoreFactory.CreateGrantWriter(new SqlServerGovernanceDialect(options.Value.GovernanceDb.ConnectionString)));
    }

    /// <summary>Runs the migration runner of the engine against the connection string in the given mode.</summary>
    public static async Task RunPostgreSqlAsync(string connectionString, GovernanceMigrationMode mode)
    {
        var options = PostgreSqlOptions(connectionString, mode);
        using var repository = UnmigratedPostgreSql(options);
        await new PostgreSqlGovernanceMigrationRunner(repository, options).RunAsync();
    }

    public static async Task RunSqlServerAsync(string connectionString, GovernanceMigrationMode mode)
    {
        var options = SqlServerOptions(connectionString, mode);
        using var repository = UnmigratedSqlServer(options);
        await new SqlServerGovernanceMigrationRunner(repository, options).RunAsync();
    }

    /// <summary>
    /// Plan D-2: the embedded snapshot must equal the shape read from a database that holds the baseline. On a mismatch the actual
    /// snapshot is written to <c>AUTHERIS_SHAPE_SNAPSHOT_DIR</c> (default: temp) and the test fails.
    /// </summary>
    public static void AssertSnapshotEquals(string engine, GovernanceSchemaShape actual, Action<string>? log = null)
    {
        var actualJson = GovernanceSchemaShapeLoader.Serialize(actual);
        var resource = GovernanceSchemaShapeLoader.ResourceName(engine);
        using var stream = typeof(GovernanceSchemaShapeLoader).Assembly.GetManifestResourceStream(resource);
        var expectedJson = stream is null ? null : new System.IO.StreamReader(stream).ReadToEnd().ReplaceLineEndings("\n");
        if (expectedJson != actualJson)
        {
            var dir = Environment.GetEnvironmentVariable("AUTHERIS_SHAPE_SNAPSHOT_DIR") ?? System.IO.Path.GetTempPath();
            var path = System.IO.Path.Combine(dir, resource);
            System.IO.File.WriteAllText(path, actualJson);
            log?.Invoke(actualJson);
            Assert.Fail(FirstDifference(expectedJson, actualJson) + $" The embedded snapshot '{resource}' differs from the migrated schema. The actual snapshot was written to '{path}'; copy it to src/Autheris.Infrastructure/Persistence/Migrations/Shape/.");
        }
    }

    private static string FirstDifference(string? expected, string actual)
    {
        if (expected is null)
        {
            return "The embedded snapshot resource is missing.";
        }

        var e = expected.Split('\n');
        var a = actual.Split('\n');
        for (var i = 0; i < Math.Max(e.Length, a.Length); i++)
        {
            var el = i < e.Length ? e[i] : "<end of snapshot>";
            var al = i < a.Length ? a[i] : "<end of snapshot>";
            if (!string.Equals(el, al, StringComparison.Ordinal))
            {
                return $"First difference at line {i + 1}: expected '{el.Trim()}' but actual '{al.Trim()}'. The full actual snapshot is in the test output (StdOut).";
            }
        }

        return "The snapshots differ only in length.";
    }
}

using System;
using System.Collections.Concurrent;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Governance;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Testcontainers.MsSql;
using Xunit;

namespace Autheris.Tests.Integration.Governance;

[CollectionDefinition(Name)]
public sealed class GovernanceSqlServerCollection : ICollectionFixture<GovernanceSqlServerFixture>
{
    public const string Name = "GovernanceSqlServer";
}

[CollectionDefinition(Name)]
public sealed class GovernanceSqlServer2Collection : ICollectionFixture<GovernanceSqlServerFixture>
{
    public const string Name = "GovernanceSqlServer2";
}

[CollectionDefinition(Name)]
public sealed class GovernanceSqlServer3Collection : ICollectionFixture<GovernanceSqlServerFixture>
{
    public const string Name = "GovernanceSqlServer3";
}

/// <summary>
/// Shared SQL Server 2022 container fixture for governance repository integration tests.
/// Starts one container per test run (or connects to <c>AUTHERIS_TEST_MSSQL</c>) and provisions
/// isolated per-test databases migrated via <see cref="SqlServerGovernanceMigrationRunner"/>.
/// The migration runs once per test process into a template database; every requested database is a restore of
/// that template's backup (<see cref="SqlServerBackupTemplate"/>), which yields the same migrated
/// schema and seed rows as migrating each database on its own, without repeating the migration per test.
/// </summary>
public sealed class GovernanceSqlServerFixture : IAsyncLifetime, IGovernanceSqlServerFixture
{
    public const string PinnedSqlServerImage = TestImages.SqlServer;

    private static readonly Lazy<Task<SharedServer>> Shared = new(StartSharedAsync);
    private static readonly SemaphoreSlim TemplateGate = new(1, 1);
    private static SqlServerBackupTemplate? _template;

    private string? _adminConnectionString;
    private readonly ConcurrentBag<string> _createdDatabases = new();

    public bool IsAvailable { get; private set; }

    public string? UnavailableReason { get; private set; }

    public async Task InitializeAsync()
    {
        var server = await Shared.Value.ConfigureAwait(false);
        if (server.Failure is not null)
        {
            ContainerStartup.FailIfRequired(server.Failure, "The SQL Server governance fixture");
            IsAvailable = false;
            UnavailableReason = server.Failure.Message;
            return;
        }

        _adminConnectionString = server.AdminConnectionString;
        IsAvailable = true;
    }

    public async Task<string> CreateDatabaseAsync(string? name = null)
    {
        if (!IsAvailable || string.IsNullOrWhiteSpace(_adminConnectionString))
        {
            throw new InvalidOperationException(
                $"GovernanceSqlServerFixture is not available: {UnavailableReason ?? "container did not start"}.");
        }

        var template = await GetTemplateAsync(_adminConnectionString).ConfigureAwait(false);
        var dbName = GovernanceSqlServerDatabaseName.Sanitize(name);
        _createdDatabases.Add(dbName);
        await template.RestoreAsync(dbName).ConfigureAwait(false);

        var dbBuilder = new SqlConnectionStringBuilder(_adminConnectionString)
        {
            InitialCatalog = dbName,
            Pooling = true,
            MinPoolSize = 0,
            MaxPoolSize = 20,
            TrustServerCertificate = true
        };
        return dbBuilder.ConnectionString;
    }

    public async Task DisposeAsync()
    {
        // Only databases created by this fixture instance are dropped; the shared container outlives every lane
        // and is reclaimed by Ryuk (CI) or kept via WithReuse (local).
        if (!string.IsNullOrWhiteSpace(_adminConnectionString))
        {
            while (_createdDatabases.TryTake(out var db))
            {
                try
                {
                    await SqlServerBackupTemplate.DropDatabaseAsync(_adminConnectionString, db).ConfigureAwait(false);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }
        }
    }

    private static async Task<SharedServer> StartSharedAsync()
    {
        try
        {
            string adminConnectionString;
            var external = Environment.GetEnvironmentVariable("AUTHERIS_TEST_MSSQL");
            if (!string.IsNullOrWhiteSpace(external))
            {
                var builder = new SqlConnectionStringBuilder(external)
                {
                    InitialCatalog = "master",
                    TrustServerCertificate = true
                };
                adminConnectionString = builder.ConnectionString;
            }
            else
            {
                var reuse = string.Equals(
                    Environment.GetEnvironmentVariable("TESTCONTAINERS_REUSE_ENABLE"),
                    "true",
                    StringComparison.OrdinalIgnoreCase);

                var container = new MsSqlBuilder(PinnedSqlServerImage)
                    .WithPassword(NewPassword())
                    .WithReuse(reuse)
                    .WithLabel("autheris.tests", "governance-sqlserver")
                    .Build();

                await container.StartAsync().ConfigureAwait(false);
                var builder = new SqlConnectionStringBuilder(container.GetConnectionString())
                {
                    InitialCatalog = "master",
                    TrustServerCertificate = true
                };
                adminConnectionString = builder.ConnectionString;
            }

            await using var conn = new SqlConnection(adminConnectionString);
            await conn.OpenAsync().ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT 1";
            _ = await cmd.ExecuteScalarAsync().ConfigureAwait(false);

            return new SharedServer(adminConnectionString, null);
        }
        catch (Exception ex)
        {
            return new SharedServer(null, ex);
        }
    }

    private sealed record SharedServer(string? AdminConnectionString, Exception? Failure);

    private static async Task MigrateDatabaseAsync(string connectionString)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "autheris_mssql_tmpl_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var gatewayOptions = new GatewayOptions
            {
                Audit = new AuditOptions
                {
                    ChainAnchorPath = Path.Combine(tempDir, "audit.anchor")
                },
                GovernanceDb = new GovernanceDbOptions
                {
                    Provider = "SqlServer",
                    ConnectionString = connectionString,
                    SeedDemoData = false,
                    AuditHmacKeyVaultRef = "test-audit-hmac-secret",
                    Migrations = new GovernanceMigrationOptions
                    {
                        Mode = GovernanceMigrationMode.Apply
                    }
                }
            };
            var options = Options.Create(gatewayOptions);
            var env = new StubHostEnvironment { EnvironmentName = Environments.Development, ContentRootPath = tempDir };
            var secrets = new StubKeyVaultSecretProvider();
            var anchorStore = AuditChainAnchorStoreFactory.CreateForGovernance(options.Value, env, secrets, null, null);
            await using var repo = new SqlServerGovernanceRepository(
                new FakeEpochValidationService(),
                options,
                env,
                secrets,
                anchorStore,
                new StubCallerContextProvider(),
                NullLogger<SqlServerGovernanceRepository>.Instance);
            var runner = new SqlServerGovernanceMigrationRunner(
                repo,
                options,
                NullLogger<SqlServerGovernanceMigrationRunner>.Instance,
                env);
            await runner.ApplyAsync(CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Best-effort cleanup of temp anchor directory.
            }
        }
    }

    /// <summary>
    /// Returns the migrated template backup of this test process, building it on first use. A failed build is not cached:
    /// the next request tries again, like the per-database migration did before.
    /// </summary>
    private static async Task<SqlServerBackupTemplate> GetTemplateAsync(string adminConnectionString)
    {
        if (Volatile.Read(ref _template) is { } ready)
        {
            return ready;
        }

        await TemplateGate.WaitAsync().ConfigureAwait(false);
        try
        {
            var current = _template;
            if (current is null)
            {
                current = await SqlServerBackupTemplate.CaptureAsync(
                    adminConnectionString,
                    GovernanceSqlServerDatabaseName.Sanitize("template"),
                    MigrateDatabaseAsync).ConfigureAwait(false);
                Volatile.Write(ref _template, current);
            }

            return current;
        }
        finally
        {
            TemplateGate.Release();
        }
    }

    private static string NewPassword()
    {
        Span<byte> raw = stackalloc byte[18];
        RandomNumberGenerator.Fill(raw);
        return "Au!" + Convert.ToBase64String(raw).Replace('+', 'A').Replace('/', 'b').TrimEnd('=') + "9a";
    }

    private sealed class StubHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class StubKeyVaultSecretProvider : IKeyVaultSecretProvider
    {
        private static readonly byte[] TestKey = new byte[32];
        public byte[] GetSecretBytes(string secretName) => (byte[])TestKey.Clone();
    }

    private sealed class StubCallerContextProvider : ICallerContextProvider
    {
        public CallerContext? ResolveCallerContext() => null;
    }
}

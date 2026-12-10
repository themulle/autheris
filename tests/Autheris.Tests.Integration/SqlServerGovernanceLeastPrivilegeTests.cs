namespace Autheris.Tests.Integration;

using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #94, plan D-12, section 7, SEC-94-12 on SQL Server: the schema is applied by the admin login; the runtime login holds only the
/// documented grants (VIEW DEFINITION only on AUDIT_LOG_TRUNCATE_GUARD so that Verify can see it, no data grant, no ALTER/CONTROL/db_owner/db_ddladmin) and still starts in Mode=Verify,
/// initializes the store and reads and writes the catalog.
/// </summary>
public sealed class SqlServerGovernanceLeastPrivilegeTests : IClassFixture<SqlServerGovernanceLeastPrivilegeTests.Fixture>
{
    private const string Password = "Lp-test-9f3a!x";

    /// <summary>One migrated database and one runtime login for the whole class (the tests only read or fail against it).</summary>
    public sealed class Fixture : IAsyncLifetime
    {
        public string Login { get; } = "autheris_rt_" + Guid.NewGuid().ToString("N")[..12];
        public SqlServerTestDatabase Db { get; private set; } = null!;
        public string RuntimeConnectionString { get; private set; } = string.Empty;

        public async Task InitializeAsync()
        {
            Db = await SqlServerTestDatabase.CreateAsync();
            await GovernanceSchemaTestSupport.RunSqlServerAsync(Db.ConnectionString, GovernanceMigrationMode.Apply);
            await CreateRuntimeLoginAsync(Db.ConnectionString, Login, grantTables: true);
            RuntimeConnectionString = new SqlConnectionStringBuilder(Db.ConnectionString) { UserID = Login, Password = Password, Pooling = false }.ConnectionString;
        }

        public async Task DisposeAsync()
        {
            await DropLoginAsync(Db.ConnectionString, Login);
            await Db.DisposeAsync();
        }
    }

    private readonly Fixture _fx;

    public SqlServerGovernanceLeastPrivilegeTests(Fixture fixture) => _fx = fixture;

    private string _login => _fx.Login;

    private SqlServerTestDatabase _db => _fx.Db;

    private string _runtimeConnectionString => _fx.RuntimeConnectionString;

    private static async Task ExecAsync(string connectionString, string sql)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>Creates the runtime login with the section 7 grants.</summary>
    private static async Task CreateRuntimeLoginAsync(string adminConnectionString, string login, bool grantTables)
    {
        var master = new SqlConnectionStringBuilder(adminConnectionString) { InitialCatalog = "master" }.ConnectionString;
        await ExecAsync(master, $"CREATE LOGIN [{login}] WITH PASSWORD = '{Password}', CHECK_POLICY = OFF;");
        await ExecAsync(adminConnectionString, $"CREATE USER [{login}] FOR LOGIN [{login}];");
        if (grantTables)
        {
            await ExecAsync(adminConnectionString, $$"""
                DECLARE @t sysname, @sql nvarchar(max);
                DECLARE c CURSOR FOR SELECT name FROM sys.tables WHERE schema_id = SCHEMA_ID(N'dbo');
                OPEN c; FETCH NEXT FROM c INTO @t;
                WHILE @@FETCH_STATUS = 0
                BEGIN
                  SET @sql = CASE
                    WHEN @t = N'AUDIT_LOG_ENTRIES' THEN N'GRANT SELECT, INSERT ON dbo.' + QUOTENAME(@t) + N' TO [{{login}}]'
                    -- Metadata visibility only: without it the guard table is invisible and Verify reports it as missing (fail closed).
                    WHEN @t = N'AUDIT_LOG_TRUNCATE_GUARD' THEN N'GRANT VIEW DEFINITION ON dbo.' + QUOTENAME(@t) + N' TO [{{login}}]'
                    WHEN @t = N'autheris_schema_migrations' THEN N'GRANT SELECT ON dbo.' + QUOTENAME(@t) + N' TO [{{login}}]'
                    ELSE N'GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.' + QUOTENAME(@t) + N' TO [{{login}}]' END;
                  IF @sql IS NOT NULL EXEC sp_executesql @sql;
                  FETCH NEXT FROM c INTO @t;
                END
                CLOSE c; DEALLOCATE c;
                """);
        }
    }

    private static async Task DropLoginAsync(string adminConnectionString, string login)
    {
        try
        {
            var master = new SqlConnectionStringBuilder(adminConnectionString) { InitialCatalog = "master" }.ConnectionString;
            await ExecAsync(adminConnectionString, $"IF USER_ID(N'{login}') IS NOT NULL DROP USER [{login}];");
            await ExecAsync(master, $"IF SUSER_ID(N'{login}') IS NOT NULL DROP LOGIN [{login}];");
        }
        catch (SqlException)
        {
            // best effort: the shared server is discarded with the run
        }
    }

    private Task<SqlException> RuntimeFailsAsync(string sql) => RuntimeFailsAsync(_runtimeConnectionString, sql);

    private static async Task<SqlException> RuntimeFailsAsync(string connectionString, string sql)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return await Should.ThrowAsync<SqlException>(() => cmd.ExecuteNonQueryAsync());
    }

    [Fact]
    public async Task RuntimeLogin_StartsInVerify_InitializesStore_AndReadsAndWritesCatalogWithKeys()
    {
        var options = GovernanceSchemaTestSupport.SqlServerOptions(_runtimeConnectionString, GovernanceMigrationMode.Verify);
        using var repository = GovernanceSchemaTestSupport.UnmigratedSqlServer(options);

        await new SqlServerGovernanceMigrationRunner(repository, options).RunAsync();
        await repository.InitializeAsync();

        var tableId = Guid.NewGuid();
        var identifier = new TableIdentifier("lpsource", "dbo", "readings");
        var idColumn = new TableColumn { TableId = tableId, ColumnName = "client_id", DataType = "varchar" };
        var tsColumn = new TableColumn { TableId = tableId, ColumnName = "ts", DataType = "datetime" };
        await repository.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = tableId, DisplayName = "readings", TableName = "readings", SchemaName = "dbo", SourceType = "PostgreSql", SourceName = "lpsource" },
            Identifier = identifier,
            Columns = [idColumn, tsColumn],
            PrimaryKeyColumns = ["client_id", "ts"],
            Indexes = [new TableIndexDefinition("ux_readings_ts", ["ts"], true)],
            ReplaceKeyDefinition = true
        });

        var read = await repository.GetTableMetadataAsync(identifier);

        read.ShouldNotBeNull();
        read.Columns.Select(c => c.ColumnName).ShouldBe(["client_id", "ts"], ignoreOrder: true);
        read.PrimaryKeyColumns.ShouldBe(["client_id", "ts"]);
        read.Indexes.ShouldHaveSingleItem().Columns.ShouldBe(["ts"]);
    }

    [Fact]
    public async Task ConsumerAggregation_RuntimeLoginWithoutDdl_RecordsAndReads()
    {
        // Issue #286 (SEC-286-7): the CONSUMER_APP_* tables come from the baseline; the runtime login holds no DDL right and still records.
        var options = GovernanceSchemaTestSupport.SqlServerOptions(_runtimeConnectionString, GovernanceMigrationMode.Verify);
        using var repository = GovernanceSchemaTestSupport.UnmigratedSqlServer(options);
        await new SqlServerGovernanceMigrationRunner(repository, options).RunAsync();
        await repository.InitializeAsync();
        var table = new TableIdentifier("lpsource", "dbo", "usage_" + Guid.NewGuid().ToString("N")[..8]);
        var tenant = new TenantId("tenant-lp");
        var day = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd");

        var aggregator = new Autheris.Application.Usage.UsageAggregator();
        var recorder = new Autheris.Application.Usage.UsageRecorder(aggregator);
        var caller = new Autheris.Domain.Security.CallerContext("powerbi", "1.0", ClientId: "c1");
        var actor = new Sid("S-1-5-21-lp");
        using (var scope = Autheris.Application.Usage.UsageRequestScope.Begin(
            new Autheris.Application.Usage.UsageIdentity(tenant, actor, new System.Collections.Generic.HashSet<Sid>()),
            Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Rest, caller, aggregator))
        {
            recorder.Record(new Autheris.Application.Usage.UsageFact(table, "lpsource", Autheris.Application.Usage.UsageOutcome.Allow, 20, true, 0, Array.Empty<Autheris.Application.Usage.GrantRef>(), default), tenant, actor);
            recorder.Record(new Autheris.Application.Usage.UsageFact(table, "lpsource", Autheris.Application.Usage.UsageOutcome.Allow, 30, true, 0, Array.Empty<Autheris.Application.Usage.GrantRef>(), default), tenant, actor);
            recorder.Record(new Autheris.Application.Usage.UsageFact(table, "lpsource", Autheris.Application.Usage.UsageOutcome.DenyAccess, 0, false, 0, Array.Empty<Autheris.Application.Usage.GrantRef>(), default), tenant, actor);
            recorder.Record(new Autheris.Application.Usage.UsageFact(table, "lpsource", Autheris.Application.Usage.UsageOutcome.Allow, 0, false, 0, Array.Empty<Autheris.Application.Usage.GrantRef>(), default), tenant, actor);
            recorder.Record(new Autheris.Application.Usage.UsageFact(table, "lpsource", Autheris.Application.Usage.UsageOutcome.Allow, 0, false, 0, Array.Empty<Autheris.Application.Usage.GrantRef>(), default), tenant, actor);
            scope.Complete(10, 100, 200);
        }

        await repository.AccumulateAsync(aggregator.Swap());
        await repository.RecordQueryNameAsync(table, tenant, day, "powerbi", "GetReadings", 4);

        var rows = await repository.QueryConsumerAppDailyAsync(table, tenant, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var actors = await repository.QueryDistinctActorCountsAsync(table, tenant, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        await repository.PurgeExpiredConsumerMetricsAsync(400, DateTimeOffset.UtcNow);

        var row = rows.ShouldHaveSingleItem();
        row.Calls.ShouldBe(5);
        actors["powerbi"].ShouldBe(1);
        row.QueryNames.ShouldBe(["GetReadings"]);
        (await RuntimeFailsAsync("CREATE TABLE dbo.CONSUMER_APP_RUNTIME_DDL (a INT)")).ShouldNotBeNull();
    }

    [Fact]
    public async Task RuntimeLogin_CannotUpdateAudit_DisableTrigger_OrWriteMigrationTable()
    {
        foreach (var sql in new[]
                 {
                     "UPDATE dbo.AUDIT_LOG_ENTRIES SET decision = N'x'",
                     "DELETE FROM dbo.AUDIT_LOG_ENTRIES",
                     "TRUNCATE TABLE dbo.AUDIT_LOG_ENTRIES",
                     "TRUNCATE TABLE dbo.AUDIT_LOG_TRUNCATE_GUARD",
                     "INSERT INTO dbo.AUDIT_LOG_TRUNCATE_GUARD (id, seq) VALUES (1, NULL)",
                     "DISABLE TRIGGER dbo.trg_audit_append_only ON dbo.AUDIT_LOG_ENTRIES",
                     "DROP TRIGGER dbo.trg_audit_append_only",
                     "ALTER TABLE dbo.AUDIT_LOG_TRUNCATE_GUARD NOCHECK CONSTRAINT fk_audit_truncate_guard",
                     "INSERT INTO dbo.autheris_schema_migrations (version, name, checksum, applied_at, applied_by) VALUES (99, N'x', N'x', N'x', N'x')",
                     "UPDATE dbo.autheris_schema_migrations SET checksum = N'x'",
                     "DELETE FROM dbo.autheris_schema_migrations",
                     "CREATE TABLE dbo.rogue (id INT)",
                     "DROP TABLE dbo.TABLES"
                 })
        {
            await RuntimeFailsAsync(sql);
        }

        // The audit protection is intact after all attempts.
        await GovernanceSchemaTestSupport.RunSqlServerAsync(_db.ConnectionString, GovernanceMigrationMode.Verify);
    }

    [Fact]
    public async Task RuntimeLogin_HasNoDdlRoleAndNoDataGrantOnTheTruncateGuard()
    {
        await using var conn = new SqlConnection(_runtimeConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT IS_MEMBER(N'db_owner') + IS_MEMBER(N'db_ddladmin')
                 + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_TRUNCATE_GUARD', N'OBJECT', N'SELECT') AS int)
                 + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_ENTRIES', N'OBJECT', N'ALTER') AS int)
                 + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_ENTRIES', N'OBJECT', N'UPDATE') AS int)
                 + CAST(HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'CREATE TABLE') AS int)
            """;
        Convert.ToInt32(await cmd.ExecuteScalarAsync()).ShouldBe(0);
    }

    [Fact]
    public async Task Apply_WithRuntimeLogin_OnUnmigratedDatabase_FailsWithClearMessage()
    {
        await using var fresh = await SqlServerTestDatabase.CreateAsync();
        var login = _login + "b";
        await CreateRuntimeLoginAsync(fresh.ConnectionString, login, grantTables: false);
        try
        {
            var runtime = new SqlConnectionStringBuilder(fresh.ConnectionString) { UserID = login, Password = Password, Pooling = false }.ConnectionString;

            var apply = await Should.ThrowAsync<SqlException>(() => GovernanceSchemaTestSupport.RunSqlServerAsync(runtime, GovernanceMigrationMode.Apply));
            apply.Message.ShouldContain("permission denied");

            var verify = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => GovernanceSchemaTestSupport.RunSqlServerAsync(runtime, GovernanceMigrationMode.Verify));
            verify.Message.ShouldContain("pending migrations 0001");
        }
        finally
        {
            await DropLoginAsync(fresh.ConnectionString, login);
        }
    }

    [Fact]
    public async Task RuntimeLogin_CanSetReadAndClearDatasetTagsAndVisibility_OnTheNewTables()
    {
        // Issue #111: the runtime login needs SELECT/INSERT/UPDATE/DELETE on TABLE_TAGS and TABLE_CATALOG_SETTINGS; the generic runtime grant
        // covers both, and the tag/tier flow (including the tier overlay on every catalog read) works without any DDL right.
        var options = GovernanceSchemaTestSupport.SqlServerOptions(_runtimeConnectionString, GovernanceMigrationMode.Verify);
        using var repository = GovernanceSchemaTestSupport.UnmigratedSqlServer(options);
        await new SqlServerGovernanceMigrationRunner(repository, options).RunAsync();
        await repository.InitializeAsync();

        var identifier = new TableIdentifier("lpsource", "dbo", "tags_" + Guid.NewGuid().ToString("N")[..8]);
        await repository.UpsertTableMetadataAsync(new TableMetadata
        {
            Table = new Table { Id = Guid.NewGuid(), DisplayName = "t", TableName = identifier.TableName, SchemaName = "dbo", SourceType = "PostgreSql", SourceName = "lpsource" },
            Identifier = identifier,
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        });
        var actor = new Sid("S-1-5-21-lp");

        (await repository.ReplaceDatasetTagsAsync(identifier, ["finance", "pii"], DatasetTagSource.Admin, actor)).ShouldNotBeNull();
        (await repository.ReplaceDatasetTagsAsync(identifier, ["dbt-tag"], DatasetTagSource.Dbt, actor)).ShouldNotBeNull();
        (await repository.ChangeDatasetTagsAsync(identifier, ["extra"], ["pii"], actor)).ShouldNotBeNull();
        (await repository.SetDatasetDiscoveryAsync(identifier, true, null, null, actor)).ShouldNotBeNull();

        var read = (await repository.GetTableMetadataAsync(identifier))!;
        read.Table.DiscoveryHidden.ShouldBeTrue();
        read.CatalogTags.ShouldBe(["dbt-tag", "extra", "finance"], ignoreOrder: true);
        (await repository.GetAllTablesAsync()).Single(t => t.Identifier == identifier).Table.DiscoveryHidden.ShouldBeTrue();

        (await repository.SetDatasetDiscoveryAsync(identifier, false, null, null, actor)).ShouldNotBeNull();
        (await repository.ReplaceDatasetTagsAsync(identifier, [], DatasetTagSource.Admin, actor)).ShouldNotBeNull();
        (await repository.ReplaceDatasetTagsAsync(identifier, [], DatasetTagSource.Dbt, actor)).ShouldNotBeNull();
        (await repository.GetTableMetadataAsync(identifier))!.CatalogTags.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task App_role_cannot_update_delete_audit()
    {
        var scriptLogin = "autheris_sql_" + Guid.NewGuid().ToString("N")[..12];
        var master = new SqlConnectionStringBuilder(_db.ConnectionString) { InitialCatalog = "master" }.ConnectionString;
        await ExecAsync(master, $"CREATE LOGIN [{scriptLogin}] WITH PASSWORD = '{Password}', CHECK_POLICY = OFF;");
        await ExecAsync(_db.ConnectionString, $"CREATE USER [{scriptLogin}] FOR LOGIN [{scriptLogin}];");

        try
        {
            var rawSql = File.ReadAllText(Path.Combine(FindRepositoryRoot(), "deploy", "sql", "governance-app-role.sqlserver.sql"));
            var substituted = rawSql.Replace("$(AppUser)", scriptLogin, StringComparison.Ordinal);
            var batches = Regex.Split(substituted, @"^\s*GO\s*$", RegexOptions.Multiline | RegexOptions.IgnoreCase)
                .Where(b => !string.IsNullOrWhiteSpace(b))
                .ToArray();
            batches.Length.ShouldBeGreaterThanOrEqualTo(2);

            // Execute twice to verify idempotency of the shipped SQL Server app-role grant script.
            for (var run = 0; run < 2; run++)
            {
                foreach (var batch in batches)
                {
                    await ExecAsync(_db.ConnectionString, batch);
                }
            }

            var scriptRuntimeCs = new SqlConnectionStringBuilder(_db.ConnectionString)
            {
                UserID = scriptLogin,
                Password = Password,
                Pooling = false
            }.ConnectionString;

            await VerifyLeastPrivilegeRuntimeAsync(scriptRuntimeCs);
        }
        finally
        {
            SqlConnection.ClearAllPools();
            await DropLoginAsync(_db.ConnectionString, scriptLogin);
        }
    }

    private async Task VerifyLeastPrivilegeRuntimeAsync(string runtimeConnectionString)
    {
        var options = GovernanceSchemaTestSupport.SqlServerOptions(runtimeConnectionString, GovernanceMigrationMode.Verify);
        using var repository = GovernanceSchemaTestSupport.UnmigratedSqlServer(options);
        await new SqlServerGovernanceMigrationRunner(repository, options).RunAsync();
        await repository.InitializeAsync();

        await using (var permConn = new SqlConnection(runtimeConnectionString))
        {
            await permConn.OpenAsync();
            await using var permCmd = permConn.CreateCommand();
            permCmd.CommandText = """
                SELECT IS_MEMBER(N'db_owner') + IS_MEMBER(N'db_ddladmin')
                     + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_TRUNCATE_GUARD', N'OBJECT', N'SELECT') AS int)
                     + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_ENTRIES', N'OBJECT', N'ALTER') AS int)
                     + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_ENTRIES', N'OBJECT', N'UPDATE') AS int)
                     + CAST(HAS_PERMS_BY_NAME(N'dbo.AUDIT_LOG_ENTRIES', N'OBJECT', N'DELETE') AS int)
                     + CAST(HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'CREATE TABLE') AS int)
                """;
            Convert.ToInt32(await permCmd.ExecuteScalarAsync()).ShouldBe(0);
        }

        var tenant = new TenantId("tenant-lp-audit");
        var traceId = "lp-audit-" + Guid.NewGuid().ToString("N");
        await repository.RecordAuditEventAsync(new AuditLogEntry
        {
            TenantId = tenant,
            EventType = AuditEventTypes.AuditConfigChanged,
            ActorSid = new Sid("S-1-5-21-lp"),
            TargetTable = "lpsource.dbo.audit_test",
            Decision = "ALLOW",
            TraceId = traceId
        });

        var auditRows = await repository.GetAuditLogEntriesAsync(limit: 20, tenantId: tenant);
        auditRows.ShouldContain(e => e.TraceId == traceId);

        var domainTenant = "lp-0036-" + Guid.NewGuid().ToString("N")[..12];
        var domainId = Guid.NewGuid().ToString("D");
        await using (var conn = new SqlConnection(runtimeConnectionString))
        {
            await conn.OpenAsync();
            await using var cmd = conn.CreateCommand();
            cmd.Parameters.AddWithValue("@t", domainTenant);
            cmd.Parameters.AddWithValue("@id", domainId);
            cmd.CommandText = """
                INSERT INTO dbo.GOVERNANCE_DOMAINS (tenant_id, id, name, description, contact, owner_group_sid, default_class, visibility, is_system, version, created_by, created_at, updated_at)
                VALUES (@t, @id, N'LP Domain', NULL, NULL, NULL, N'CONFIDENTIAL', N'ON_REQUEST', CAST(0 AS BIT), 1, N'lp-test', SYSUTCDATETIME(), SYSUTCDATETIME());
                UPDATE dbo.GOVERNANCE_DOMAINS SET description = N'updated' WHERE tenant_id = @t AND id = @id;
                INSERT INTO dbo.TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES (N'tbl-lp', N'Test', N'lp', N'dbo', N'tbl_lp', N'tbl_lp', 1);
                INSERT INTO dbo.OBJECT_PROTECTION (tenant_id, table_id, column_name, protection_class, mask_category, updated_by, updated_at)
                VALUES (@t, N'tbl-lp', N'ssn', N'CONFIDENTIAL', N'PII', N'lp-test', SYSUTCDATETIME());
                UPDATE dbo.OBJECT_PROTECTION SET protection_class = N'SECRET' WHERE tenant_id = @t AND table_id = N'tbl-lp' AND column_name = N'ssn';
                """;
            await cmd.ExecuteNonQueryAsync();

            cmd.CommandText = "SELECT COUNT(*) FROM dbo.OBJECT_PROTECTION WHERE tenant_id = @t AND protection_class = N'SECRET'";
            Convert.ToInt32(await cmd.ExecuteScalarAsync()).ShouldBe(1);

            cmd.CommandText = """
                DELETE FROM dbo.OBJECT_PROTECTION WHERE tenant_id = @t;
                DELETE FROM dbo.TABLES WHERE id = N'tbl-lp';
                DELETE FROM dbo.GOVERNANCE_DOMAINS WHERE tenant_id = @t AND id = @id;
                """;
            await cmd.ExecuteNonQueryAsync();
        }

        foreach (var sql in new[]
                 {
                     "UPDATE dbo.AUDIT_LOG_ENTRIES SET decision = N'DENY'",
                     "DELETE FROM dbo.AUDIT_LOG_ENTRIES",
                     "TRUNCATE TABLE dbo.AUDIT_LOG_ENTRIES",
                     "DISABLE TRIGGER dbo.trg_audit_append_only ON dbo.AUDIT_LOG_ENTRIES",
                     "DROP TRIGGER dbo.trg_audit_append_only",
                     "TRUNCATE TABLE dbo.AUDIT_LOG_TRUNCATE_GUARD",
                     "SELECT COUNT(*) FROM dbo.AUDIT_LOG_TRUNCATE_GUARD"
                 })
        {
            await RuntimeFailsAsync(runtimeConnectionString, sql);
        }

        await using (var adminConn = new SqlConnection(_db.ConnectionString))
        {
            await adminConn.OpenAsync();
            await using var cmd = adminConn.CreateCommand();
            cmd.CommandText = SqlServerGovernanceMigrationRunner.AuditTriggerPostConditionSql;
            Convert.ToInt64(await cmd.ExecuteScalarAsync()).ShouldBe(1L);
        }

        await GovernanceSchemaTestSupport.RunSqlServerAsync(_db.ConnectionString, GovernanceMigrationMode.Verify);
    }

    private static string FindRepositoryRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("Repository root (Autheris.sln) not found.");
    }

}

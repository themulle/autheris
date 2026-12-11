namespace Autheris.Tests.Integration;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Microsoft.Data.SqlClient;
using Shouldly;
using Xunit;

/// <summary>Issue #94, plan D-2/D-3 and SEC-94-08 on SQL Server: snapshot equality, Verify, pre-created drifted tables, message hygiene.</summary>
public sealed class SqlServerGovernanceSchemaShapeTests : IClassFixture<SqlServerGovernanceSchemaShapeTests.MigratedDatabase>
{
    /// <summary>One migrated database shared by the tests that only read the schema.</summary>
    public sealed class MigratedDatabase : IAsyncLifetime
    {
        public SqlServerTestDatabase Db { get; private set; } = null!;

        public async Task InitializeAsync()
        {
            Db = await SqlServerTestDatabase.CreateAsync();
            await GovernanceSchemaTestSupport.RunSqlServerAsync(Db.ConnectionString, GovernanceMigrationMode.Apply);
        }

        public async Task DisposeAsync() => await Db.DisposeAsync();
    }

    private readonly MigratedDatabase _shared;

    private readonly Xunit.Abstractions.ITestOutputHelper _output;

    public SqlServerGovernanceSchemaShapeTests(MigratedDatabase shared, Xunit.Abstractions.ITestOutputHelper output)
    {
        _shared = shared;
        _output = output;
    }

    private static async Task ExecAsync(string connectionString, string sql)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<long> ScalarAsync(string connectionString, string sql)
    {
        await using var conn = new SqlConnection(connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    [Fact]
    public async Task EmbeddedSnapshot_EqualsShapeOfTheBaseline()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync(); // a fresh database: the shared one may already hold migrated steps
        await using var conn = new SqlConnection(db.ConnectionString);
        await conn.OpenAsync();
        // The baseline DDL is applied directly: the runner itself depends on the snapshot that this test generates.
        await GovernanceBaseSqlApplier.ApplyAsync(conn, "sqlserver");
        var reader = new SqlServerSchemaCatalogReader();
        var tables = await reader.ListTablesAsync(conn, CancellationToken.None);
        var actual = await reader.ReadAsync(conn, tables, CancellationToken.None);

        GovernanceSchemaTestSupport.AssertSnapshotEquals("sqlserver", actual, _output.WriteLine);
    }

    [Fact]
    public async Task AppliedBaseline_PassesApplyAndVerify_AndRunsAreIdempotent()
    {

        await GovernanceSchemaTestSupport.RunSqlServerAsync(_shared.Db.ConnectionString, GovernanceMigrationMode.Apply);
        await GovernanceSchemaTestSupport.RunSqlServerAsync(_shared.Db.ConnectionString, GovernanceMigrationMode.Apply);
        await GovernanceSchemaTestSupport.RunSqlServerAsync(_shared.Db.ConnectionString, GovernanceMigrationMode.Verify);

        (await ScalarAsync(_shared.Db.ConnectionString, "SELECT COUNT(*) FROM dbo.autheris_schema_migrations")).ShouldBe(SqlMigrationStep.LoadEmbedded("sqlserver").Count + 1, "the baseline and every embedded step");
    }

    [Fact]
    public async Task Verify_OnUnmigratedDatabase_FailsAndCreatesNothing()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();

        await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Verify));

        (await ScalarAsync(db.ConnectionString, "SELECT COUNT(*) FROM sys.tables")).ShouldBe(0);
    }

    [Fact]
    public async Task PreCreatedBaseTableWithoutHistory_Apply_FailsUnsupportedBaseAndRecordsNoVersion()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        await ExecAsync(
            db.ConnectionString,
            "CREATE TABLE dbo.CONSENT_COLUMN_RULES (id NVARCHAR(128) NOT NULL PRIMARY KEY, consent_id NVARCHAR(128) NOT NULL, table_column_id NVARCHAR(128) NOT NULL, column_name NVARCHAR(256) NOT NULL, access_level NVARCHAR(64) NOT NULL)");

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Apply));

        ex.Code.ShouldBe(GovernanceMigrationCodes.UnsupportedBase);
        ex.Message.ShouldContain("CONSENT_COLUMN_RULES", Case.Insensitive);
        ex.Message.ShouldContain("SQL Server");
        // I388-SC-04: no DDL before the adoption pre-check accepted the schema, so not even the history table exists.
        (await ScalarAsync(db.ConnectionString, "SELECT COUNT(*) FROM sys.tables WHERE name = 'autheris_schema_migrations'")).ShouldBe(0);
        await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Apply));
    }

    [Fact]
    public async Task WrongIndexAndPrimaryKey_AreReported()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        await GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Apply);
        await ExecAsync(db.ConnectionString, "DROP INDEX ux_tables_natural_ci ON dbo.TABLES; CREATE INDEX ux_tables_natural_ci ON dbo.TABLES (source_name_lc, schema_name_lc, table_name_lc);");

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Verify));

        var deviation = ex.Deviations.ShouldHaveSingleItem();
        deviation.Kind.ShouldBe(SchemaDeviationKind.WrongIndex);
        deviation.Table.ShouldBe("TABLES");
        deviation.Name.ShouldBe("ux_tables_natural_ci");
    }

    /// <summary>
    /// Issue #1818 (GOV2-1): a disabled index, a disabled FK and CHECK, and an FK or CHECK re-enabled without validation (not trusted)
    /// are not enforced, so the shape check reports them as missing; re-enabling them WITH CHECK clears the drift.
    /// </summary>
    [Fact]
    [Trait("Category", "Security")]
    public async Task DisabledOrUntrustedIndexForeignKeyAndCheck_AreReportedAsDrift()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        await GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Apply);
        await ExecAsync(
            db.ConnectionString,
            "ALTER INDEX ux_tables_natural_ci ON dbo.TABLES DISABLE; " +
            "ALTER TABLE dbo.CONSENTS NOCHECK CONSTRAINT FK_CONSENTS_TABLE; " +
            "ALTER TABLE dbo.CONSENTS NOCHECK CONSTRAINT CK_CONSENTS_target;");

        var disabled = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Verify));

        disabled.Deviations.ShouldContain(d => d.Kind == SchemaDeviationKind.MissingIndex && d.Table == "TABLES" && d.Name == "ux_tables_natural_ci");
        disabled.Deviations.ShouldContain(d => d.Kind == SchemaDeviationKind.MissingForeignKey && d.Table == "CONSENTS" && d.Name == "(table_id)");
        disabled.Deviations.ShouldContain(d => d.Kind == SchemaDeviationKind.MissingCheck && d.Table == "CONSENTS" && d.Name == "CK_CONSENTS_target");

        // Enabled again but not validated: still not trusted, still drift.
        await ExecAsync(
            db.ConnectionString,
            "ALTER INDEX ux_tables_natural_ci ON dbo.TABLES REBUILD; " +
            "ALTER TABLE dbo.CONSENTS CHECK CONSTRAINT FK_CONSENTS_TABLE; " +
            "ALTER TABLE dbo.CONSENTS CHECK CONSTRAINT CK_CONSENTS_target;");
        (await ScalarAsync(db.ConnectionString, "SELECT COUNT(*) FROM sys.foreign_keys WHERE name = N'FK_CONSENTS_TABLE' AND is_not_trusted = 1")).ShouldBe(1);
        var untrusted = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Verify));
        untrusted.Deviations.Count.ShouldBe(2);
        untrusted.Deviations.ShouldContain(d => d.Kind == SchemaDeviationKind.MissingForeignKey && d.Table == "CONSENTS");
        untrusted.Deviations.ShouldContain(d => d.Kind == SchemaDeviationKind.MissingCheck && d.Table == "CONSENTS");

        await ExecAsync(
            db.ConnectionString,
            "ALTER TABLE dbo.CONSENTS WITH CHECK CHECK CONSTRAINT FK_CONSENTS_TABLE; " +
            "ALTER TABLE dbo.CONSENTS WITH CHECK CHECK CONSTRAINT CK_CONSENTS_target;");
        await GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Verify);
    }

    [Fact]
    public async Task DriftMessage_ContainsNoConnectionDetails()
    {
        await using var db = await SqlServerTestDatabase.CreateAsync();
        await GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Apply);
        await ExecAsync(db.ConnectionString, "DROP TABLE dbo.TABLE_INDEX_COLUMNS");
        var builder = new SqlConnectionStringBuilder(db.ConnectionString);

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunSqlServerAsync(db.ConnectionString, GovernanceMigrationMode.Verify));

        var header = ex.Message[..ex.Message.LastIndexOf('\n')];
        header.ShouldContain($"database '{builder.InitialCatalog}'");
        foreach (var forbidden in new[] { builder.DataSource, builder.UserID, builder.Password, "Password", "User Id", "Server=", "Data Source" })
        {
            if (!string.IsNullOrEmpty(forbidden))
            {
                header.ShouldNotContain(forbidden, Case.Insensitive);
            }
        }
    }
}

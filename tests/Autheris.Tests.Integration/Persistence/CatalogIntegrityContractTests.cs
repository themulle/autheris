namespace Autheris.Tests.Integration.Persistence;

using System;
using System.Data.Common;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Tests.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using Shouldly;
using Xunit;

/// <summary>
/// Issues #1787/#1788: catalog identity (case-insensitive natural keys), referential integrity of catalog children and grants, the complete
/// catalog delete with restrict on grants, the nullable request table and tenant-owned discovery artifacts, on both engines.
/// </summary>
public abstract class CatalogIntegrityContractBase
{
    private const string Domain = "Int_W2";

    protected abstract Task<string?> CreateDatabaseAsync();
    protected abstract Task DisposeDatabaseAsync();
    protected abstract IGovernanceRepository CreateRepository(string connectionString);
    protected abstract DbConnection OpenRaw(string connectionString);
    protected abstract Task MigrateAsync(string connectionString);

    private static TableMetadata Metadata(Guid id, string domain, string schema, string table, params string[] columns) => new()
    {
        Table = new Table { Id = id, DisplayName = table, TableName = table, SchemaName = schema, SourceType = "Test", SourceName = domain, IsActive = true },
        Identifier = new TableIdentifier(domain, schema, table),
        Columns = [.. (columns.Length == 0 ? ["id"] : columns).Select(c => new TableColumn { ColumnName = c, DataType = "varchar" })]
    };

    private static async Task<int> ExecAsync(DbConnection conn, string sql, params (string Name, object? Value)[] parameters)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            var p = cmd.CreateParameter();
            p.ParameterName = name;
            p.Value = value ?? DBNull.Value;
            cmd.Parameters.Add(p);
        }

        return await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<long> CountAsync(DbConnection conn, string sql, params (string Name, object? Value)[] parameters)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in parameters)
        {
            var p = cmd.CreateParameter();
            p.ParameterName = name;
            p.Value = value ?? DBNull.Value;
            cmd.Parameters.Add(p);
        }

        return Convert.ToInt64(await cmd.ExecuteScalarAsync(), CultureInfo.InvariantCulture);
    }

    private static Task<int> InsertConsentAsync(DbConnection conn, string tableId) => ExecAsync(conn,
        "INSERT INTO CONSENTS (id, table_id, effect, grantee_type, grantee_sid, valid_from, valid_to, is_revoked, tenant_id) " +
        "VALUES (@id, @tid, 'ALLOW', 'USER', 'S-1-5-21-W2', '2026-01-01T00:00:00.0000000+00:00', '2099-01-01T00:00:00.0000000+00:00', 0, 'tenant-a')",
        ("@id", Guid.NewGuid().ToString()), ("@tid", tableId));

    private static Task<int> InsertRequestAsync(DbConnection conn, string? tableId, string kind) => ExecAsync(conn,
        "INSERT INTO CONSENT_REQUESTS (id, table_id, requester_sid, requested_grantee_type, requested_grantee_ref, business_justification, status, " +
        "requested_at, requested_valid_to, tenant_id, requested_valid_from, updated_at, request_kind) " +
        "VALUES (@id, @tid, 'S-1-5-21-W2', 'USER', 'S-1-5-21-W2', 'contract', 'PENDING', '2026-01-01T00:00:00.0000000+00:00', " +
        "'2099-01-01T00:00:00.0000000+00:00', 'tenant-a', @at, @at, @kind)",
        ("@id", Guid.NewGuid().ToString()), ("@tid", tableId), ("@at", DateTimeOffset.UtcNow), ("@kind", kind));

    private async Task WithDatabaseAsync(Func<string, IGovernanceRepository, DbConnection, Task> body)
    {
        var cs = await CreateDatabaseAsync();
        if (cs is null)
        {
            return;
        }

        try
        {
            await MigrateAsync(cs);
            await using var repo = (IAsyncDisposable)CreateRepository(cs);
            await using var conn = OpenRaw(cs);
            await body(cs, (IGovernanceRepository)repo, conn);
        }
        finally
        {
            await DisposeDatabaseAsync();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public Task CaseVariantRegistration_ConvergesOnOneRow() => WithDatabaseAsync(async (_, repo, conn) =>
    {
        var first = await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain, "Sales", "Orders"));
        await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain.ToLowerInvariant(), "sales", "orders"));
        await repo.InsertTableMetadataIfAbsentAsync(Metadata(Guid.NewGuid(), Domain.ToUpperInvariant(), "SALES", "ORDERS"));

        (await CountAsync(conn, "SELECT COUNT(*) FROM TABLES WHERE LOWER(source_name) = 'int_w2'")).ShouldBe(1);
        (await CountAsync(conn, "SELECT COUNT(*) FROM POLICY_EPOCHS WHERE LOWER(domain) = 'int_w2'")).ShouldBeLessThanOrEqualTo(1);

        // The database itself refuses a case-only twin, whatever path writes it.
        await Should.ThrowAsync<DbException>(() => ExecAsync(conn,
            "INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES (@id, 'Test', @d, 'SALES', 'orders', 'twin', 1)",
            ("@id", Guid.NewGuid().ToString()), ("@d", Domain.ToUpperInvariant())));
        (await repo.GetTableMetadataAsync(new TableIdentifier(Domain.ToUpperInvariant(), "sales", "ORDERS")))!.Table.Id.ShouldBe(first.Table.Id);
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task CaseVariantColumn_IsRejected() => WithDatabaseAsync(async (_, repo, conn) =>
    {
        var table = await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain, "sales", "cols", "Amount"));

        await Should.ThrowAsync<DbException>(() => ExecAsync(conn,
            "INSERT INTO TABLE_COLUMNS (id, table_id, column_name, data_type) VALUES (@id, @tid, 'AMOUNT', 'varchar')",
            ("@id", Guid.NewGuid().ToString()), ("@tid", table.Table.Id.ToString())));
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task Delete_RemovesEveryChildRow() => WithDatabaseAsync(async (_, repo, conn) =>
    {
        var orders = await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain, "sales", "del_orders", "id", "customer_id"));
        var customers = await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain, "sales", "del_customers", "id"));
        var tid = orders.Table.Id.ToString();
        var other = customers.Table.Id.ToString();
        var now = DateTimeOffset.UtcNow;
        await ExecAsync(conn, "INSERT INTO TABLE_TAGS (table_id, tag, source, created_by, created_at) VALUES (@tid, 'pii', 'admin', 'S-1', '2026-01-01')", ("@tid", tid));
        await ExecAsync(conn, "INSERT INTO TABLE_CATALOG_SETTINGS (table_id, updated_by, updated_at) VALUES (@tid, 'S-1', '2026-01-01')", ("@tid", tid));
        await ExecAsync(conn, "INSERT INTO COLUMN_CATALOG_SETTINGS (table_id, column_name, discovery_hidden, updated_by, updated_at) VALUES (@tid, 'id', @hidden, 'S-1', '2026-01-01')", ("@tid", tid), ("@hidden", true));
        await ExecAsync(conn,
            "INSERT INTO CATALOG_DISCOVERY_ARTIFACTS (table_id, tenant_id, content_sha256, uploaded_by, uploaded_at, schema_version, provenance) VALUES (@tid, 'tenant-a', @sha, 'S-1', '2026-01-01', 1, 'UPLOAD')",
            ("@tid", tid), ("@sha", new string('a', 64)));
        await ExecAsync(conn,
            "INSERT INTO GOLDEN_QUERIES (id, tenant_id, table_id, source, source_key, title, query_text, content_hash, updated_at) VALUES (@id, 'tenant-a', @tid, 'CONFIG', 'k', 't', 'q', @sha, @at)",
            ("@id", Guid.NewGuid().ToString()), ("@tid", tid), ("@sha", new string('b', 64)), ("@at", now));
        foreach (var (relId, parent, child) in new[] { (Guid.NewGuid().ToString(), other, tid), (Guid.NewGuid().ToString(), tid, other) })
        {
            await ExecAsync(conn, "INSERT INTO TABLE_RELATIONS (id, parent_table_id, child_table_id, relation_name, cardinality) VALUES (@id, @p, @c, @n, 'ONE_TO_MANY')",
                ("@id", relId), ("@p", parent), ("@c", child), ("@n", "rel_" + relId[..8]));
            await ExecAsync(conn, "INSERT INTO TABLE_RELATION_KEYS (relation_id, key_ordinal, parent_column, child_column) VALUES (@id, 1, 'id', 'customer_id')", ("@id", relId));
        }

        (await repo.DeleteTableMetadataAsync(orders.Identifier)).ShouldBeTrue();

        foreach (var (table, column) in new[]
        {
            ("TABLES", "id"), ("TABLE_COLUMNS", "table_id"), ("POLICY_EPOCHS", "table_id"), ("TABLE_TAGS", "table_id"), ("TABLE_CATALOG_SETTINGS", "table_id"),
            ("COLUMN_CATALOG_SETTINGS", "table_id"), ("CATALOG_DISCOVERY_ARTIFACTS", "table_id"), ("GOLDEN_QUERIES", "table_id"),
            ("TABLE_RELATIONS", "parent_table_id"), ("TABLE_RELATIONS", "child_table_id"),
        })
        {
            (await CountAsync(conn, $"SELECT COUNT(*) FROM {table} WHERE {column} = @tid", ("@tid", tid))).ShouldBe(0, $"{table}.{column}");
        }

        (await CountAsync(conn, "SELECT COUNT(*) FROM TABLE_RELATION_KEYS")).ShouldBe(0);
        (await CountAsync(conn, "SELECT COUNT(*) FROM TABLES WHERE id = @id", ("@id", other))).ShouldBe(1);
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task Delete_WithGrant_IsRefusedAndKeepsTable() => WithDatabaseAsync(async (_, repo, conn) =>
    {
        var table = await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain, "sales", "granted"));
        var tid = table.Table.Id.ToString();
        await InsertConsentAsync(conn, tid);
        await ExecAsync(conn, "INSERT INTO TABLE_TAGS (table_id, tag, source, created_by, created_at) VALUES (@tid, 'kept', 'admin', 'S-1', '2026-01-01')", ("@tid", tid));

        (await repo.DeleteTableMetadataAsync(table.Identifier)).ShouldBeFalse();

        (await CountAsync(conn, "SELECT COUNT(*) FROM TABLES WHERE id = @tid", ("@tid", tid))).ShouldBe(1);
        (await CountAsync(conn, "SELECT COUNT(*) FROM CONSENTS WHERE table_id = @tid", ("@tid", tid))).ShouldBe(1);
        (await CountAsync(conn, "SELECT COUNT(*) FROM TABLE_TAGS WHERE table_id = @tid", ("@tid", tid))).ShouldBe(1);

        // The foreign key restricts a direct delete as well.
        await Should.ThrowAsync<DbException>(() => ExecAsync(conn, "DELETE FROM TABLES WHERE id = @tid", ("@tid", tid)));
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task Consent_ForUnknownTable_IsRejected() => WithDatabaseAsync(async (_, _, conn) =>
    {
        await Should.ThrowAsync<DbException>(() => InsertConsentAsync(conn, Guid.NewGuid().ToString()));
        await Should.ThrowAsync<DbException>(() => InsertRequestAsync(conn, Guid.NewGuid().ToString(), "CONSENT"));
        (await CountAsync(conn, "SELECT COUNT(*) FROM CONSENTS")).ShouldBe(0);
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task DataRequest_WithoutTable_IsRejectedByCheck() => WithDatabaseAsync(async (_, _, conn) =>
    {
        await Should.ThrowAsync<DbException>(() => InsertRequestAsync(conn, null, "CONSENT"));

        (await InsertRequestAsync(conn, null, "PROFILE_ASSIGNMENT")).ShouldBe(1);
        (await InsertRequestAsync(conn, null, "CATALOG")).ShouldBe(1);
        (await CountAsync(conn, "SELECT COUNT(*) FROM CONSENT_REQUESTS WHERE table_id IS NULL")).ShouldBe(2);
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task IdentityNesting_WithoutTenant_IsRejected() => WithDatabaseAsync(async (_, _, conn) =>
    {
        await Should.ThrowAsync<DbException>(() => ExecAsync(conn,
            "INSERT INTO IDENTITY_GROUP_NESTING (realm_id, parent_group_id, child_group_id) VALUES ('realm', 'g1', 'g2')"));
        await Should.ThrowAsync<DbException>(() => ExecAsync(conn,
            "INSERT INTO SCIM_REALM_SYNC_STATE (realm_id) VALUES ('realm')"));
    });

    [Fact]
    [Trait("Category", "Security")]
    public Task DiscoveryArtifact_OfAnotherTenant_IsNotOverwritten() => WithDatabaseAsync(async (_, repo, _) =>
    {
        var table = await repo.UpsertTableMetadataAsync(Metadata(Guid.NewGuid(), Domain, "sales", "artifacts"));
        var store = new DiscoveryArtifactStore(repo);
        var actor = new Sid("S-1-5-21-W2");
        DiscoveryArtifacts Artifact(string tenant, char sha) =>
            new(table.Table.Id, tenant, "[]", null, new string(sha, 64), actor.Value, DateTimeOffset.UtcNow, 1, ArtifactProvenance.Upload);

        (await store.UpsertAsync(Artifact("tenant-a", 'a'), actor)).ShouldBeTrue();
        (await store.UpsertAsync(Artifact("tenant-b", 'b'), actor)).ShouldBeFalse();
        (await store.UpsertAsync(Artifact("tenant-a", 'c'), actor)).ShouldBeTrue();

        var stored = (await store.GetAsync(table.Table.Id, ArtifactProvenance.Upload)).ShouldNotBeNull();
        stored.TenantId.ShouldBe("tenant-a");
        stored.ContentSha256.ShouldBe(new string('c', 64));
    });
}

public sealed class PostgreSqlCatalogIntegrityContractTests : CatalogIntegrityContractBase
{
    private PostgreSqlTestDatabase? _db;

    protected override async Task<string?> CreateDatabaseAsync()
    {
        _db = await PostgreSqlTestDatabase.CreateAsync();
        return _db.IsAvailable ? _db.ConnectionString : null;
    }

    protected override async Task DisposeDatabaseAsync()
    {
        if (_db != null)
        {
            await _db.DisposeAsync();
        }
    }

    protected override IGovernanceRepository CreateRepository(string connectionString) =>
        GovernanceStoreFactory.CreatePostgreSql(new FakeEpochValidationService(), Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = connectionString, SeedDemoData = false }
        }), new CatalogIntegrityHostEnvironment());

    protected override DbConnection OpenRaw(string connectionString)
    {
        var conn = new NpgsqlConnection(connectionString);
        conn.Open();
        return conn;
    }

    protected override async Task MigrateAsync(string connectionString)
    {
        var options = GovernanceSchemaTestSupport.PostgreSqlOptions(connectionString, GovernanceMigrationMode.Apply);
        using var repository = GovernanceSchemaTestSupport.UnmigratedPostgreSql(options);
        await new PostgreSqlGovernanceMigrationRunner(repository, options).RunAsync();
    }
}

public sealed class SqlServerCatalogIntegrityContractTests : CatalogIntegrityContractBase
{
    private SqlServerTestDatabase? _db;

    protected override async Task<string?> CreateDatabaseAsync()
    {
        _db = await SqlServerTestDatabase.CreateAsync();
        return _db.IsAvailable ? _db.ConnectionString : null;
    }

    protected override async Task DisposeDatabaseAsync()
    {
        if (_db != null)
        {
            await _db.DisposeAsync();
        }
    }

    protected override IGovernanceRepository CreateRepository(string connectionString) =>
        GovernanceStoreFactory.CreateSqlServer(new FakeEpochValidationService(), Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "SqlServer", ConnectionString = connectionString, SeedDemoData = false }
        }), new CatalogIntegrityHostEnvironment());

    protected override DbConnection OpenRaw(string connectionString)
    {
        var conn = new SqlConnection(connectionString);
        conn.Open();
        return conn;
    }

    protected override async Task MigrateAsync(string connectionString)
    {
        var options = GovernanceSchemaTestSupport.SqlServerOptions(connectionString, GovernanceMigrationMode.Apply);
        using var repository = GovernanceSchemaTestSupport.UnmigratedSqlServer(options);
        await new SqlServerGovernanceMigrationRunner(repository, options).RunAsync();
    }
}

/// <summary>PostgreSQL only: the Verify data checks report rows that bypassed a constraint (names and counts, never row data).</summary>
public sealed class PostgreSqlGovernanceDataIntegrityTests
{
    private static async Task ExecAsync(string cs, string sql)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        await cmd.ExecuteNonQueryAsync();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Verify_ReportsOrphanRows()
    {
        await using var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return;
        }

        await GovernanceSchemaTestSupport.RunPostgreSqlAsync(db.ConnectionString, GovernanceMigrationMode.Apply);
        var orphanId = Guid.NewGuid().ToString();
        await ExecAsync(db.ConnectionString,
            "SET session_replication_role = replica; " +
            $"INSERT INTO TABLE_TAGS (table_id, tag, source, created_by, created_at) VALUES ('{orphanId}', 'orphan', 'admin', 'S-1', '2026-01-01'); " +
            "SET session_replication_role = origin;");

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(
            () => GovernanceSchemaTestSupport.RunPostgreSqlAsync(db.ConnectionString, GovernanceMigrationMode.Verify));

        ex.Code.ShouldBe(GovernanceMigrationCodes.DataIntegrity);
        ex.Message.ShouldContain("TABLE_TAGS.table_id");
        ex.Message.ShouldNotContain(orphanId);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Checks_ReportCaseVariantDuplicates()
    {
        await using var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return;
        }

        await GovernanceSchemaTestSupport.RunPostgreSqlAsync(db.ConnectionString, GovernanceMigrationMode.Apply);
        await ExecAsync(db.ConnectionString,
            "DROP INDEX ux_tables_natural_ci; " +
            $"INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES ('{Guid.NewGuid()}', 'Test', 'hr', 'dbo', 'Emp', 'a', 1); " +
            $"INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES ('{Guid.NewGuid()}', 'Test', 'HR', 'dbo', 'emp', 'b', 1);");

        await using var conn = new NpgsqlConnection(db.ConnectionString);
        await conn.OpenAsync();
        var findings = await GovernanceDataIntegrityChecks.FindViolationsAsync(conn, string.Empty, CancellationToken.None);

        findings.ShouldContain(f => f.StartsWith("TABLES: case-insensitive duplicate natural keys", StringComparison.Ordinal));
        findings.ShouldAllBe(f => !f.Contains("Emp", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Checks_ReportPolicyEpochNaturalKeyDrift()
    {
        await using var db = await PostgreSqlTestDatabase.CreateAsync();
        if (!db.IsAvailable)
        {
            return;
        }

        await GovernanceSchemaTestSupport.RunPostgreSqlAsync(db.ConnectionString, GovernanceMigrationMode.Apply);
        var id = Guid.NewGuid().ToString();
        await ExecAsync(db.ConnectionString,
            $"INSERT INTO TABLES (id, source_type, source_name, schema_name, table_name, display_name, is_active) VALUES ('{id}', 'Test', 'hr', 'dbo', 'Emp', 'a', 1); " +
            $"INSERT INTO POLICY_EPOCHS (table_id, domain, schema_name, table_name, epoch, updated_at) VALUES ('{id}', 'HR', 'dbo', 'emp', 1, CURRENT_TIMESTAMP);");

        await using var conn = new NpgsqlConnection(db.ConnectionString);
        await conn.OpenAsync();
        (await GovernanceDataIntegrityChecks.FindViolationsAsync(conn, string.Empty, CancellationToken.None))
            .ShouldNotContain(f => f.StartsWith("POLICY_EPOCHS: natural key differs", StringComparison.Ordinal), "a case-only difference is the same key");

        await ExecAsync(db.ConnectionString, $"UPDATE POLICY_EPOCHS SET domain = 'finance' WHERE table_id = '{id}';");
        var findings = await GovernanceDataIntegrityChecks.FindViolationsAsync(conn, string.Empty, CancellationToken.None);

        findings.ShouldContain("POLICY_EPOCHS: natural key differs from TABLES (1)");
        findings.ShouldAllBe(f => !f.Contains("finance", StringComparison.Ordinal));
    }
}

file sealed class CatalogIntegrityHostEnvironment : IHostEnvironment
{
    public string EnvironmentName { get; set; } = Environments.Development;
    public string ApplicationName { get; set; } = "Autheris.Tests";
    public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
    public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
}

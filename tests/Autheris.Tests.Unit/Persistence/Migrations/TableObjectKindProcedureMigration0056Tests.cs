using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Catalog;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

[Trait("Category", "Security")]
public sealed class TableObjectKindProcedureMigration0056Tests
{
    [Fact]
    public void Migration0056_ExistsPassesStepSqlLintAndAllowsProcedureObjectKind()
    {
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var steps = SqlMigrationStep.LoadEmbedded(engine);
            var step = steps.Single(s => s.Version == 56 && s.Name == "tables_object_kind_procedure");
            StepSqlLint.Validate(step.Sql, step.GuardSql, step.Phase3Marker).ShouldBeEmpty();
            step.Sql.ShouldContain("table");
            step.Sql.ShouldContain("view");
            step.Sql.ShouldContain("metric_view");
            step.Sql.ShouldContain("procedure");

            var nonCommentLines = step.Sql
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(l => !l.StartsWith("--", StringComparison.Ordinal))
                .ToArray();
            foreach (var line in nonCommentLines)
            {
                if (Regex.IsMatch(line, @"\bALTER\b", RegexOptions.IgnoreCase))
                {
                    Regex.IsMatch(line, @"\bALTER\s+TABLE\s+", RegexOptions.IgnoreCase).ShouldBeTrue($"Line must use 'ALTER TABLE ': {line}");
                }

                Regex.IsMatch(line, @"\bALTER\s+(?!TABLE\b)", RegexOptions.IgnoreCase).ShouldBeFalse($"Invalid ALTER target in: {line}");
            }

            var shape = GovernanceSchemaShapeLoader.LoadAt(engine, 56, steps.ToDictionary(s => s.Version, s => s.ShapeDelta));
            var tablesTable = shape.Tables.Single(t => string.Equals(t.Name, "TABLES", StringComparison.OrdinalIgnoreCase));
            tablesTable.Columns.Single(c => c.Name == "object_kind").Nullable.ShouldBeFalse();
        }
    }

    [Fact]
    public void Migration0056_ChecksumMatchesGoldenFile()
    {
        var repoRoot = FindRepoRoot();
        foreach (var engine in new[] { "postgresql", "sqlserver" })
        {
            var step = SqlMigrationStep.LoadEmbedded(engine).Single(s => s.Version == 56 && s.Name == "tables_object_kind_procedure");
            var checksumsPath = Path.Combine(repoRoot, "tests", "Autheris.Tests.Architecture", "Golden", "GovernanceSteps", $"checksums.{engine}.txt");
            var line = File.ReadAllLines(checksumsPath).Single(l => l.StartsWith("0056 tables_object_kind_procedure ", StringComparison.Ordinal));
            step.Checksum.ShouldBe(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[2]);
        }
    }

    [Theory]
    [InlineData(DiscoveryObjectKind.Table, "table")]
    [InlineData(DiscoveryObjectKind.View, "view")]
    [InlineData(DiscoveryObjectKind.MetricView, "metric_view")]
    [InlineData(DiscoveryObjectKind.Procedure, "procedure")]
    public async Task CatalogBatchSqlBuilder_AndUpsertHelper_BindAllSupportedObjectKinds(DiscoveryObjectKind kind, string expectedWire)
    {
        var metadata = MakeMetadata(kind);
        var docs = new CatalogRowHydrator.TableDocumentation(metadata.Table.Description, null, null);
        var env = new TestHostEnvironment("Development");

        var pgOptions = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = "Host=localhost;Database=autheris_test;Username=u;Password=p" }
        });
        var ssOptions = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "SqlServer", ConnectionString = "Server=localhost;Database=autheris_test;User Id=u;Password=p;TrustServerCertificate=true" }
        });
        using var pgRepo = GovernanceStoreFactory.CreateUnmigratedPostgreSql(new FakeEpochValidationService(), pgOptions, env);
        using var ssRepo = GovernanceStoreFactory.CreateUnmigratedSqlServer(new FakeEpochValidationService(), ssOptions, env);

        foreach (var repo in new GovernanceRepository[] { pgRepo, ssRepo })
        {
            await using var conn = new CapturingDbConnection();
            await using var tx = new CapturingDbTransaction(conn);
            await CatalogBatchSqlBuilder.UpsertTablesBatchAsync(
                repo,
                conn,
                tx,
                [new CatalogBatchSqlBuilder.TableUpsertRow(metadata.Table.Id, metadata, docs)],
                CancellationToken.None);

            var batchCmd = conn.ExecutedCommands.Single();
            batchCmd.Parameters["@objectKind0"].Value.ShouldBe(expectedWire);
        }

        await using var singleConn = new CapturingDbConnection();
        await using var singleTx = new CapturingDbTransaction(singleConn);
        await CatalogBatchUpsertHelper.ExecuteTableWriteRowAsync(
            singleConn,
            singleTx,
            "INSERT INTO TABLES (object_kind) VALUES (@objectKind)",
            metadata.Table.Id,
            metadata,
            docs,
            CancellationToken.None);

        singleConn.ExecutedCommands.Single().Parameters["@objectKind"].Value.ShouldBe(expectedWire);
    }

    [Fact]
    public async Task CatalogPersistence_RejectsUnknownObjectKindFailClosed()
    {
        var invalid = MakeMetadata((DiscoveryObjectKind)999);
        var docs = new CatalogRowHydrator.TableDocumentation(null, null, null);
        var env = new TestHostEnvironment("Development");
        var pgOptions = Options.Create(new GatewayOptions
        {
            GovernanceDb = new GovernanceDbOptions { Provider = "PostgreSql", ConnectionString = "Host=localhost;Database=autheris_test;Username=u;Password=p" }
        });
        using var pgRepo = GovernanceStoreFactory.CreateUnmigratedPostgreSql(new FakeEpochValidationService(), pgOptions, env);
        await using var conn = new CapturingDbConnection();
        await using var tx = new CapturingDbTransaction(conn);

        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => CatalogBatchSqlBuilder.UpsertTablesBatchAsync(
            pgRepo, conn, tx, [new CatalogBatchSqlBuilder.TableUpsertRow(invalid.Table.Id, invalid, docs)], CancellationToken.None));

        await Should.ThrowAsync<ArgumentOutOfRangeException>(() => CatalogBatchUpsertHelper.ExecuteTableWriteRowAsync(
            conn, tx, "INSERT INTO TABLES (object_kind) VALUES (@objectKind)", invalid.Table.Id, invalid, docs, CancellationToken.None));
    }

    [Fact]
    public void Hydrator_AndProjection_RoundTripProcedureObjectKind()
    {
        var table = new DataTable();
        (string Name, Type Type)[] columns =
        [
            ("id", typeof(string)), ("source_type", typeof(string)), ("source_name", typeof(string)), ("schema_name", typeof(string)),
            ("table_name", typeof(string)), ("display_name", typeof(string)), ("is_active", typeof(int)), ("data_source_type", typeof(int)),
            ("http_endpoint_json", typeof(string)), ("plugin_name", typeof(string)), ("description", typeof(string)),
            ("long_description", typeof(string)), ("doc_source", typeof(string)), ("required_filter_columns_json", typeof(string)),
            ("texts_json", typeof(string)), ("min_group_size", typeof(int)), ("non_personal", typeof(int)), ("dbt_unique_id", typeof(string)),
            ("object_kind", typeof(string)), ("metric_view_count_measure", typeof(string))
        ];
        foreach (var (name, type) in columns) table.Columns.Add(name, type);

        var row = table.NewRow();
        row["id"] = Guid.NewGuid().ToString();
        row["source_type"] = "PostgreSql";
        row["source_name"] = "products";
        row["schema_name"] = "t_abc123";
        row["table_name"] = "sales__orders_proc";
        row["display_name"] = "orders_proc";
        row["is_active"] = 1;
        row["data_source_type"] = 0;
        row["object_kind"] = "procedure";
        table.Rows.Add(row);

        using var reader = table.CreateDataReader();
        reader.Read().ShouldBeTrue();

        var entity = CatalogRowHydrator.ReadTableEntity(reader);
        entity.ObjectKind.ShouldBe(DiscoveryObjectKind.Procedure);

        var projection = CatalogTablePersistedProjection.From(MakeMetadata(DiscoveryObjectKind.Procedure));
        projection.Values["table.object_kind"].ShouldBe("procedure");
    }

    private static TableMetadata MakeMetadata(DiscoveryObjectKind kind)
    {
        var id = new TableIdentifier("products", "t_abc123", "sales__orders_proc");
        return new TableMetadata
        {
            Identifier = id,
            OwnerTenantId = "tenant-a",
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "PostgreSql",
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DisplayName = "orders_proc",
                IsActive = true,
                ObjectKind = kind
            }
        };
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln"))) dir = dir.Parent;
        dir.ShouldNotBeNull("Autheris.sln was not found above test output directory.");
        return dir.FullName;
    }

    private sealed class CapturingDbConnection : DbConnection
    {
        public List<CapturingDbCommand> ExecutedCommands { get; } = [];

        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "test";
        public override string DataSource => "test";
        public override string ServerVersion => "1.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new CapturingDbTransaction(this);
        protected override DbCommand CreateDbCommand() => new CapturingDbCommand(this);
    }

    private sealed class CapturingDbTransaction(DbConnection conn) : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection DbConnection => conn;
        public override void Commit() { }
        public override void Rollback() { }
    }

    private sealed class CapturingDbCommand(CapturingDbConnection owner) : DbCommand
    {
        private readonly CapturingDbParameterCollection _parameters = new();

        [AllowNull]
        public override string CommandText { get; set; } = string.Empty;
        public override int CommandTimeout { get; set; }
        public override CommandType CommandType { get; set; } = CommandType.Text;
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection? DbConnection { get; set; } = owner;
        protected override DbParameterCollection DbParameterCollection => _parameters;
        protected override DbTransaction? DbTransaction { get; set; }
        public override void Cancel() { }
        public override int ExecuteNonQuery()
        {
            owner.ExecutedCommands.Add(this);
            return 1;
        }
        public override object? ExecuteScalar() => 1;
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => new CapturingDbParameter();
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => throw new NotSupportedException();
    }

    private sealed class CapturingDbParameter : DbParameter
    {
        public override DbType DbType { get; set; }
        public override ParameterDirection Direction { get; set; }
        public override bool IsNullable { get; set; }
        [AllowNull]
        public override string ParameterName { get; set; } = string.Empty;
        public override int Size { get; set; }
        [AllowNull]
        public override string SourceColumn { get; set; } = string.Empty;
        public override bool SourceColumnNullMapping { get; set; }
        public override object? Value { get; set; }
        public override void ResetDbType() { }
    }

    private sealed class CapturingDbParameterCollection : DbParameterCollection
    {
        private readonly List<DbParameter> _items = [];
        public override int Count => _items.Count;
        public override object SyncRoot => this;
        public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (var v in values) Add(v!); }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains((DbParameter)value);
        public override bool Contains(string value) => IndexOf(value) >= 0;
        public override void CopyTo(Array array, int index) => ((ICollection)_items).CopyTo(array, index);
        public override IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
        public override int IndexOf(string parameterName) => _items.FindIndex(p => string.Equals(p.ParameterName, parameterName, StringComparison.Ordinal));
        public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
        public override void Remove(object value) => _items.Remove((DbParameter)value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) { var idx = IndexOf(parameterName); if (idx >= 0) _items.RemoveAt(idx); }
        protected override DbParameter GetParameter(int index) => _items[index];
        protected override DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
        protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, DbParameter value) => _items[IndexOf(parameterName)] = value;
    }
}

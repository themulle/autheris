namespace Autheris.Tests.Unit.Data;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Relations;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class GovernedCrossSourceRowReaderDeadlineTests
{
    private static TableMetadata Target() => new()
    {
        Identifier = new TableIdentifier("crm", "Sales", "Customers"),
        Table = new Table
        {
            SourceName = "crm",
            SchemaName = "Sales",
            TableName = "Customers",
            SourceType = "SqlServer",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "CustomerId" },
            new TableColumn { ColumnName = "Name" }
        ]
    };

    private static IOptions<GatewayOptions> GatewayOpts(int commandTimeoutSeconds = 30) =>
        Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["crm"] = new()
                    {
                        ConnectionString = "Server=fake;Database=crm;",
                        CommandTimeoutSeconds = commandTimeoutSeconds
                    }
                }
            }
        });

    private static CrossSourceKeyReadRequest Request() => new(
        Target(),
        ["CustomerId"],
        ["Name"],
        [new CompositeKey(new object?[] { 1 })],
        "S-1-5-1");

    [Fact]
    public async Task ReadRowsByKeysAsync_WhenDeadlineExpiresDuringRead_ThrowsTimeoutException()
    {
        var conn = new FakeDbConnection(new StallingDataReader(waitOnSecondRead: true));
        var reader = new GovernedCrossSourceRowReader(new StubSqlConnectionFactory(conn), GatewayOpts(), new NoOpSessionInitializer())
        {
            DeadlineOverride = TimeSpan.FromMilliseconds(25)
        };

        await Should.ThrowAsync<TimeoutException>(() => reader.ReadRowsByKeysAsync(Request(), CancellationToken.None));
    }

    [Fact]
    public async Task ReadRowsByKeysAsync_WhenCallerCancels_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        var conn = new FakeDbConnection(new StallingDataReader(waitOnSecondRead: true, onSecondRead: cts.Cancel));
        var reader = new GovernedCrossSourceRowReader(new StubSqlConnectionFactory(conn), GatewayOpts(), new NoOpSessionInitializer())
        {
            DeadlineOverride = TimeSpan.FromSeconds(30)
        };

        await Should.ThrowAsync<OperationCanceledException>(() => reader.ReadRowsByKeysAsync(Request(), cts.Token));
    }

    [Fact]
    public async Task ReadRowsByKeysAsync_WithinDeadline_ReturnsAllRows()
    {
        var conn = new FakeDbConnection(new StallingDataReader(waitOnSecondRead: false));
        var reader = new GovernedCrossSourceRowReader(new StubSqlConnectionFactory(conn), GatewayOpts(), new NoOpSessionInitializer())
        {
            DeadlineOverride = TimeSpan.FromSeconds(5)
        };

        var rows = await reader.ReadRowsByKeysAsync(Request(), CancellationToken.None);

        rows.Count.ShouldBe(1);
        rows[0]["Name"].ShouldBe("Alice");
        rows[0]["CustomerId"].ShouldBe(1);
    }

    private sealed class StubSqlConnectionFactory(DbConnection connection) : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default) =>
            Task.FromResult(connection);
    }

    private sealed class NoOpSessionInitializer : IDbSessionContextInitializer
    {
        public Task<DbTransaction?> InitializeSessionAsync(DbConnection connection, DatabaseDialect dialect, string? userSid = null, string? purpose = null, bool requireTransaction = true, CancellationToken ct = default) =>
            Task.FromResult<DbTransaction?>(null);

        public Task<DbTransaction?> InitializeSessionAsync(DbConnection connection, string? provider, string? userSid = null, string? purpose = null, bool requireTransaction = true, CancellationToken ct = default) =>
            Task.FromResult<DbTransaction?>(null);

        public Task InitializeSessionAsync(DbConnection connection, DbTransaction? tx, DatabaseDialect dialect, string? userSid = null, string? purpose = null, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class FakeDbConnection(DbDataReader reader) : DbConnection
    {
        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "crm";
        public override string DataSource => "fake";
        public override string ServerVersion => "1.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => throw new NotSupportedException();
        protected override DbCommand CreateDbCommand() => new FakeDbCommand(reader);
    }

    private sealed class FakeDbCommand(DbDataReader reader) : DbCommand
    {
        private readonly FakeParameterCollection _parameters = new();
        [AllowNull]
        public override string CommandText { get; set; } = string.Empty;
        public override int CommandTimeout { get; set; }
        public override CommandType CommandType { get; set; }
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection? DbConnection { get; set; }
        protected override DbParameterCollection DbParameterCollection => _parameters;
        protected override DbTransaction? DbTransaction { get; set; }
        public override void Cancel() { }
        public override int ExecuteNonQuery() => 0;
        public override object? ExecuteScalar() => null;
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => new FakeDbParameter();
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => reader;
        protected override Task<DbDataReader> ExecuteDbDataReaderAsync(CommandBehavior behavior, CancellationToken cancellationToken) =>
            Task.FromResult(reader);
    }

    private sealed class FakeDbParameter : DbParameter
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

    private sealed class FakeParameterCollection : DbParameterCollection
    {
        private readonly List<object> _items = [];
        public override int Count => _items.Count;
        public override object SyncRoot => _items;
        public override int Add(object value) { _items.Add(value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (var v in values) _items.Add(v!); }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains(value);
        public override bool Contains(string value) => false;
        public override void CopyTo(Array array, int index) => ((ICollection)_items).CopyTo(array, index);
        public override IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf(value);
        public override int IndexOf(string parameterName) => -1;
        public override void Insert(int index, object value) => _items.Insert(index, value);
        public override void Remove(object value) => _items.Remove(value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) { }
        protected override DbParameter GetParameter(int index) => (DbParameter)_items[index];
        protected override DbParameter GetParameter(string parameterName) => throw new ArgumentOutOfRangeException(nameof(parameterName));
        protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, DbParameter value) { }
    }

    private sealed class StallingDataReader(bool waitOnSecondRead, Action? onSecondRead = null) : DbDataReader
    {
        private int _step;
        public override int FieldCount => 2;
        public override int Depth => 0;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => 0;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => name.Equals("Name", StringComparison.OrdinalIgnoreCase) ? "Alice" : 1;
        public override string GetName(int ordinal) => ordinal == 0 ? "Name" : "CustomerId";
        public override int GetOrdinal(string name) => name.Equals("Name", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
        public override object GetValue(int ordinal) => ordinal == 0 ? "Alice" : 1;
        public override bool IsDBNull(int ordinal) => false;
        public override bool Read() => _step++ == 0;

        public override async Task<bool> ReadAsync(CancellationToken cancellationToken)
        {
            if (_step++ == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return true;
            }

            if (waitOnSecondRead)
            {
                onSecondRead?.Invoke();
                var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                using var reg = cancellationToken.Register(() => tcs.TrySetCanceled(cancellationToken));
                return await tcs.Task.ConfigureAwait(false);
            }

            return false;
        }

        public override bool NextResult() => false;
        public override bool GetBoolean(int ordinal) => throw new NotSupportedException();
        public override byte GetByte(int ordinal) => throw new NotSupportedException();
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override char GetChar(int ordinal) => throw new NotSupportedException();
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => throw new NotSupportedException();
        public override string GetDataTypeName(int ordinal) => ordinal == 0 ? "nvarchar" : "int";
        public override DateTime GetDateTime(int ordinal) => throw new NotSupportedException();
        public override decimal GetDecimal(int ordinal) => throw new NotSupportedException();
        public override double GetDouble(int ordinal) => throw new NotSupportedException();
        public override IEnumerator GetEnumerator() => throw new NotSupportedException();
        public override Type GetFieldType(int ordinal) => ordinal == 0 ? typeof(string) : typeof(int);
        public override float GetFloat(int ordinal) => throw new NotSupportedException();
        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();
        public override short GetInt16(int ordinal) => throw new NotSupportedException();
        public override int GetInt32(int ordinal) => 1;
        public override long GetInt64(int ordinal) => 1;
        public override string GetString(int ordinal) => "Alice";
        public override int GetValues(object[] values) { values[0] = "Alice"; values[1] = 1; return 2; }
    }
}

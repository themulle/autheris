namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Domain.Common;
using Autheris.Domain.Governance;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1431 Findings #1 and #4: SQL Server MERGE upserts carry <c>WITH (HOLDLOCK)</c> and
/// <see cref="TrustedDocumentStore"/> only translates unique violations to <see cref="TrustedDocumentConcurrentChangeException"/>.
/// </summary>
public sealed class Issue1431PersistenceHoldlockAndCorrectnessTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 3, 6, 0, 0, TimeSpan.Zero);
    private static readonly string SampleHash = new('a', 64);

    [Fact]
    public async Task IdentityStore_SqlServer_MergeStatements_IncludeWithHoldlock()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        conn.ScalarResult = 1;
        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        IIdentityStoreRepository identityRepo = new GovernanceIdentityStoreRepository(repo);

        await identityRepo.UpsertRealmSyncStateAsync("realm-1", T0, T0);
        await identityRepo.IncrementRealmDeprovisionEpochAsync("realm-1");

        var user = new ScimUser(
            Id: "user-1",
            ExternalId: "ext-user-1",
            UserName: "alice",
            DisplayName: "Alice",
            Email: "alice@example.com",
            Active: true,
            DeactivatedAt: null,
            CreatedAt: T0,
            UpdatedAt: T0);
        await identityRepo.UpsertUserAsync(user, "realm-1");

        var group = new ScimGroup(
            Id: "group-1",
            ExternalId: "ext-group-1",
            DisplayName: "Analysts",
            Members: null,
            CreatedAt: T0,
            UpdatedAt: T0);
        await identityRepo.UpsertGroupAsync(group, "realm-1");

        var lockEntry = new ScimLock(
            RealmId: "realm-1",
            UserKey: "user-1",
            Reason: "deprovisioned",
            Source: "scim",
            LockedAt: T0);
        await identityRepo.AddLockAsync(lockEntry);

        var merges = conn.Commands
            .Select(c => c.CommandText)
            .Where(t => t.Contains("MERGE ", StringComparison.OrdinalIgnoreCase))
            .ToList();

        merges.Count.ShouldBe(5);
        merges.ShouldContain(sql => sql.Contains("MERGE INTO dbo.SCIM_REALM_SYNC_STATE WITH (HOLDLOCK)", StringComparison.Ordinal)
                                 && sql.Contains("last_contact_at", StringComparison.Ordinal));
        merges.ShouldContain(sql => sql.Contains("MERGE INTO dbo.SCIM_REALM_SYNC_STATE WITH (HOLDLOCK)", StringComparison.Ordinal)
                                 && sql.Contains("deprovision_epoch", StringComparison.Ordinal));
        merges.ShouldContain(sql => sql.Contains("MERGE INTO dbo.IDENTITY_USERS WITH (HOLDLOCK)", StringComparison.Ordinal));
        merges.ShouldContain(sql => sql.Contains("MERGE INTO dbo.IDENTITY_GROUPS WITH (HOLDLOCK)", StringComparison.Ordinal));
        merges.ShouldContain(sql => sql.Contains("MERGE INTO dbo.IDENTITY_LOCKS WITH (HOLDLOCK)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task RightsAndPoliciesStore_SqlServer_CreateMapping_IncludesWithHoldlock()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        conn.ScalarResult = 1;
        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        IFunctionalRightRepository rightsRepo = new GovernanceFunctionalRightRepository(repo);

        var mapping = new FunctionalRightMapping(
            RealmId: "realm-1",
            GroupOrRole: "GovernanceAdmin",
            FunctionalRight: FunctionalRight.CatalogCurate,
            ApprovedBy: "S-1-5-21-1001-2002-3003-99",
            ApprovedAt: T0,
            RecertClass: "standard",
            CreatedBy: "S-1-5-21-1001-2002-3003-10",
            CreatedAt: T0);

        await rightsRepo.CreateMappingAsync(mapping);

        var mergeSql = conn.Commands
            .Select(c => c.CommandText)
            .Single(t => t.Contains("dbo.FUNCTIONAL_RIGHT_MAPPINGS", StringComparison.Ordinal));
        mergeSql.ShouldContain("MERGE INTO dbo.FUNCTIONAL_RIGHT_MAPPINGS WITH (HOLDLOCK)", Case.Sensitive);
    }

    [Fact]
    public async Task ProfileOwnerGrants_SqlServer_UpsertAssignmentItems_IncludesWithHoldlock()
    {
        using var conn = DialectKit.SqlServer.NewConnection();
        conn.ScalarResult = 1;
        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);
        IProfileAssignmentStore assignmentStore = new GovernanceProfileAssignmentStore(repo);

        var item = new ProfileAssignmentItemRow(
            RequestId: Guid.NewGuid(),
            ItemNo: 1,
            ObjectRef: "sales.public.orders",
            OwnerSid: "S-1-5-21-1001-2002-3003-55",
            OwnerDecision: "PENDING");

        await assignmentStore.UpsertAssignmentItemsAsync(null, [item]);

        var mergeSql = conn.Commands
            .Select(c => c.CommandText)
            .Single(t => t.Contains("dbo.PROFILE_ASSIGNMENT_ITEMS", StringComparison.Ordinal));
        mergeSql.ShouldContain("MERGE dbo.PROFILE_ASSIGNMENT_ITEMS WITH (HOLDLOCK)", Case.Sensitive);
    }

    [Fact]
    public async Task TrustedDocumentStore_ReplaceVersion_AppInsert_NonUniqueDbException_Propagates()
    {
        var expected = new FakeNonUniqueDbException("command timeout");
        using var conn = new FakeTrustedDocDbConnection(
            onNonQuery: sql =>
            {
                if (sql.StartsWith("UPDATE TRUSTED_DOCUMENT_APPS", StringComparison.Ordinal))
                {
                    return 0;
                }

                if (sql.StartsWith("INSERT INTO TRUSTED_DOCUMENT_APPS", StringComparison.Ordinal))
                {
                    throw expected;
                }

                return 1;
            });

        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);

        var thrown = await Should.ThrowAsync<FakeNonUniqueDbException>(() =>
            new GovernanceTrustedDocumentRepository(repo).ReplaceTrustedDocumentVersionAsync("shop", "1.0.0", ["https://app.example.com"], [SampleHash], 5, T0));

        thrown.ShouldBeSameAs(expected);
    }

    [Fact]
    public async Task TrustedDocumentStore_ReplaceVersion_VersionInsert_NonUniqueDbException_Propagates()
    {
        var expected = new FakeNonUniqueDbException("deadlock victim");
        using var conn = new FakeTrustedDocDbConnection(
            onNonQuery: sql =>
            {
                if (sql.StartsWith("INSERT INTO TRUSTED_DOCUMENT_APP_VERSIONS", StringComparison.Ordinal))
                {
                    throw expected;
                }

                return 1;
            });

        var dialect = new SqlServerGovernanceDialect(() => conn);
        await using var repo = new GovernanceRepository(dialect);

        var thrown = await Should.ThrowAsync<FakeNonUniqueDbException>(() =>
            new GovernanceTrustedDocumentRepository(repo).ReplaceTrustedDocumentVersionAsync("shop", "1.0.0", ["https://app.example.com"], [SampleHash], 5, T0));

        thrown.ShouldBeSameAs(expected);
    }

    [Fact]
    public async Task TrustedDocumentStore_ReplaceVersion_UniqueViolation_MapsToConcurrentChangeException()
    {
        using var appInsertConn = new FakeTrustedDocDbConnection(
            onNonQuery: sql =>
            {
                if (sql.StartsWith("UPDATE TRUSTED_DOCUMENT_APPS", StringComparison.Ordinal))
                {
                    return 0;
                }

                if (sql.StartsWith("INSERT INTO TRUSTED_DOCUMENT_APPS", StringComparison.Ordinal))
                {
                    throw new FakeUniqueDbException("duplicate app");
                }

                return 1;
            });
        await using var appRepo = new GovernanceRepository(new FakeUniqueDialect(appInsertConn));

        await Should.ThrowAsync<TrustedDocumentConcurrentChangeException>(() =>
            new GovernanceTrustedDocumentRepository(appRepo).ReplaceTrustedDocumentVersionAsync("shop", "1.0.0", ["https://app.example.com"], [SampleHash], 5, T0));

        using var versionInsertConn = new FakeTrustedDocDbConnection(
            onNonQuery: sql =>
            {
                if (sql.StartsWith("INSERT INTO TRUSTED_DOCUMENT_APP_VERSIONS", StringComparison.Ordinal))
                {
                    throw new FakeUniqueDbException("duplicate version");
                }

                return 1;
            });
        await using var versionRepo = new GovernanceRepository(new FakeUniqueDialect(versionInsertConn));

        await Should.ThrowAsync<TrustedDocumentConcurrentChangeException>(() =>
            new GovernanceTrustedDocumentRepository(versionRepo).ReplaceTrustedDocumentVersionAsync("shop", "1.0.0", ["https://app.example.com"], [SampleHash], 5, T0));
    }

    private sealed class FakeNonUniqueDbException(string message) : DbException(message);

    private sealed class FakeUniqueDbException(string message) : DbException(message);

    private sealed class FakeUniqueDialect(DbConnection connection) : IGovernanceSqlDialect
    {
        public string UpsertAccumulate(GovernanceTable table, ReadOnlySpan<string> keyColumns, ReadOnlySpan<string> setOnInsertColumns, ReadOnlySpan<string> counterColumns) => string.Empty;
        public string UpsertBound(GovernanceTable table, ReadOnlySpan<GovernanceUpsertColumn> columns) => string.Empty;
        public string InsertReturning(string column) => string.Empty;
        public string LockRowsForUpdate => string.Empty;
        public string UtcNow => string.Empty;
        public string JsonValue(string column, string path) => string.Empty;
        public string StringAggregate(string expr, string separator) => string.Empty;
        public string LimitWithoutOrder(int n) => string.Empty;
        public string SelectSql(string postgreSql, string sqlServer) => postgreSql;
        public T Select<T>(T postgreSql, T sqlServer) => postgreSql;
        public bool IsUniqueViolation(DbException ex) => ex is FakeUniqueDbException;
        public bool IsTransient(DbException ex) => false;
        public IParameterBudgetProvider ParameterBudget => DatabaseParameterBudgetProvider.Instance;
        public DbConnection CreateConnection() => connection;
    }

    private sealed class FakeTrustedDocDbConnection(Func<string, int> onNonQuery) : DbConnection
    {
        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "fake";
        public override string DataSource => "fake";
        public override string ServerVersion => "1.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        public override Task OpenAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new FakeDbTransaction(this);
        protected override DbCommand CreateDbCommand() => new FakeDbCommand(this, onNonQuery);

        private sealed class FakeDbTransaction(DbConnection connection) : DbTransaction
        {
            public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
            protected override DbConnection DbConnection => connection;
            public override void Commit() { }
            public override void Rollback() { }
        }

        private sealed class FakeDbCommand(DbConnection connection, Func<string, int> onNonQuery) : DbCommand
        {
            private readonly FakeParameterCollection _parameters = new();
            [AllowNull]
            public override string CommandText { get; set; } = string.Empty;
            public override int CommandTimeout { get; set; }
            public override CommandType CommandType { get; set; }
            public override bool DesignTimeVisible { get; set; }
            public override UpdateRowSource UpdatedRowSource { get; set; }
            protected override DbConnection? DbConnection { get; set; } = connection;
            protected override DbParameterCollection DbParameterCollection => _parameters;
            protected override DbTransaction? DbTransaction { get; set; }
            public override void Cancel() { }
            public override void Prepare() { }
            protected override DbParameter CreateDbParameter() => new FakeDbParameter();
            public override int ExecuteNonQuery() => onNonQuery(CommandText);

            public override object? ExecuteScalar()
            {
                if (CommandText.Contains("QUOTED_IDENTIFIER", StringComparison.OrdinalIgnoreCase))
                {
                    return 1;
                }

                if (CommandText.StartsWith("SELECT COUNT(*)", StringComparison.OrdinalIgnoreCase))
                {
                    return 0;
                }

                return null;
            }

            protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => new DataTable().CreateDataReader();
        }

        private sealed class FakeDbParameter : DbParameter
        {
            public override DbType DbType { get; set; }
            public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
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
            private readonly List<DbParameter> _items = [];
            public override int Count => _items.Count;
            public override object SyncRoot => ((ICollection)_items).SyncRoot;
            public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
            public override void AddRange(Array values) { foreach (var v in values) _items.Add((DbParameter)v); }
            public override void Clear() => _items.Clear();
            public override bool Contains(object value) => _items.Contains((DbParameter)value);
            public override bool Contains(string value) => IndexOf(value) >= 0;
            public override void CopyTo(Array array, int index) => ((ICollection)_items).CopyTo(array, index);
            public override IEnumerator GetEnumerator() => _items.GetEnumerator();
            public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
            public override int IndexOf(string parameterName) => _items.FindIndex(p => string.Equals(p.ParameterName, parameterName, StringComparison.OrdinalIgnoreCase));
            public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
            public override void Remove(object value) => _items.Remove((DbParameter)value);
            public override void RemoveAt(int index) => _items.RemoveAt(index);
            public override void RemoveAt(string parameterName) { var i = IndexOf(parameterName); if (i >= 0) RemoveAt(i); }
            protected override DbParameter GetParameter(int index) => _items[index];
            protected override DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
            protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
            protected override void SetParameter(string parameterName, DbParameter value) { var i = IndexOf(parameterName); if (i >= 0) _items[i] = value; else _items.Add(value); }
        }
    }
}

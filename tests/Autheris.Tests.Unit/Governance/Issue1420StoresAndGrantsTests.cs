namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Ownership;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Procedures;
using Autheris.Tests.Unit.ConsentRequests;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1420 Findings 7 &amp; 8: deterministic sorted <c>includeGroups</c> truncation flag on
/// <c>GET /api/v1/consents/grants</c> and SQL Server upsert/insert concurrency hardening.
/// </summary>
public sealed class Issue1420StoresAndGrantsTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly Sid ActorSid = new("S-1-5-21-1001-2002-3003-20");
    private static readonly DateTimeOffset T0 = new(2026, 12, 3, 2, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task ConsentApi_ListGrants_IncludeGroups_SortsDeterministically_TruncatesAt256_AndSetsTruncatedFlag()
    {
        await using var harness = ConsentApiTestHarness.Create();
        var sids = Enumerable.Range(1, 300)
            .Reverse()
            .Select(i => $"S-1-5-21-9000-{i:D4}")
            .ToArray();

        // Grant on S-1-5-21-9000-0001 (lowest alphabetically, always retained after sorting).
        var keptGroupGrant = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = new TableIdentifier("sales", "public", "orders"),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.Group,
            GranteeSid = new Sid("S-1-5-21-9000-0001"),
            ValidFrom = ConsentApiTestHarness.FixedNow.AddDays(-1),
            ValidTo = ConsentApiTestHarness.FixedNow.AddDays(30),
            TenantId = TenantA
        };
        // Grant on S-1-5-21-9000-0300 (beyond first 255 sorted groups + userSid).
        var truncatedGroupGrant = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = new TableIdentifier("sales", "public", "orders"),
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.Group,
            GranteeSid = new Sid("S-1-5-21-9000-0300"),
            ValidFrom = ConsentApiTestHarness.FixedNow.AddDays(-1),
            ValidTo = ConsentApiTestHarness.FixedNow.AddDays(30),
            TenantId = TenantA
        };
        harness.Store.Consents.Add(keptGroupGrant);
        harness.Store.Consents.Add(truncatedGroupGrant);

        var caller = ConsentApiTestHarness.BuildPrincipal(
            mode: "user",
            tenantId: "tenant-a",
            subjectOrClient: "S-1-USER-MAIN",
            roles: ["reader"],
            groupSids: sids);

        var response = await harness.ListGrantsAsync(caller, includeGroups: true);
        response.StatusCode.ShouldBe(200);
        var json = response.ReadJson();
        json.GetProperty("groupsTruncated").GetBoolean().ShouldBeTrue();
        var ids = json.GetProperty("items").EnumerateArray().Select(e => e.GetProperty("id").GetGuid()).ToList();
        ids.ShouldContain(keptGroupGrant.Id);
        ids.ShouldNotContain(truncatedGroupGrant.Id);
    }

    [Fact]
    public async Task SqlServerStores_ProcedureUpsertUsesMergeHoldlock_AndDeputyInsertMapsUniqueViolation()
    {
        using var procConn = DialectKit.SqlServer.NewConnection();
        procConn.ScalarResult = 1;
        var sqlServerDialect = new SqlServerGovernanceDialect(() => procConn);
        await using var procRepo = new GovernanceRepository(sqlServerDialect);
        var procStore = new ProcedureDefinitionStore(procRepo, sqlServerDialect);

        await procStore.UpsertAsync(new SyncedProcedureDefinition(
            TenantId: TenantA,
            Name: "orders_proc",
            YamlContent: "name: orders_proc",
            YamlHash: "hash1",
            DdlHash: null,
            ProductSchema: "sales",
            ProductName: "orders_proc",
            ProcedureName: "dbo.orders_proc",
            DataSource: "demo",
            Origin: "git",
            State: SyncedProcedureStates.Active,
            CommitSha: "abc123",
            CreatedAt: T0,
            UpdatedAt: T0));

        var mergeSql = procConn.Commands
            .Select(c => c.CommandText)
            .Single(t => t.Contains("dbo.PROCEDURE_DEFINITIONS", StringComparison.Ordinal));
        mergeSql.ShouldContain("MERGE dbo.PROCEDURE_DEFINITIONS WITH (HOLDLOCK)", Case.Sensitive);

        // Verify DeputyRelationStore emits WITH (UPDLOCK, HOLDLOCK) on SQL Server check and maps unique violations to false.
        using var depConn = new RecordingSqlServerConnection();
        var depDialect = new SqlServerGovernanceDialect(() => depConn);
        await using var depRepo = new GovernanceRepository(depDialect);
        var depStore = new DeputyRelationStore(depRepo, depDialect);
        var rel = new DeputyRelation
        {
            Id = Guid.NewGuid(),
            TenantId = TenantA,
            Source = "workday",
            ExternalId = "ext-1",
            PrincipalRef = "alice@corp",
            PrincipalKey = "alice@corp",
            DeputyRef = "bob@corp",
            DeputyKey = "bob@corp",
            ValidFrom = T0,
            ValidTo = T0.AddDays(7),
            CreatedBy = ActorSid,
            CreatedAt = T0
        };
        await depStore.ApplyAsync(TenantA, new DeputyRelationChanges([rel], [], []), []);
        depConn.RecordedSql
            .Any(t => t.Contains("WITH (UPDLOCK, HOLDLOCK)", StringComparison.Ordinal))
            .ShouldBeTrue();

        var conflictConn = new RecordingSqlServerConnection(throwOnInsert: true);
        var conflictDialect = new UniqueConflictDialect(conflictConn);
        await using var conflictRepo = new GovernanceRepository(conflictDialect);
        var conflictStore = new DeputyRelationStore(conflictRepo, conflictDialect);
        var applied = await conflictStore.ApplyAsync(TenantA, new DeputyRelationChanges([rel], [], []), []);
        applied.ShouldBeFalse();
    }

    private sealed class UniqueConflictDialect(DbConnection conn) : IGovernanceSqlDialect
    {
        public string Upsert(GovernanceTable table, ReadOnlySpan<string> keyColumns, ReadOnlySpan<string> valueColumns) => string.Empty;
        public string UpsertAccumulate(GovernanceTable table, ReadOnlySpan<string> keyColumns, ReadOnlySpan<string> setOnInsertColumns, ReadOnlySpan<string> counterColumns) => string.Empty;
        public string InsertReturning(string column) => string.Empty;
        public string LockRowsForUpdate => string.Empty;
        public string UtcNow => string.Empty;
        public string JsonValue(string column, string path) => string.Empty;
        public string StringAggregate(string expr, string separator) => string.Empty;
        public string LimitWithoutOrder(int n) => string.Empty;
        public bool IsUniqueViolation(DbException ex) => ex is FakeUniqueDbException;
        public bool IsTransient(DbException ex) => false;
        public IParameterBudgetProvider ParameterBudget => DatabaseParameterBudgetProvider.Instance;
        public DbConnection CreateConnection() => conn;
    }

    private sealed class FakeUniqueDbException() : DbException("unique violation");

    private sealed class RecordingSqlServerConnection(bool throwOnInsert = false) : DbConnection
    {
        public List<string> RecordedSql { get; } = [];
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "test";
        public override string DataSource => "test";
        public override string ServerVersion => "1.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        public override Task OpenAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new NoOpTx(this);
        protected override DbCommand CreateDbCommand() => new RecordingCmd(RecordedSql, throwOnInsert);

        private sealed class NoOpTx(DbConnection c) : DbTransaction
        {
            public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
            protected override DbConnection DbConnection => c;
            public override void Commit() { }
            public override void Rollback() { }
        }

        private sealed class RecordingCmd(List<string> recorded, bool throwOnInsert) : DbCommand
        {
            [System.Diagnostics.CodeAnalysis.AllowNull]
            public override string CommandText { get; set; } = string.Empty;
            public override int CommandTimeout { get; set; }
            public override CommandType CommandType { get; set; }
            public override bool DesignTimeVisible { get; set; }
            public override UpdateRowSource UpdatedRowSource { get; set; }
            protected override DbConnection? DbConnection { get; set; }
            protected override DbParameterCollection DbParameterCollection { get; } = new ParamList();
            protected override DbTransaction? DbTransaction { get; set; }
            public override void Cancel() { }
            public override void Prepare() { }
            public override int ExecuteNonQuery()
            {
                recorded.Add(CommandText);
                if (throwOnInsert && CommandText.StartsWith("INSERT INTO ", StringComparison.OrdinalIgnoreCase))
                {
                    throw new FakeUniqueDbException();
                }

                return 1;
            }
            public override object? ExecuteScalar()
            {
                recorded.Add(CommandText);
                return CommandText.Contains("QUOTED_IDENTIFIER", StringComparison.OrdinalIgnoreCase) ? 1 : 0L;
            }
            protected override DbParameter CreateDbParameter() => new SimpleParam();
            protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => new DataTable().CreateDataReader();

            private sealed class SimpleParam : DbParameter
            {
                public override DbType DbType { get; set; }
                public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
                public override bool IsNullable { get; set; }
                [System.Diagnostics.CodeAnalysis.AllowNull]
                public override string ParameterName { get; set; } = string.Empty;
                public override int Size { get; set; }
                [System.Diagnostics.CodeAnalysis.AllowNull]
                public override string SourceColumn { get; set; } = string.Empty;
                public override bool SourceColumnNullMapping { get; set; }
                public override object? Value { get; set; }
                public override void ResetDbType() { }
            }

            private sealed class ParamList : DbParameterCollection
            {
                private readonly List<DbParameter> _items = [];
                public override int Count => _items.Count;
                public override object SyncRoot => this;
                public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
                public override void AddRange(Array values) { foreach (var v in values) Add(v!); }
                public override void Clear() => _items.Clear();
                public override bool Contains(object value) => _items.Contains((DbParameter)value);
                public override bool Contains(string value) => IndexOf(value) >= 0;
                public override void CopyTo(Array array, int index) => ((System.Collections.ICollection)_items).CopyTo(array, index);
                public override System.Collections.IEnumerator GetEnumerator() => _items.GetEnumerator();
                public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
                public override int IndexOf(string parameterName) => _items.FindIndex(p => string.Equals(p.ParameterName, parameterName, StringComparison.OrdinalIgnoreCase));
                public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
                public override void Remove(object value) => _items.Remove((DbParameter)value);
                public override void RemoveAt(int index) => _items.RemoveAt(index);
                public override void RemoveAt(string parameterName) { var i = IndexOf(parameterName); if (i >= 0) RemoveAt(i); }
                protected override DbParameter GetParameter(int index) => _items[index];
                protected override DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
                protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
                protected override void SetParameter(string parameterName, DbParameter value) => _items[IndexOf(parameterName)] = value;
            }
        }
    }
}

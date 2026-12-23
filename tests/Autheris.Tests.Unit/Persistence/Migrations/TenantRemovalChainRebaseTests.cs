using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Audit;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Migrations;

/// <summary>
/// Issue #1851, decision C2: governance step 0004 verifies the legacy audit and grant-record chains before it drops their tenant column
/// (fail closed, nothing executed), persists the verified heads, and the first start anchors them in one chain rebase genesis entry.
/// </summary>
[Trait("Category", "Security")]
public sealed class TenantRemovalChainRebaseTests
{
    private static readonly byte[] Key = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    private const string Tenant = "tenant-a";

    [Fact]
    public void LegacyAuditCanonicalizerV2_MatchesTheV150Golden()
    {
        // Literal golden of the legacy layout (HMAC-SHA256 with 32 zero bytes over "v2|1|<id>|GENESIS_..|...|{}|tenant-a"), computed
        // independently before the tenant removal: the conversion must recompute the stored legacy hashes exactly.
        var hash = LegacyAuditCanonicalizerV2.ComputeEntryHash(
            new byte[32], 1, "00000000-0000-0000-0000-000000000001", AuditChainEngine.AuditGenesisHash,
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), "auth.succeeded", "S-1-5-21-1", "dbo.Users", null, "ALLOW", "trace-1", "{}", "tenant-a");

        hash.ShouldBe("607FFE72122C4B28E1A646F736DAA35F8224A7B2C5C985791182D55D00A16482");
    }

    [Fact]
    public async Task Step0004_BrokenAuditChain_FailsClosed()
    {
        var rows = LegacyAuditChain(3);
        rows[1] = rows[1] with { DetailsJson = "{\"changed\":\"after-the-fact\"}" };
        var db = new ScriptedDb { Tables = { ["FROM AUDIT_LOG_ENTRIES"] = AuditTable(rows, withTenant: true) } };

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => ApplyStep0004Async(db));

        ex.Code.ShouldBe(LegacyChainPrecondition.ErrorCode);
        ex.Message.ShouldContain("audit chain");
        AssertNoRowData(ex.Message, rows.SelectMany(r => new[] { r.Id, r.EntryHash, r.PrevHash, r.DetailsJson, r.TraceId }));
        db.NonQueries.ShouldBeEmpty("the step must not execute any statement when a legacy chain does not verify");
    }

    [Fact]
    public async Task Step0004_BrokenGrantChain_FailsClosed()
    {
        var records = LegacyGrantChain(2);
        records[1] = records[1] with { RecordHash = new string('a', 64) };
        var db = new ScriptedDb { Tables = { ["FROM GRANT_RECORDS"] = GrantTable(records) } };

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => ApplyStep0004Async(db));

        ex.Code.ShouldBe(LegacyChainPrecondition.ErrorCode);
        ex.Message.ShouldContain("grant-record chain");
        AssertNoRowData(ex.Message, records.SelectMany(r => new[] { r.Id.ToString("D"), r.RecordHash, r.PrevHash, r.GranteeRef, Tenant }));
        db.NonQueries.ShouldBeEmpty("the step must not execute any statement when a legacy chain does not verify");
    }

    [Fact]
    public async Task Step0004_IntactChains_PersistVerifiedHeadsAfterTheStatements()
    {
        var auditRows = LegacyAuditChain(3);
        var grants = LegacyGrantChain(2);
        var db = new ScriptedDb
        {
            Tables =
            {
                ["FROM AUDIT_LOG_ENTRIES"] = AuditTable(auditRows, withTenant: true),
                ["FROM GRANT_RECORDS"] = GrantTable(grants)
            }
        };

        await ApplyStep0004Async(db);

        var heads = db.NonQueries.Where(c => c.Sql.StartsWith("INSERT INTO legacy_chain_heads", StringComparison.Ordinal)).ToList();
        heads.Count.ShouldBe(2);
        db.NonQueries.IndexOf(heads[0]).ShouldBeGreaterThan(0, "the heads are stored after the step statements");
        heads[0].Parameters["@label"].ShouldBe(AuditChainRebase.AuditChainLabel);
        heads[0].Parameters["@seq"].ShouldBe(3L);
        heads[0].Parameters["@hash"].ShouldBe(auditRows[2].EntryHash);
        heads[1].Parameters["@label"].ShouldBe(AuditChainRebase.GrantChainLabelPrefix + Tenant);
        heads[1].Parameters["@seq"].ShouldBe(2L);
        heads[1].Parameters["@hash"].ShouldBe(grants[1].RecordHash);
    }

    [Fact]
    public async Task Step0004_FreshDatabaseWithoutAuditKey_MigratesWithoutLegacyHeads()
    {
        // A fresh install (Development without a configured audit HMAC key) has neither audit nor grant-record rows: there is no legacy
        // chain to verify, so the step runs its statements and records no heads.
        var db = new ScriptedDb();

        await ApplyStep0004Async(db, auditHmacKey: null);

        db.NonQueries.ShouldNotBeEmpty("the step statements must run on an empty governance database");
        db.NonQueries.ShouldNotContain(c => c.Sql.StartsWith("INSERT INTO legacy_chain_heads", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Step0004_LegacyRowsWithoutTheirAuditKey_FailClosed()
    {
        // Rows written under one key never verify without it (for example a development database whose process-ephemeral key is gone).
        var rows = LegacyAuditChain(2);
        var db = new ScriptedDb { Tables = { ["FROM AUDIT_LOG_ENTRIES"] = AuditTable(rows, withTenant: true) } };

        var ex = await Should.ThrowAsync<GovernanceSchemaDriftException>(() => ApplyStep0004Async(db, auditHmacKey: null));

        ex.Code.ShouldBe(LegacyChainPrecondition.ErrorCode);
        db.NonQueries.ShouldBeEmpty("the step must not execute any statement when a legacy chain does not verify");
    }

    [Fact]
    public async Task StepStatements_RunWithTheStepCommandTimeout()
    {
        var db = new ScriptedDb();
        var step = SqlMigrationStep.Parse("postgresql", 7, "long_rebuild", "CREATE INDEX ix_a ON t(a);\nCREATE INDEX ix_b ON t(b);", "{\"ops\":[]}").ToMigrationStep();
        await using var connection = new ScriptedConnection(db);
        await using var tx = await connection.BeginTransactionAsync();

        await step.Apply(new MigrationContext(connection, tx, null, CancellationToken.None) { CommandTimeoutSeconds = 900 });

        db.NonQueryTimeouts.ShouldNotBeEmpty();
        db.NonQueryTimeouts.ShouldAllBe(t => t == 900);
    }

    [Fact]
    public async Task OtherStepWithVersion4_DoesNotRunTheTenantRemovalPreconditions()
    {
        // A retired step family reused version 4 for another step: only the tenant-removal step itself verifies the legacy chains.
        var rows = LegacyAuditChain(2);
        rows[1] = rows[1] with { DetailsJson = "{\"changed\":\"after-the-fact\"}" };
        var db = new ScriptedDb { Tables = { ["FROM AUDIT_LOG_ENTRIES"] = AuditTable(rows, withTenant: true) } };
        var step = SqlMigrationStep.Parse("postgresql", SqlMigrationStep.TenantRemovalStepVersion, "legacy_other_step", "SELECT 1;", "{\"ops\":[]}").ToMigrationStep();
        await using var connection = new ScriptedConnection(db);
        await using var tx = await connection.BeginTransactionAsync();

        await step.Apply(new MigrationContext(connection, tx, null, CancellationToken.None) { AuditHmacKey = Key });

        db.NonQueries.ShouldNotBeEmpty("the statements of the other step run without the tenant-removal preconditions");
    }

    [Fact]
    public async Task AuditRebase_GenesisRecordsVerifiedLegacyHeads()
    {
        var legacy = LegacyAuditChain(2);
        var grants = LegacyGrantChain(1);
        var legacyHeads = new[]
        {
            new LegacyChainHead(AuditChainRebase.AuditChainLabel, 2, legacy[1].EntryHash),
            new LegacyChainHead(AuditChainRebase.GrantChainLabelPrefix + Tenant, 1, grants[0].RecordHash)
        };
        var db = new ScriptedDb
        {
            Tables =
            {
                ["FROM legacy_chain_heads"] = HeadsTable(legacyHeads, genesisSeq: null),
                ["SELECT entry_hash, seq"] = TailTable(legacy[1].EntryHash, 2)
            }
        };
        var repo = new GovernanceRepository(
            new PostgreSqlGovernanceDialect(() => new ScriptedConnection(db)),
            options: Options.Create(new GatewayOptions()),
            auditAnchorStore: new InMemoryAuditChainAnchorStore());
        var key = new GovernanceAuditPurgeKeyProvider(repo).GetAuditHmacKey()!;

        await repo.WriteAuditChainRebaseGenesisAsync(CancellationToken.None);

        var insert = db.NonQueries.Single(c => c.Sql.Contains("AUDIT_LOG_ENTRIES", StringComparison.OrdinalIgnoreCase) && c.Sql.TrimStart().StartsWith("INSERT", StringComparison.OrdinalIgnoreCase));
        insert.Parameters["@event0"].ShouldBe(AuditEventTypes.AuditChainRebased);
        Convert.ToInt64(insert.Parameters["@seq0"], CultureInfo.InvariantCulture).ShouldBe(3);
        insert.Parameters["@prev0"].ShouldBe(AuditChainRebase.ComputeGenesisPrevHash(key, legacyHeads));
        var details = (string)insert.Parameters["@det0"]!;
        details.ShouldContain(legacy[1].EntryHash);
        details.ShouldContain(grants[0].RecordHash);
        details.ShouldContain(AuditChainRebase.GrantChainLabelPrefix + Tenant);
        var mark = db.NonQueries.Single(c => c.Sql.StartsWith("UPDATE legacy_chain_heads", StringComparison.Ordinal));
        mark.Parameters["@genesis"].ShouldBe(3L);

        // The integrity check verifies from the genesis on; the legacy entries (not recomputable with the current layout) are accepted as
        // verified at migration only while the stored legacy head matches the verified one.
        var genesis = new AuditRow(
            (string)insert.Parameters["@id0"]!, (string)insert.Parameters["@occ0"]!, AuditEventTypes.AuditChainRebased, (string)insert.Parameters["@actor0"]!,
            (string)insert.Parameters["@target0"]!, null, (string)insert.Parameters["@dec0"]!, (string)insert.Parameters["@trace0"]!, details,
            (string)insert.Parameters["@prev0"]!, (string)insert.Parameters["@hash0"]!, 3);
        var state = new AuditChainRebaseState(AuditChainRebase.Sort(legacyHeads), 3);
        var scanned = legacy.Append(genesis).ToList();

        var intact = await VerifyAsync(scanned, key, state);
        intact.Success.ShouldBeTrue();
        intact.LegacyThroughSeq.ShouldBe(2);

        (await VerifyAsync(scanned, key, rebase: null)).Success.ShouldBeFalse("without the rebase the legacy entries do not verify");
        var tamperedHeads = new AuditChainRebaseState([legacyHeads[0], legacyHeads[1] with { LastHash = new string('b', 64) }], 3);
        (await VerifyAsync(scanned, key, tamperedHeads)).Success.ShouldBeFalse("the genesis anchors exactly the verified heads");
        var movedLegacyHead = new AuditChainRebaseState([legacyHeads[0] with { LastHash = legacy[0].EntryHash }, legacyHeads[1]], 3);
        (await VerifyAsync(scanned, key, movedLegacyHead)).Success.ShouldBeFalse("the stored legacy head must match the head verified at migration");

        // Written once: a recorded genesis is never written again.
        db.Tables["FROM legacy_chain_heads"] = HeadsTable(legacyHeads, genesisSeq: 3);
        db.NonQueries.Clear();
        await repo.WriteAuditChainRebaseGenesisAsync(CancellationToken.None);
        db.NonQueries.ShouldBeEmpty();
    }

    [Fact]
    public void GrantChain_LegacyRecordsUpToTheVerifiedHead_AreNotRecomputed()
    {
        var legacy = LegacyGrantChain(2);
        var signer = new AcceptingSigner();
        var head = new LegacyChainHead(AuditChainRebase.GrantChainLabelPrefix + Tenant, 2, legacy[1].RecordHash);
        var next = Record(3, legacy[1].RecordHash);
        next = next with { RecordHash = GrantRecordChain.ComputeRecordHash(next) };
        IReadOnlyList<GrantRecord> chain = [.. legacy, next];

        GrantRecordChain.VerifyOrderedRecords(chain, signer).IsValid.ShouldBeFalse("legacy records do not verify with the current layout");
        GrantRecordChain.VerifyOrderedRecords(chain, signer, head).IsValid.ShouldBeTrue();
        GrantRecordChain.VerifyOrderedRecords(chain, signer, head with { LastHash = legacy[0].RecordHash }).IsValid.ShouldBeFalse();
        GrantRecordChain.VerifyOrderedRecords([legacy[0]], signer, head).IsValid.ShouldBeFalse("the chain must reach the verified legacy head");
    }

    private static Task ApplyStep0004Async(ScriptedDb db) => ApplyStep0004Async(db, Key);

    private static async Task ApplyStep0004Async(ScriptedDb db, byte[]? auditHmacKey)
    {
        var step = SqlMigrationStep.LoadEmbedded("postgresql").Single(s => s.Version == SqlMigrationStep.TenantRemovalStepVersion && s.Name == SqlMigrationStep.TenantRemovalStepName).ToMigrationStep();
        await using var connection = new ScriptedConnection(db);
        await using var tx = await connection.BeginTransactionAsync();
        await step.Apply(new MigrationContext(connection, tx, null, CancellationToken.None) { AuditHmacKey = auditHmacKey });
    }

    private static async Task<AuditChainVerificationResult> VerifyAsync(IReadOnlyList<AuditRow> rows, byte[] key, AuditChainRebaseState? rebase)
    {
        using var table = AuditTable(rows, withTenant: false);
        await using var reader = table.CreateDataReader();
        return await AuditSqlCore.VerifyAuditRowsAsync(reader, null, null, 0, string.Empty, key, _ => { }, CancellationToken.None, rebase);
    }

    private static void AssertNoRowData(string message, IEnumerable<string> values)
    {
        foreach (var value in values.Where(v => v.Length > 3))
        {
            message.ShouldNotContain(value);
        }
    }

    private static List<AuditRow> LegacyAuditChain(int count)
    {
        var rows = new List<AuditRow>();
        var prev = AuditChainEngine.AuditGenesisHash;
        for (var seq = 1L; seq <= count; seq++)
        {
            var id = Guid.NewGuid().ToString();
            var occurredAt = new DateTimeOffset(2026, 3, 1, 8, 0, (int)seq, TimeSpan.Zero);
            var details = "{\"n\":" + seq.ToString(CultureInfo.InvariantCulture) + "}";
            var trace = "trace-" + seq.ToString(CultureInfo.InvariantCulture);
            var hash = LegacyAuditCanonicalizerV2.ComputeEntryHash(
                Key, seq, id, prev, occurredAt, "CONSENT_GRANTED", "S-1-5-21-7", "dbo.Orders", null, "ALLOW", trace, details, Tenant);
            rows.Add(new AuditRow(id, occurredAt.ToString("O", CultureInfo.InvariantCulture), "CONSENT_GRANTED", "S-1-5-21-7", "dbo.Orders", null, "ALLOW", trace, details, prev, hash, seq));
            prev = hash;
        }

        return rows;
    }

    private static List<GrantRecord> LegacyGrantChain(int count)
    {
        var records = new List<GrantRecord>();
        var prev = GrantRecordChain.GenesisHash;
        for (var seq = 1L; seq <= count; seq++)
        {
            var record = Record(seq, prev);
            record = record with { RecordHash = LegacyGrantRecordCanonicalizerV1.ComputeRecordHash(record, Tenant) };
            records.Add(record);
            prev = record.RecordHash;
        }

        return records;
    }

    private static GrantRecord Record(long seq, string prevHash)
    {
        var at = new DateTimeOffset(2026, 3, 2, 9, 0, (int)seq, TimeSpan.Zero);
        return new GrantRecord(
            seq, Guid.NewGuid(), GrantRecordType.Issued, Guid.NewGuid(), null, ConsentGrantSource.ConsentRequest, null, "USER", "S-1-5-21-9",
            "obj-" + seq.ToString(CultureInfo.InvariantCulture), "{}", null, null, "S-1-5-21-1", "{}", at, at, prevHash, Signature: "sig", KeyId: "k1");
    }

    private static DataTable AuditTable(IEnumerable<AuditRow> rows, bool withTenant)
    {
        var table = new DataTable();
        foreach (var name in new[] { "id", "occurred_at", "event_type", "actor_sid", "target_table", "target_column", "decision", "trace_id", "details_json", "prev_hash", "entry_hash" })
        {
            table.Columns.Add(name, typeof(string));
        }

        table.Columns.Add("seq", typeof(long));
        if (withTenant)
        {
            table.Columns.Add("tenant_id", typeof(string));
        }

        foreach (var r in rows)
        {
            object?[] values = [r.Id, r.OccurredAt, r.EventType, r.ActorSid, r.TargetTable, (object?)r.TargetColumn ?? DBNull.Value, r.Decision, r.TraceId, r.DetailsJson, r.PrevHash, r.EntryHash, r.Seq];
            table.Rows.Add(withTenant ? [.. values, Tenant] : values);
        }

        return table;
    }

    private static DataTable GrantTable(IEnumerable<GrantRecord> records)
    {
        var table = new DataTable();
        table.Columns.Add("tenant_id", typeof(string));
        table.Columns.Add("seq", typeof(long));
        foreach (var name in new[]
        {
            "id", "record_type", "consent_id", "request_id", "grant_source", "profile_assignment_id", "grantee_type", "grantee_ref", "object_id",
            "scope_json", "valid_from", "valid_until", "requested_by", "decision_json", "decided_at", "recorded_at", "prev_hash", "record_hash", "signature", "key_id"
        })
        {
            table.Columns.Add(name, typeof(string));
        }

        foreach (var r in records)
        {
            table.Rows.Add(
                Tenant, r.Seq, r.Id.ToString("D"), GrantRecordCanonicalizer.ToSqlString(r.RecordType), (object?)r.ConsentId?.ToString("D") ?? DBNull.Value,
                DBNull.Value, r.GrantSource.ToSqlString(), DBNull.Value, r.GranteeType, r.GranteeRef, r.ObjectId, r.ScopeJson, DBNull.Value, DBNull.Value,
                r.RequestedBy, r.DecisionJson, r.DecidedAt.ToString("O", CultureInfo.InvariantCulture), r.RecordedAt.ToString("O", CultureInfo.InvariantCulture),
                r.PrevHash, r.RecordHash, r.Signature, r.KeyId);
        }

        return table;
    }

    private static DataTable HeadsTable(IEnumerable<LegacyChainHead> heads, long? genesisSeq)
    {
        var table = new DataTable();
        table.Columns.Add("chain_label", typeof(string));
        table.Columns.Add("last_seq", typeof(long));
        table.Columns.Add("last_hash", typeof(string));
        table.Columns.Add("genesis_seq", typeof(long));
        foreach (var head in heads)
        {
            table.Rows.Add(head.Label, head.LastSeq, head.LastHash, genesisSeq.HasValue ? genesisSeq.Value : (object)DBNull.Value);
        }

        return table;
    }

    private static DataTable TailTable(string hash, long seq)
    {
        var table = new DataTable();
        table.Columns.Add("entry_hash", typeof(string));
        table.Columns.Add("seq", typeof(long));
        table.Rows.Add(hash, seq);
        return table;
    }

    private sealed record AuditRow(
        string Id, string OccurredAt, string EventType, string ActorSid, string TargetTable, string? TargetColumn, string Decision, string TraceId,
        string DetailsJson, string PrevHash, string EntryHash, long Seq);

    private sealed class AcceptingSigner : IGrantRecordSigner
    {
        public string ActiveKeyId => "k1";

        public void EnsureSigningKeyAvailable() { }

        public GrantSignatureResult Sign(ReadOnlySpan<byte> data) => new("sig", "k1");

        public bool Verify(ReadOnlySpan<byte> data, string signatureBase64, string keyId) => signatureBase64 == "sig";
    }

    /// <summary>Scripted database: readers are served by the first table whose key the command text contains; every non-query is recorded.</summary>
    private sealed class ScriptedDb
    {
        public Dictionary<string, DataTable> Tables { get; } = new(StringComparer.Ordinal);

        public List<(string Sql, Dictionary<string, object?> Parameters)> NonQueries { get; } = [];

        public List<int> NonQueryTimeouts { get; } = [];

        public DataTable Serve(string sql) =>
            Tables.FirstOrDefault(t => sql.Contains(t.Key, StringComparison.OrdinalIgnoreCase)).Value?.Copy() ?? new DataTable();
    }

    private sealed class ScriptedConnection(ScriptedDb db) : DbConnection
    {
        private ConnectionState _state = ConnectionState.Closed;

        public ScriptedDb Db => db;

        [AllowNull] public override string ConnectionString { get => string.Empty; set { } }

        public override string Database => "scripted";

        public override string DataSource => "scripted";

        public override string ServerVersion => "1";

        public override ConnectionState State => _state;

        public override void ChangeDatabase(string databaseName) { }

        public override void Close() => _state = ConnectionState.Closed;

        public override void Open() => _state = ConnectionState.Open;

        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new ScriptedTransaction(this);

        protected override DbCommand CreateDbCommand() => new ScriptedCommand(this);
    }

    private sealed class ScriptedTransaction(ScriptedConnection connection) : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;

        protected override DbConnection DbConnection => connection;

        public override void Commit() { }

        public override void Rollback() { }
    }

    private sealed class ScriptedCommand(ScriptedConnection connection) : DbCommand
    {
        private readonly ScriptedParameters _parameters = new();

        [AllowNull] public override string CommandText { get; set; } = string.Empty;

        public override int CommandTimeout { get; set; } = 30;

        public override CommandType CommandType { get; set; }

        public override bool DesignTimeVisible { get; set; }

        public override UpdateRowSource UpdatedRowSource { get; set; }

        protected override DbConnection? DbConnection { get => connection; set { } }

        protected override DbParameterCollection DbParameterCollection => _parameters;

        protected override DbTransaction? DbTransaction { get; set; }

        public override void Cancel() { }

        public override int ExecuteNonQuery()
        {
            connection.Db.NonQueryTimeouts.Add(CommandTimeout);
            connection.Db.NonQueries.Add((CommandText, _parameters.Items.ToDictionary(p => p.ParameterName, p => p.Value, StringComparer.Ordinal)));
            return 1;
        }

        public override object? ExecuteScalar() => 0L;

        public override void Prepare() { }

        protected override DbParameter CreateDbParameter() => new ScriptedParameter();

        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => connection.Db.Serve(CommandText).CreateDataReader();
    }

    private sealed class ScriptedParameter : DbParameter
    {
        public override DbType DbType { get; set; }

        public override ParameterDirection Direction { get; set; }

        public override bool IsNullable { get; set; }

        [AllowNull] public override string ParameterName { get; set; } = string.Empty;

        public override int Size { get; set; }

        [AllowNull] public override string SourceColumn { get; set; } = string.Empty;

        public override bool SourceColumnNullMapping { get; set; }

        public override object? Value { get; set; }

        public override void ResetDbType() { }
    }

    private sealed class ScriptedParameters : DbParameterCollection
    {
        public List<DbParameter> Items { get; } = [];

        public override int Count => Items.Count;

        public override object SyncRoot => Items;

        public override int Add(object value)
        {
            Items.Add((DbParameter)value);
            return Items.Count - 1;
        }

        public override void AddRange(Array values)
        {
            foreach (var value in values)
            {
                Add(value);
            }
        }

        public override void Clear() => Items.Clear();

        public override bool Contains(object value) => Items.Contains((DbParameter)value);

        public override bool Contains(string value) => Items.Any(p => p.ParameterName == value);

        public override void CopyTo(Array array, int index) => ((ICollection)Items).CopyTo(array, index);

        public override IEnumerator GetEnumerator() => Items.GetEnumerator();

        public override int IndexOf(object value) => Items.IndexOf((DbParameter)value);

        public override int IndexOf(string parameterName) => Items.FindIndex(p => p.ParameterName == parameterName);

        public override void Insert(int index, object value) => Items.Insert(index, (DbParameter)value);

        public override void Remove(object value) => Items.Remove((DbParameter)value);

        public override void RemoveAt(int index) => Items.RemoveAt(index);

        public override void RemoveAt(string parameterName) => Items.RemoveAll(p => p.ParameterName == parameterName);

        protected override DbParameter GetParameter(int index) => Items[index];

        protected override DbParameter GetParameter(string parameterName) => Items.First(p => p.ParameterName == parameterName);

        protected override void SetParameter(int index, DbParameter value) => Items[index] = value;

        protected override void SetParameter(string parameterName, DbParameter value) => Items[IndexOf(parameterName)] = value;
    }
}

namespace Autheris.Tests.Unit.Sql.Materialization;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data.Common;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Materialization;
using Autheris.Application.Sql.ResultCache;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class WebSqlMaterializationReviewFindingsTests
{
    private static readonly TableIdentifier OrdersTable = new("erp", "sales", "orders");
    private static readonly TenantId TenantA = new("tenant-a");

    private static WebSqlMaterializedEntry MakeEntry(string id, string userSid = "u1", string tenantId = "tenant-a", long bytes = 1024, DateTimeOffset? now = null)
    {
        var ts = now ?? new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
        var cols = new List<MaterializedColumnInfo> { new("id", "integer") };
        return new WebSqlMaterializedEntry
        {
            MaterializationId = id,
            TenantId = tenantId,
            UserSid = userSid,
            PrincipalCacheKey = "pk-" + userSid,
            SourceStatementDigest = "digest-" + id,
            DataSourceName = "erp",
            AccessedTables = [OrdersTable],
            EpochSnapshot = new ResultCacheEpochSnapshot(1, new Dictionary<TableIdentifier, long> { [OrdersTable] = 1 }, 1, 1),
            Columns = cols,
            Rows = [new Dictionary<string, object?> { ["id"] = 1 }],
            StagingMetadata = new TableMetadata
            {
                Identifier = new TableIdentifier("materialized", "main", WebSqlMaterializationSqlRewriter.InternalTableName),
                Table = new Table { SourceName = "materialized", SchemaName = "main", TableName = WebSqlMaterializationSqlRewriter.InternalTableName, IsActive = true },
                Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
            },
            EstimatedBytes = bytes,
            Truncated = false,
            CreatedAt = ts,
            AbsoluteExpiresAt = ts.AddHours(1),
            IdleTtl = TimeSpan.FromMinutes(15),
            LastAccessedAt = ts
        };
    }

    [Fact]
    public void Put_WithMaxCopiesPerUser1_EnforcesCapAcrossThreeOrMoreInsertsAndAfterGlobalEviction()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new WebSqlMaterializationStore(time);

        store.Put(MakeEntry("m1", "u1", bytes: 100), maxCopiesPerUser: 1, maxTotalBytes: 100_000);
        store.Put(MakeEntry("m2", "u1", bytes: 100), maxCopiesPerUser: 1, maxTotalBytes: 100_000);
        store.Put(MakeEntry("m3", "u1", bytes: 100), maxCopiesPerUser: 1, maxTotalBytes: 100_000);

        store.Count.ShouldBe(1);
        store.TryGet("m1", TenantA, "u1", out _, out var r1).ShouldBeFalse();
        r1.ShouldBe(WebSqlMaterializationExpiredReasons.Evicted);
        store.TryGet("m2", TenantA, "u1", out _, out var r2).ShouldBeFalse();
        r2.ShouldBe(WebSqlMaterializationExpiredReasons.Evicted);
        store.TryGet("m3", TenantA, "u1", out var e3, out _).ShouldBeTrue();
        e3!.MaterializationId.ShouldBe("m3");

        // Trigger global byte eviction of u1's only tracked entry, then verify u1's cap still holds afterwards.
        store.Put(MakeEntry("u2-big", "u2", bytes: 950), maxCopiesPerUser: 2, maxTotalBytes: 1000);
        store.TryGet("m3", TenantA, "u1", out _, out var r3).ShouldBeFalse();
        r3.ShouldBe(WebSqlMaterializationExpiredReasons.Evicted);

        store.Put(MakeEntry("m4", "u1", bytes: 100), maxCopiesPerUser: 1, maxTotalBytes: 10_000);
        store.Put(MakeEntry("m5", "u1", bytes: 100), maxCopiesPerUser: 1, maxTotalBytes: 10_000);
        store.TryGet("m4", TenantA, "u1", out _, out var r4).ShouldBeFalse();
        r4.ShouldBe(WebSqlMaterializationExpiredReasons.Evicted);
        store.TryGet("m5", TenantA, "u1", out var e5, out _).ShouldBeTrue();
        e5!.MaterializationId.ShouldBe("m5");
    }

    [Fact]
    public void Tombstones_RePutAndReInvalidateSameId_KeepsOrderAndMapSizesEqualWithoutPrematureEviction()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var store = new WebSqlMaterializationStore(time, maxTombstones: 64);

        for (int i = 0; i < 40; i++)
        {
            store.Put(MakeEntry("reuse-id", "u1"), maxCopiesPerUser: 10, maxTotalBytes: 100_000);
            store.InvalidateForGovernance("reuse-id", TenantA, "u1");
            store.TombstoneCount.ShouldBe(store.TombstoneOrderCount);
        }

        // Fill remaining capacity with distinct live tombstones up to maxTombstones (64).
        for (int i = 0; i < 63; i++)
        {
            store.InvalidateForGovernance($"live-{i}", TenantA, "u1");
        }

        store.TombstoneCount.ShouldBe(64);
        store.TombstoneOrderCount.ShouldBe(64);
        store.TryGet("live-0", TenantA, "u1", out _, out var liveReason).ShouldBeFalse();
        liveReason.ShouldBe(WebSqlMaterializationExpiredReasons.GovernanceChanged);
    }

    [Fact]
    public async Task MaterializeAsync_StreamsIncrementally_AndStopsAtMaxBytesPerCopyWithoutBufferingAllRows()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.Zero));
        var opts = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "erp",
                ResultCacheMaxMegabytes = 64,
                ResultCacheMaxEntriesPerUser = 10,
                CrossSource = new CrossSourceOptions
                {
                    MaxStagedRowsPerTable = 50_000,
                    MaxStagedBytesPerTable = 1024 * 1024 // 1 MB floor
                }
            },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["erp"] = new()
                    {
                        Provider = "PostgreSql",
                        ConnectionString = "Host=localhost;Database=erp",
                        ResultCacheTtlSeconds = 3600,
                        EnforcementMode = EnforcementMode.AutherisEnforced
                    }
                }
            }
        });

        var payload = new string('x', 2000); // ~4 KB UTF-16 per row
        IEnumerable<IReadOnlyDictionary<string, object?>> LazyRows()
        {
            for (int i = 0; i < 5_000; i++)
            {
                yield return new Dictionary<string, object?> { ["id"] = i, ["payload"] = payload };
            }
        }

        var streamingService = new CountingStreamingSqlService(LazyRows());
        var store = new WebSqlMaterializationStore(time);
        var codec = new WebSqlMaterializationHandleCodec(new CompiledSqlAuditDigester(opts));
        var duckDb = new DuckDbOlapEngine(new DuckDbOlapOptions { MaxMemory = "64MB", MaxThreads = 1, QueryTimeoutSeconds = 10 });
        var tableEpochs = new StaticTableEpochService();
        var govProvider = new GovernanceEpochProvider(new StaticGovEpochStore(), timeProvider: time);
        var service = new WebSqlMaterializationService(
            streamingService, duckDb, store, codec, new NoopAuditWriter(), opts, govProvider, tableEpochs, time, "node-01");

        var user = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1001"),
            new Claim("tenant_id", "tenant-a")
        ], "TestAuth"));

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, payload FROM sales.orders", DataSourceName: "erp"),
            user, TenantA);

        created.Truncated.ShouldBeTrue();
        created.RowCount.ShouldBeGreaterThan(100);
        created.RowCount.ShouldBeLessThan(400);
        streamingService.RowsRead.ShouldBe(created.RowCount + 1);
        streamingService.BufferedCalled.ShouldBeFalse();
    }

    [Theory]
    [InlineData("SELECT o.id FROM orders AS materialized WHERE materialized.id = 1")]
    [InlineData("SELECT materialized.id FROM orders materialized WHERE materialized.id = 1")]
    [InlineData("SELECT o.id FROM orders o WHERE o.note = 'see materialized.report'")]
    [InlineData("SELECT o.id FROM orders o -- materialized.abc")]
    [InlineData("SELECT /* materialized.\"abc.def\" */ o.id FROM orders o")]
    [InlineData("SELECT * FROM (SELECT id FROM orders) AS materialized WHERE materialized.id = 1")]
    [InlineData("WITH materialized AS (SELECT id FROM orders) SELECT materialized.id FROM materialized")]
    [InlineData("SELECT * FROM materialized.public.orders")]
    [InlineData("SELECT o.id FROM orders AS materialized WHERE materialized.id = @id")]
    public void TryExtractMaterializationReference_IgnoresAliasesLiteralsCommentsAndThreePartNames(string sql)
    {
        WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(sql, out var handle, out var rewritten).ShouldBeFalse();
        handle.ShouldBeEmpty();
        rewritten.ShouldBe(sql);
    }

    [Fact]
    public void TryExtractMaterializationReference_RewritesOnlyGenuineTableSources()
    {
        const string h = "eyJ2IjoxfQ.abcdef123456";
        var sql = $"SELECT m.id FROM materialized.\"{h}\" AS materialized WHERE materialized.note = 'see materialized.other' -- materialized.comment";

        WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(sql, out var extracted, out var rewritten).ShouldBeTrue();
        extracted.ShouldBe(h);
        rewritten.ShouldBe("SELECT m.id FROM _mat_data AS materialized WHERE materialized.note = 'see materialized.other' -- materialized.comment");

        // Multiple references to the same handle both rewrite; two distinct handles still throw.
        var selfJoin = $"SELECT * FROM materialized.\"{h}\" a JOIN materialized.\"{h}\" b ON a.id = b.id";
        WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(selfJoin, out var extracted2, out var rewritten2).ShouldBeTrue();
        extracted2.ShouldBe(h);
        rewritten2.ShouldBe("SELECT * FROM _mat_data a JOIN _mat_data b ON a.id = b.id");

        Should.Throw<WebSqlPolicyException>(() =>
            WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(
                $"SELECT * FROM materialized.\"{h}\" a JOIN materialized.\"other.handle\" b ON a.id = b.id",
                out _, out _));
    }

    [Theory]
    [InlineData("SELECT o.id FROM orders AS materialized WHERE materialized.id = 1")]
    [InlineData("SELECT o.id FROM orders o WHERE o.note = 'see materialized.report'")]
    [InlineData("SELECT o.id FROM orders o -- materialized.abc")]
    public async Task WebSqlEndpoint_RoutesNonTableMaterializedMentionsToNormalPipeline(string sql)
    {
        var recordingSql = new RecordingSqlService();
        var services = new ServiceCollection();
        var ctx = new DefaultHttpContext { RequestServices = services.BuildServiceProvider() };
        ctx.Request.Path = "/api/v1/sql";
        ctx.Request.Method = "POST";
        ctx.Request.ContentType = "application/json";
        var body = JsonSerializer.Serialize(new { sql });
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        ctx.Request.ContentLength = ctx.Request.Body.Length;
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u1"), new Claim("tenant_id", "tenant-a")], "Test"));
        ctx.Response.Body = new MemoryStream();

        await WebSqlEndpoints.HandleWebSqlRequest(ctx, recordingSql, Options.Create(new GatewayOptions()), NullLoggerFactory.Instance);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status200OK);
        recordingSql.ExecutedSqls.ShouldBe([sql]);
    }

    private sealed class RecordingSqlService : IGovernedSqlExecutionService
    {
        public List<string> ExecutedSqls { get; } = [];

        public async Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId,
            Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            ExecutedSqls.Add(request.Sql);
            using var table = new System.Data.DataTable();
            table.Columns.Add("id", typeof(int));
            table.Rows.Add(1);
            using var reader = table.CreateDataReader();
            await rowWriter(reader, new GovernedResultInfo(SqlResultColumns.Describe(reader), ImmutableArray.Create(false)), ct).ConfigureAwait(false);
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class CountingStreamingSqlService(IEnumerable<IReadOnlyDictionary<string, object?>> rows) : IGovernedSqlExecutionService
    {
        public int RowsRead { get; private set; }
        public bool BufferedCalled { get; private set; }

        public async Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId,
            Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            request.OnDatasetFacts?.Invoke([new DatasetAccessFacts(OrdersTable, [], [])]);
            var cols = new[]
            {
                new SqlResultColumn("id", typeof(int), DataTypeName: "integer"),
                new SqlResultColumn("payload", typeof(string), DataTypeName: "varchar")
            };
            using var reader = new LazyRowReader(rows, cols, () => RowsRead++);
            await rowWriter(reader, new GovernedResultInfo(cols, ImmutableArray.Create(false, false)), ct).ConfigureAwait(false);
        }

        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId,
            Func<DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default) =>
            ExecuteGovernedQueryAsync(request, user, tenantId, (r, _, t) => rowWriter(r, t), ct);

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            BufferedCalled = true;
            throw new NotSupportedException();
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class LazyRowReader(
        IEnumerable<IReadOnlyDictionary<string, object?>> source,
        IReadOnlyList<SqlResultColumn> columns,
        Action onRowRead) : DbDataReader
    {
        private readonly IEnumerator<IReadOnlyDictionary<string, object?>> _enumerator = source.GetEnumerator();

        public override int FieldCount => columns.Count;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int Depth => 0;
        public override int RecordsAffected => -1;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));

        public override bool Read()
        {
            if (!_enumerator.MoveNext())
            {
                return false;
            }

            onRowRead();
            return true;
        }

        public override Task<bool> ReadAsync(CancellationToken cancellationToken) => Task.FromResult(Read());
        public override string GetName(int ordinal) => columns[ordinal].Name;
        public override string GetDataTypeName(int ordinal) => columns[ordinal].DataTypeName ?? "varchar";
        public override Type GetFieldType(int ordinal) => columns[ordinal].ClrType ?? typeof(object);
        public override int GetOrdinal(string name) => columns.ToList().FindIndex(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase));
        public override object GetValue(int ordinal) => _enumerator.Current[columns[ordinal].Name] ?? DBNull.Value;
        public override bool IsDBNull(int ordinal) => _enumerator.Current[columns[ordinal].Name] is null;
        public override int GetValues(object[] values) { for (int i = 0; i < FieldCount; i++) values[i] = GetValue(i); return FieldCount; }
        public override bool NextResult() => false;
        public override bool GetBoolean(int ordinal) => (bool)GetValue(ordinal);
        public override byte GetByte(int ordinal) => (byte)GetValue(ordinal);
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => 0;
        public override char GetChar(int ordinal) => (char)GetValue(ordinal);
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => 0;
        public override DateTime GetDateTime(int ordinal) => (DateTime)GetValue(ordinal);
        public override decimal GetDecimal(int ordinal) => (decimal)GetValue(ordinal);
        public override double GetDouble(int ordinal) => (double)GetValue(ordinal);
        public override float GetFloat(int ordinal) => (float)GetValue(ordinal);
        public override Guid GetGuid(int ordinal) => (Guid)GetValue(ordinal);
        public override short GetInt16(int ordinal) => (short)GetValue(ordinal);
        public override int GetInt32(int ordinal) => (int)GetValue(ordinal);
        public override long GetInt64(int ordinal) => (long)GetValue(ordinal);
        public override string GetString(int ordinal) => (string)GetValue(ordinal);
        public override IEnumerator GetEnumerator() => new DbEnumerator(this);
        protected override void Dispose(bool disposing) { if (disposing) _enumerator.Dispose(); base.Dispose(disposing); }
    }

    private sealed class NoopAuditWriter : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StaticGovEpochStore : IGovernanceEpochStore
    {
        public Task<long> GetEpochAsync(TenantId tenantId, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(TenantId tenantId, CancellationToken ct = default) => Task.FromResult(2L);
    }

    private sealed class StaticTableEpochService : IEpochValidationService
    {
        public long? InvalidationGeneration => 1L;
        public Task<bool> IsEpochValidAsync(TableIdentifier table, long expectedEpoch, CancellationToken ct = default) => Task.FromResult(true);
        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.CompletedTask;
        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.Distinct().ToDictionary(t => t, _ => 1L));
        public ValueTask<IReadOnlyDictionary<TableIdentifier, long>?> TryGetAuthoritativeEpochsAsync(IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, long>?>(tables.Distinct().ToDictionary(t => t, _ => 1L));
        public IReadOnlySet<string>? GetInvalidatedSince(long sinceGeneration) => new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ValueTask<long?> GetClusterInvalidationSequenceAsync(CancellationToken ct = default) => ValueTask.FromResult<long?>(1L);
    }
}

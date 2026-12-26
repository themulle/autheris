namespace Autheris.Tests.Unit.Sql.Materialization;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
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
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class WebSqlMaterializationTests
{
    private static readonly TableIdentifier OrdersTable = new("erp", "sales", "orders");

    private static ClaimsPrincipal Caller(string sid, string role = "Analyst") =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, sid),
            new Claim(ClaimTypes.NameIdentifier, sid),
            new Claim(ClaimTypes.Role, role)
        ], "TestAuth"));

    private static GatewayOptions EnabledOptions(
        int sourceTtlSeconds = 3600,
        int maxMegabytes = 64,
        int maxEntriesPerUser = 10,
        int maxStagedRows = 50_000,
        EnforcementMode enforcementMode = EnforcementMode.AutherisEnforced) =>
        new()
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "erp",
                ResultCacheMaxMegabytes = maxMegabytes,
                ResultCacheMaxEntriesPerUser = maxEntriesPerUser,
                CrossSource = new CrossSourceOptions
                {
                    MaxStagedRowsPerTable = maxStagedRows,
                    MaxStagedBytesPerTable = 32L * 1024 * 1024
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
                        ResultCacheTtlSeconds = sourceTtlSeconds,
                        EnforcementMode = enforcementMode
                    }
                }
            }
        };

    private static (WebSqlMaterializationService Service, FakeAuditWriter Audit, FakeGovernanceEpochStore GovEpochs, FakeTableEpochService TableEpochs, FakeTimeProvider Time, WebSqlMaterializationStore Store)
        CreateHarness(
            GatewayOptions? options = null,
            IReadOnlyList<IReadOnlyDictionary<string, object?>>? rows = null,
            Autheris.Application.Common.Quota.IScopeQueryExecutionGuard? scopeGuard = null,
            IServiceProvider? services = null,
            Func<TableAccessDecision>? decide = null)
    {
        var opts = Options.Create(options ?? EnabledOptions());
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 11, 29, 12, 0, 0, TimeSpan.Zero));
        var audit = new FakeAuditWriter();
        var govStore = new FakeGovernanceEpochStore();
        var govProvider = new GovernanceEpochProvider(govStore, timeProvider: time);
        var tableEpochs = new FakeTableEpochService();
        var store = new WebSqlMaterializationStore(time);
        var digester = new CompiledSqlAuditDigester(opts);
        var codec = new WebSqlMaterializationHandleCodec(digester);
        var duckDb = new DuckDbOlapEngine(new DuckDbOlapOptions { MaxMemory = "128MB", MaxThreads = 2, QueryTimeoutSeconds = 15 });
        var sqlService = new StubGovernedSqlExecutionService(rows ?? DefaultRows(), decide);
        var service = new WebSqlMaterializationService(
            sqlService, duckDb, store, codec, audit, opts, scopeGuard ?? Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance, services ?? Autheris.Tests.Unit.Security.NullFake.Create<IServiceProvider>(), govProvider, tableEpochs, time, nodeId: "node-01");
        return (service, audit, govStore, tableEpochs, time, store);
    }

    private static IReadOnlyList<IReadOnlyDictionary<string, object?>> DefaultRows() =>
    [
        new Dictionary<string, object?> { ["id"] = 1, ["region"] = "EU", ["amount"] = 100 },
        new Dictionary<string, object?> { ["id"] = 2, ["region"] = "US", ["amount"] = 250 },
        new Dictionary<string, object?> { ["id"] = 3, ["region"] = "EU", ["amount"] = 300 },
    ];

    private static readonly TableMetadata OrdersMeta = new()
    {
        Identifier = OrdersTable,
        Table = new Table { SourceName = OrdersTable.Domain, SchemaName = OrdersTable.Schema, TableName = OrdersTable.TableName, IsActive = true },
        Columns = [new TableColumn { ColumnName = "id" }, new TableColumn { ColumnName = "region" }, new TableColumn { ColumnName = "amount" }]
    };

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Copy_is_used_only_while_the_caller_still_has_the_access_it_was_made_with(bool grantEnds)
    {
        // A grant that ends by its date changes no epoch.
        static TableAccessDecision Allowed() =>
            TableAccessDecision.Allowed(OrdersTable, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        var map = new Dictionary<Type, object>();
        var services = Autheris.Tests.Unit.Security.NullFake.Create<IServiceProvider>((_, args) => map.GetValueOrDefault((Type)args![0]!));
        var (service, _, gov, tables, time, _) = CreateHarness(services: services, decide: Allowed);
        var current = Allowed();
        map[typeof(GovernanceEpochProvider)] = new GovernanceEpochProvider(gov, timeProvider: time);
        map[typeof(IEpochValidationService)] = tables;
        map[typeof(TimeProvider)] = time;
        map[typeof(Autheris.Application.Policy.Pdp.IAccessDecisionPoint)] = TestSupport.PdpTestDoubles.From(_ => current);
        map[typeof(ITableMetadataRepository)] = new Autheris.Tests.Common.Fakes.InMemoryTableMetadataRepository(OrdersMeta);
        var user = Caller("S-1-5-21-1001");
        var created = await service.MaterializeAsync(new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"), user);

        current = grantEnds ? TableAccessDecision.Denied(OrdersTable, "NO_GRANT") : current;
        time.Advance(TimeSpan.FromSeconds(6));

        if (grantEnds)
        {
            await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() => service.GetStatusAsync(created.Handle, user));
        }
        else
        {
            (await service.GetStatusAsync(created.Handle, user)).RowCount.ShouldBe(3);
        }
    }

    [Fact]
    public async Task Materialize_AndFollowUpFilterSortGroup_ExecutesInDuckDb_AndAudits()
    {
        var (service, audit, _, _, _, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        created.Handle.ShouldNotBeNullOrWhiteSpace();
        created.RowCount.ShouldBe(3);
        created.Truncated.ShouldBeFalse();
        created.NodeId.ShouldBe("node-01");
        created.Columns.Select(c => c.Name).ShouldBe(["id", "region", "amount"]);

        WebSqlMaterializationSqlRewriter.TryExtractMaterializationReference(
            $"SELECT region, SUM(amount) AS total FROM materialized.\"{created.Handle}\" WHERE amount >= 100 GROUP BY region ORDER BY total DESC",
            out var handle,
            out var rewritten).ShouldBeTrue();
        handle.ShouldBe(created.Handle);

        var followUp = await service.ExecuteFollowUpAsync(rewritten, handle, user);
        followUp.Columns.ShouldBe(["region", "total"]);
        followUp.Rows.Count.ShouldBe(2);
        followUp.Rows[0][0].ShouldBe("EU");
        followUp.Rows[0][1]?.ToString().ShouldBe("400");
        followUp.Rows[1][0].ShouldBe("US");
        followUp.Rows[1][1]?.ToString().ShouldBe("250");

        var followUpAudit = audit.Entries.Last();
        followUpAudit.EventType.ShouldBe(AuditEventTypes.WebSqlQuery);
        using (var auditDoc = JsonDocument.Parse(followUpAudit.DetailsJson))
        {
            auditDoc.RootElement.GetProperty("served_from").GetString().ShouldBe("materialization");
            auditDoc.RootElement.GetProperty("materialization_id").GetString().ShouldBe(followUp.MaterializationId);
            auditDoc.RootElement.GetProperty("source_statement_digest").GetString().ShouldBe(followUp.SourceStatementDigest);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FollowUp_RunsUnderTheScopeLimits()
    {
        var (service, _, _, _, _, _) = CreateHarness(scopeGuard: new RefusingScopeGuard());
        var user = Caller("S-1-5-21-1001");
        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        await Should.ThrowAsync<Autheris.Domain.Exceptions.GatewayThrottledException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", created.Handle, user));
    }

    [Fact]
    public async Task StatusProbe_ReturnsMetadataWithoutData_And410WhenExpired()
    {
        var (service, _, _, _, time, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        var status = await service.GetStatusAsync(created.Handle, user);
        status.RowCount.ShouldBe(3);
        status.Truncated.ShouldBeFalse();
        status.NodeId.ShouldBe("node-01");
        status.ExpiresAt.ShouldBe(created.ExpiresAt);

        time.Advance(TimeSpan.FromMinutes(16));
        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.GetStatusAsync(created.Handle, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Ttl);
    }

    [Fact]
    public async Task ExpiredByAbsoluteTtl_Returns410WithReasonTtl()
    {
        var (service, _, _, _, time, _) = CreateHarness(EnabledOptions(sourceTtlSeconds: 600));
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        time.Advance(TimeSpan.FromMinutes(5));
        (await service.GetStatusAsync(created.Handle, user)).RowCount.ShouldBe(3);

        time.Advance(TimeSpan.FromMinutes(6));
        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", created.Handle, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Ttl);
    }

    [Fact]
    public async Task EvictedByLru_Returns410WithReasonEvicted()
    {
        var (service, _, _, _, _, _) = CreateHarness(EnabledOptions(maxEntriesPerUser: 1));
        var user = Caller("S-1-5-21-1001");

        var first = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);
        var second = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders WHERE id > 0", DataSourceName: "erp"),
            user);

        (await service.GetStatusAsync(second.Handle, user)).RowCount.ShouldBe(3);
        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", first.Handle, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Evicted);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GovernanceEpochChange_BetweenMaterializeAndFollowUp_Returns410GovernanceChanged_NeverStaleRows()
    {
        var (service, audit, govEpochs, _, time, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        govEpochs.Bump();
        time.Advance(TimeSpan.FromSeconds(10));

        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", created.Handle, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.GovernanceChanged);
        audit.Entries.Last().EventType.ShouldBe(AuditEventTypes.WebSqlQueryDenied);
        using var auditDoc = JsonDocument.Parse(audit.Entries.Last().DetailsJson);
        auditDoc.RootElement.GetProperty("reason").GetString().ShouldBe(WebSqlMaterializationExpiredReasons.GovernanceChanged);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TableEpochChange_BetweenMaterializeAndFollowUp_Returns410GovernanceChanged_NeverStaleRows()
    {
        var (service, _, _, tableEpochs, _, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        tableEpochs.BumpTable(OrdersTable);

        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", created.Handle, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.GovernanceChanged);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnavailableEpochState_FailsClosedWith410GovernanceChanged()
    {
        var (service, _, _, tableEpochs, _, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        tableEpochs.Unavailable = true;

        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", created.Handle, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.GovernanceChanged);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CrossIdentityHandleReuse_ReturnsIndistinguishable410Unavailable()
    {
        var (service, audit, _, _, _, _) = CreateHarness();
        var alice = Caller("S-1-5-21-ALICE");
        var bob = Caller("S-1-5-21-BOB");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            alice);

        var bobFollowUp = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", created.Handle, bob));
        var bobUnknown = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", "bogus.handle", bob));
        var bobStatus = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.GetStatusAsync(created.Handle, bob));

        bobFollowUp.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Unavailable);
        bobUnknown.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Unavailable);
        bobStatus.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Unavailable);
        audit.Entries.Count(e => e.EventType == AuditEventTypes.WebSqlQueryDenied).ShouldBe(3);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TamperedHandle_Returns410Unavailable()
    {
        var (service, _, _, _, _, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        var tampered = created.Handle[..^1] + (created.Handle[^1] == 'A' ? 'B' : 'A');
        var ex = await Should.ThrowAsync<WebSqlMaterializationExpiredException>(() =>
            service.ExecuteFollowUpAsync("SELECT id FROM _mat_data", tampered, user));
        ex.Reason.ShouldBe(WebSqlMaterializationExpiredReasons.Unavailable);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("DELETE FROM _mat_data")]
    [InlineData("DROP TABLE _mat_data")]
    [InlineData("SELECT * FROM read_csv('/etc/passwd')")]
    public async Task DmlOrDisallowedDuckDbFunction_AgainstMaterializedCopy_IsRejected(string badSql)
    {
        var (service, _, _, _, _, _) = CreateHarness();
        var user = Caller("S-1-5-21-1001");

        var created = await service.MaterializeAsync(
            new GovernedSqlQueryRequest("SELECT id, region, amount FROM sales.orders", DataSourceName: "erp"),
            user);

        await Should.ThrowAsync<Exception>(() =>
            service.ExecuteFollowUpAsync(badSql, created.Handle, user));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OptInDefaultDisabled_AndDelegatedSourceExcluded()
    {
        var user = Caller("S-1-5-21-1001");

        var (disabledSvc, _, _, _, _, _) = CreateHarness(EnabledOptions(sourceTtlSeconds: 0));
        await Should.ThrowAsync<WebSqlPolicyException>(() =>
            disabledSvc.MaterializeAsync(new GovernedSqlQueryRequest("SELECT id FROM sales.orders", DataSourceName: "erp"), user));

        var (delegatedSvc, _, _, _, _, _) = CreateHarness(EnabledOptions(enforcementMode: EnforcementMode.Delegated));
        await Should.ThrowAsync<WebSqlPolicyException>(() =>
            delegatedSvc.MaterializeAsync(new GovernedSqlQueryRequest("SELECT id FROM sales.orders", DataSourceName: "erp"), user));
    }

    [Fact]
    public async Task HttpResponse_410Expired_CarriesNoStoreAndContractShape()
    {
        var ctx = new DefaultHttpContext();
        ctx.Response.Body = new MemoryStream();

        await WebSqlEndpoints.WriteMaterializationExpiredAsync(
            ctx,
            new WebSqlMaterializationExpiredException(WebSqlMaterializationExpiredReasons.GovernanceChanged),
            CancellationToken.None);

        ctx.Response.StatusCode.ShouldBe(StatusCodes.Status410Gone);
        ctx.Response.Headers.CacheControl.ToString().ShouldBe("no-store");

        ctx.Response.Body.Position = 0;
        using var doc = await JsonDocument.ParseAsync(ctx.Response.Body);
        doc.RootElement.GetProperty("status").GetInt32().ShouldBe(410);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("MATERIALIZATION_EXPIRED");
        doc.RootElement.GetProperty("reason").GetString().ShouldBe("governance_changed");
    }

    private sealed class StubGovernedSqlExecutionService(IReadOnlyList<IReadOnlyDictionary<string, object?>> rows, Func<TableAccessDecision>? decide = null) : IGovernedSqlExecutionService
    {
        public async Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            Func<System.Data.Common.DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
            CancellationToken ct = default)
        {
            request.OnDatasetFacts?.Invoke([new DatasetAccessFacts(OrdersTable, [], [])]);
            if (decide is not null)
            {
                TablePolicySnapshots.Report(
                    () => new Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot> { [OrdersTable] = TablePolicySnapshots.Capture(OrdersMeta, decide()) }, [OrdersTable]);
            }

            var colDescs = new[]
            {
                new SqlResultColumn("id", typeof(int), DataTypeName: "integer"),
                new SqlResultColumn("region", typeof(string), DataTypeName: "varchar"),
                new SqlResultColumn("amount", typeof(int), DataTypeName: "integer")
            };
            using var table = new System.Data.DataTable();
            table.Columns.Add("id", typeof(int));
            table.Columns.Add("region", typeof(string));
            table.Columns.Add("amount", typeof(int));
            foreach (var r in rows)
            {
                table.Rows.Add(r["id"], r["region"], r["amount"]);
            }

            using var reader = table.CreateDataReader();
            await rowWriter(reader, new GovernedResultInfo(colDescs, System.Collections.Immutable.ImmutableArray.Create(false, false, false)), ct).ConfigureAwait(false);
        }

        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            Func<System.Data.Common.DbDataReader, CancellationToken, Task> rowWriter,
            CancellationToken ct = default) =>
            ExecuteGovernedQueryAsync(request, user, (reader, _, token) => rowWriter(reader, token), ct);

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default)
        {
            request.OnDatasetFacts?.Invoke([new DatasetAccessFacts(OrdersTable, [], [])]);
            var cols = new[] { "id", "region", "amount" };
            var colDescs = new[]
            {
                new SqlResultColumn("id", typeof(int), DataTypeName: "integer"),
                new SqlResultColumn("region", typeof(string), DataTypeName: "varchar"),
                new SqlResultColumn("amount", typeof(int), DataTypeName: "integer")
            };
            return Task.FromResult(new GovernedSqlResult(request.Sql, cols, rows, rows.Count, 12, Truncated: false, ColumnDescriptions: colDescs));
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FakeAuditWriter : IAuditWriter
    {
        public List<AuditLogEntry> Entries { get; } = [];
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) { Entries.Add(entry); return Task.CompletedTask; }
    }

    private sealed class FakeGovernanceEpochStore : IGovernanceEpochStore
    {
        private long _epoch = 1;
        public void Bump() => _epoch++;
        public Task<long> GetEpochAsync(CancellationToken ct = default) => Task.FromResult(_epoch);
        public Task<long> BumpEpochAsync(CancellationToken ct = default)
        {
            Bump();
            return Task.FromResult(_epoch);
        }
    }

    private sealed class FakeTableEpochService : IEpochValidationService
    {
        private readonly Dictionary<TableIdentifier, long> _epochs = new() { [OrdersTable] = 1 };
        private long _generation = 1;
        public bool Unavailable { get; set; }

        public long? InvalidationGeneration => Unavailable ? null : _generation;

        public void BumpTable(TableIdentifier table)
        {
            _epochs[table] = _epochs.GetValueOrDefault(table, 1) + 1;
            _generation++;
        }

        public Task<bool> IsEpochValidAsync(TableIdentifier table, long expectedEpoch, CancellationToken ct = default) =>
            Task.FromResult(!Unavailable && _epochs.GetValueOrDefault(table, 1) == expectedEpoch);

        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default)
        {
            BumpTable(table);
            return Task.CompletedTask;
        }

        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_epochs.GetValueOrDefault(table, 1));

        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.Distinct().ToDictionary(t => t, t => _epochs.GetValueOrDefault(t, 1)));

        public ValueTask<IReadOnlyDictionary<TableIdentifier, long>?> TryGetAuthoritativeEpochsAsync(IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct = default)
        {
            if (Unavailable)
            {
                return ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, long>?>(null);
            }

            IReadOnlyDictionary<TableIdentifier, long> result = tables.ToDictionary(t => t, t => _epochs.GetValueOrDefault(t, 1));
            return ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, long>?>(result);
        }

        public IReadOnlySet<string>? GetInvalidatedSince(long sinceGeneration) =>
            Unavailable ? null : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public ValueTask<long?> GetClusterInvalidationSequenceAsync(CancellationToken ct = default) =>
            ValueTask.FromResult<long?>(Unavailable ? null : _generation);
    }

    private sealed class RefusingScopeGuard : Autheris.Application.Common.Quota.IScopeQueryExecutionGuard
    {
        public Task RunAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, Func<Autheris.Application.Common.Quota.ScopeExecutionLease, CancellationToken, Task> work, CancellationToken callerToken = default) =>
            throw new Autheris.Domain.Exceptions.GatewayThrottledException("scope limit", retryAfterSeconds: 1);

        public Task<T> RunAsync<T>(ClaimsPrincipal? principal, string? apiKey, string? clientIp, Func<Autheris.Application.Common.Quota.ScopeExecutionLease, CancellationToken, Task<T>> work, CancellationToken callerToken = default) =>
            throw new Autheris.Domain.Exceptions.GatewayThrottledException("scope limit", retryAfterSeconds: 1);

        public bool TryGetAmbient(out Autheris.Application.Common.Quota.ScopeExecutionLease lease)
        {
            lease = default;
            return false;
        }
    }
}

namespace Autheris.Tests.Unit.Governance.Writes;

using System;
using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Writes;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Idempotency;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

public sealed class BoundedRowWriteIdempotencyTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly TableIdentifier ParamsTable = new("analytics", "main", "report_params");
    private static readonly Guid ParamsTableId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private const string AliceSid = "S-1-5-21-ALICE";

    [Fact]
    public async Task Concurrent_inserts_with_same_key_execute_at_most_once_and_replay_after_completion()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var conn = new GatedDbConnection(() =>
        {
            entered.TrySetResult();
            return gate.Task;
        });
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        var firstTask = service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-concurrent");
        await entered.Task;

        // While the first write is in flight, a concurrent retry with the same key and payload gets IDEMPOTENCY_IN_PROGRESS.
        var inProgress = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-concurrent"));
        inProgress.Code.ShouldBe("IDEMPOTENCY_IN_PROGRESS");

        // A concurrent caller reusing the same key with a different payload gets IDEMPOTENCY_CONFLICT.
        var conflict = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, ValidRow("0.99"), "idem-concurrent"));
        conflict.Code.ShouldBe("IDEMPOTENCY_CONFLICT");

        conn.ExecuteCount.ShouldBe(1);

        gate.SetResult();
        var firstResult = await firstTask;
        firstResult.Replayed.ShouldBeFalse();
        firstResult.AffectedRows.ShouldBe(1);

        // Once finalized, retrying with the same key and payload replays without touching the database again.
        var replayed = await service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-concurrent");
        replayed.Replayed.ShouldBeTrue();
        replayed.AffectedRows.ShouldBe(1);
        conn.ExecuteCount.ShouldBe(1);
    }

    [Fact]
    public async Task Parallel_inserts_with_same_key_never_execute_twice()
    {
        var conn = new GatedDbConnection(async () => await Task.Yield());
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        async Task<(BoundedRowWriteResult? Result, string? ErrorCode)> RunAsync()
        {
            try
            {
                return (await service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-parallel"), null);
            }
            catch (BoundedRowWriteException ex)
            {
                return (null, ex.Code);
            }
        }

        var results = await Task.WhenAll(RunAsync(), RunAsync());

        conn.ExecuteCount.ShouldBe(1);
        results.Count(r => r.Result is { Replayed: false }).ShouldBe(1);
        results.Count(r => r.ErrorCode == "IDEMPOTENCY_IN_PROGRESS" || r.Result is { Replayed: true }).ShouldBe(1);
    }

    [Fact]
    public async Task Pre_execution_failure_releases_reservation_for_clean_retry()
    {
        var conn = new GatedDbConnection();
        var failOpen = true;
        var connFactory = new ConditionalConnectionFactory(conn, () =>
        {
            if (failOpen)
            {
                failOpen = false;
                throw new InvalidOperationException("Transient connection failure before execution.");
            }
        });
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, connFactory);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-retry"));
        conn.ExecuteCount.ShouldBe(0);

        // Reservation was released on the pre-execution failure, so retrying with the same key executes cleanly.
        var retry = await service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-retry");
        retry.Replayed.ShouldBeFalse();
        retry.AffectedRows.ShouldBe(1);
        conn.ExecuteCount.ShouldBe(1);
    }

    [Fact]
    public async Task Post_commit_store_hiccup_retains_reservation_and_prevents_re_execution()
    {
        var conn = new GatedDbConnection();
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore())
        {
            ThrowOnSet = true
        };
        var service = BuildService(conn, store);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        var first = await service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-post-hiccup");
        first.Replayed.ShouldBeFalse();
        first.AffectedRows.ShouldBe(1);
        conn.ExecuteCount.ShouldBe(1);

        // Store recovers, but the in-flight marker was retained (never released), so a retry fails closed rather than double-inserting.
        store.ThrowOnSet = false;
        var retry = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-post-hiccup"));
        retry.Code.ShouldBe("IDEMPOTENCY_IN_PROGRESS");
        conn.ExecuteCount.ShouldBe(1);
    }

    [Fact]
    public async Task Idempotency_store_outage_during_reservation_fails_closed_before_execution()
    {
        var conn = new GatedDbConnection();
        var store = new UnavailableIdempotencyStore();
        var service = BuildService(conn, store);

        var ex = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(CreateUserPrincipal(), TenantA, ParamsTable, ValidRow("0.19"), "idem-outage"));
        ex.Code.ShouldBe("IDEMPOTENCY_IN_PROGRESS");
        conn.ExecuteCount.ShouldBe(0);
    }

    private const string Transactional = "PostgreSql";

    [Fact]
    [Trait("Category", "Security")]
    public async Task Transactional_budget_exhausted_after_execute_rolls_back_and_releases_reservation()
    {
        var conn = new GatedDbConnection();
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional, writeBudgetStore: new RejectingRowsWriteBudgetStore());
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        var ex = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-budget"));
        ex.Code.ShouldBe("WRITE_BUDGET_EXHAUSTED");
        conn.RollbackCount.ShouldBe(1);
        conn.CommitCount.ShouldBe(0);

        // The reservation was released, so the retry with the same key reaches the database again (not IN_PROGRESS).
        var retry = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-budget"));
        retry.Code.ShouldBe("WRITE_BUDGET_EXHAUSTED");
        conn.ExecuteCount.ShouldBe(2);
        conn.RollbackCount.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Transactional_db_error_after_execute_releases_reservation_for_clean_retry()
    {
        var failFirst = true;
        var conn = new GatedDbConnection(() =>
        {
            if (failFirst)
            {
                failFirst = false;
                throw new InvalidOperationException("Simulated database error.");
            }

            return Task.CompletedTask;
        });
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-dberr"));
        conn.RollbackCount.ShouldBe(1);

        var retry = await service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-dberr");
        retry.Replayed.ShouldBeFalse();
        retry.AffectedRows.ShouldBe(1);
        conn.ExecuteCount.ShouldBe(2);
        conn.CommitCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Row_write_rolls_back_when_outcome_audit_times_out()
    {
        var conn = new GatedDbConnection();
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional, auditWriter: new StuckAllowAuditWriter(), auditTimeoutSeconds: 1);

        var run = service.InsertRowAsync(CreateUserPrincipal(), TenantA, ParamsTable, ValidRow("0.21"), "idem-tx-stuck");
        // a stuck audit must not hold the source transaction: the run ends (fail closed) well before the guard
        await Should.ThrowAsync<AuditUnavailableException>(() => run.WaitAsync(TimeSpan.FromSeconds(15)));
        conn.ExecuteCount.ShouldBe(1);
        conn.CommitCount.ShouldBe(0, "no write without its audit record");
        conn.RollbackCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Transactional_audit_failure_before_commit_releases_reservation()
    {
        var conn = new GatedDbConnection();
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional, auditWriter: new FailingAllowAuditWriter());
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-audit"));
        conn.CommitCount.ShouldBe(0);
        conn.RollbackCount.ShouldBe(1);

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-audit"));
        conn.ExecuteCount.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Transactional_cancellation_after_execute_releases_reservation()
    {
        using var cts = new CancellationTokenSource();
        var cancelFirst = true;
        var conn = new GatedDbConnection(() =>
        {
            if (cancelFirst)
            {
                cancelFirst = false;
                cts.Cancel();
                throw new OperationCanceledException(cts.Token);
            }

            return Task.CompletedTask;
        });
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        await Should.ThrowAsync<OperationCanceledException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-cancel", ct: cts.Token));
        conn.CommitCount.ShouldBe(0);

        var retry = await service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-cancel");
        retry.Replayed.ShouldBeFalse();
        conn.ExecuteCount.ShouldBe(2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Transactional_commit_failure_retains_reservation_and_returns_in_progress()
    {
        var conn = new GatedDbConnection { ThrowOnCommit = true };
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional);
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-commit"));
        conn.CommitCount.ShouldBe(1);

        var retry = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-tx-commit"));
        retry.Code.ShouldBe("IDEMPOTENCY_IN_PROGRESS");
        conn.ExecuteCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Databricks_refusal_releases_reservation_and_never_executes()
    {
        var conn = new GatedDbConnection();
        var store = new InterceptingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: "Databricks");
        var alice = CreateUserPrincipal();
        var row = ValidRow("0.19");

        var first = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-dbx"));
        first.Code.ShouldBe(BoundedRowWriteErrorCodes.DmlNotSupportedForSource);

        // Nothing ran, so the reservation is released: the retry gets the same refusal, not IDEMPOTENCY_IN_PROGRESS.
        var retry = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(alice, TenantA, ParamsTable, row, "idem-dbx"));
        retry.Code.ShouldBe(BoundedRowWriteErrorCodes.DmlNotSupportedForSource);
        conn.ExecuteCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Transactional_release_failure_does_not_mask_original_exception()
    {
        var conn = new GatedDbConnection();
        var store = new RemoveFailingIdempotencyStore(new InMemoryIdempotencyStore());
        var service = BuildService(conn, store, provider: Transactional, writeBudgetStore: new RejectingRowsWriteBudgetStore());

        var ex = await Should.ThrowAsync<BoundedRowWriteException>(() =>
            service.InsertRowAsync(CreateUserPrincipal(), TenantA, ParamsTable, ValidRow("0.19"), "idem-tx-relfail"));
        ex.Code.ShouldBe("WRITE_BUDGET_EXHAUSTED");
    }

    private static Dictionary<string, object?> ValidRow(string value) => new()
    {
        ["param_id"] = "tax_rate",
        ["department_id"] = "FINANCE",
        ["param_value"] = value
    };

    private static BoundedRowWriteService BuildService(
        GatedDbConnection conn,
        IIdempotencyStore store,
        ISqlConnectionFactory? connectionFactory = null,
        string provider = Transactional,
        IWriteBudgetStore? writeBudgetStore = null,
        IAuditWriter? auditWriter = null,
        int auditTimeoutSeconds = 10)
    {
        var targetDialect = provider == "Databricks" ? TargetSqlDialect.Databricks : TargetSqlDialect.PostgreSql;
        var meta = new TableMetadata
        {
            Identifier = ParamsTable,
            Table = new Table
            {
                Id = ParamsTableId,
                SourceName = "analytics",
                SourceType = provider,
                PhysicalDatabaseName = "prod",
                SchemaName = "main",
                TableName = "report_params",
                IsActive = true
            },
            TenantColumnName = "tenant_id",
            PrimaryKeyColumns = ["param_id"],
            Columns =
            [
                new TableColumn { ColumnName = "param_id", DataType = "varchar(64)" },
                new TableColumn { ColumnName = "department_id", DataType = "varchar(64)" },
                new TableColumn { ColumnName = "param_value", DataType = "varchar(256)" },
                new TableColumn { ColumnName = "tenant_id", DataType = "varchar(64)" }
            ]
        };

        var policy = new TableWritePolicy(
            Tenant: TenantA,
            TableId: ParamsTableId,
            Mode: TableWriteMode.BoundedSingleTable,
            AllowedOperations: [WriteOperation.Insert],
            WritableColumns: ["param_id", "department_id", "param_value", "tenant_id"],
            RequirePrimaryKeyPredicate: true,
            RequireRowFilter: true,
            MaxRowsPerStatement: 10,
            UpdatedBy: "S-1-5-21-ADMIN",
            UpdatedAt: DateTimeOffset.UtcNow);

        var expr = new BinaryExpression(
            new ColumnReference(new SqlQualifiedName([new SqlIdentifier("department_id", IsQuoted: true)])),
            BinaryOperator.Equal,
            new PolicyParameterExpression("__pol_dept", SqlParameterType.String, ParameterOrigin.Policy));
        var parameters = new Dictionary<string, PolicyValue>(StringComparer.Ordinal)
        {
            ["__pol_dept"] = new PolicyValue("FINANCE", SqlParameterType.String)
        }.ToFrozenDictionary(StringComparer.Ordinal);
        var predicate = new PolicyPredicate(expr, parameters, "dept_FINANCE", ImmutableHashSet.Create(StringComparer.Ordinal, "department_id"));
        var rowPolicy = new PolicyPredicateRowPolicy(predicate, targetDialect, new StubPolicyRenderer());

        var baseDecision = new TableAccessDecision(
            Table: ParamsTable,
            IsAllowed: true,
            ColumnAccess: new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase),
            CombinedRowFilterSql: null,
            DeniedReasons: [])
        {
            WriteGrant = new TableWriteDecision(
                RowScope: WriteRowScope.OwnRows,
                WritableColumns: new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "param_id", "department_id", "param_value", "tenant_id"
                },
                MaxRowsPerStatement: 10,
                GrantIds: ["grant-1"],
                Policy: policy)
        }.WithAdditionalRowPolicy(rowPolicy);

        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["analytics"] = new DataSourceConnectionOptions
                    {
                        Provider = provider,
                        ConnectionString = "Host=read.databricks.example",
                        WriteConnectionString = "Host=write.databricks.example"
                    }
                }
            }
        });

        return new BoundedRowWriteService(
            new FakeTableMetadataRepository(meta),
            new SinglePolicyRepository(policy),
            new StaticDecisionPoint(baseDecision),
            auditWriter ?? new NoOpAuditWriter(),
            options,
            connectionFactory ?? new ConditionalConnectionFactory(conn),
            new NoOpSessionInitializer(),
            idempotencyStore: store,
            writeBudgetStore: writeBudgetStore)
        {
            PreCommitTimeout = TimeSpan.FromSeconds(auditTimeoutSeconds)
        };
    }

    private static ClaimsPrincipal CreateUserPrincipal()
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, AliceSid),
            new("tenant_id", TenantA.Value),
            GroupResolutionClaims.CreateMarker(),
            GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)
        };
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private sealed class InterceptingIdempotencyStore(IIdempotencyStore inner) : IIdempotencyStore
    {
        public bool ThrowOnSet { get; set; }

        public Task<T?> GetAsync<T>(string key, CancellationToken ct = default) where T : class =>
            inner.GetAsync<T>(key, ct);

        public Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class =>
            inner.SetIfNotExistsAsync(key, value, ttl, ct);

        public Task SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class
        {
            if (ThrowOnSet)
            {
                throw new InvalidOperationException("Simulated idempotency store failure after DB commit.");
            }

            return inner.SetAsync(key, value, ttl, ct);
        }

        public Task RemoveAsync(string key, CancellationToken ct = default) =>
            inner.RemoveAsync(key, ct);
    }

    private sealed class UnavailableIdempotencyStore : IIdempotencyStore
    {
        public Task<T?> GetAsync<T>(string key, CancellationToken ct = default) where T : class => Task.FromResult<T?>(null);
        public Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class => Task.FromResult(false);
        public Task SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class => Task.CompletedTask;
        public Task RemoveAsync(string key, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StubPolicyRenderer : IPolicyPredicateRenderer
    {
        public RenderedPolicyPredicate Render(PolicyPredicate predicate, TargetSqlDialect dialect, string targetAlias) =>
            new("department_id = @__pol_dept", new Dictionary<string, object?> { ["__pol_dept"] = "FINANCE" });
    }

    private sealed class FakeTableMetadataRepository(TableMetadata metadata) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(table.Equals(metadata.Identifier) ? metadata : null);
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([metadata]);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata m, CancellationToken ct = default) =>
            Task.FromResult(m);
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
        public void NotifyCatalogChanged(long newVersion) { }
    }

    private sealed class SinglePolicyRepository(TableWritePolicy policy) : ITableWritePolicyRepository
    {
        public Task<TableWritePolicy?> GetAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<TableWritePolicy?>(tenant == policy.Tenant && tableId == policy.TableId ? policy : null);
        public Task<IReadOnlyList<TableWritePolicy>> ListAsync(TenantId tenant, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableWritePolicy>>([policy]);
        public Task<TableWritePolicy> UpsertAsync(TableWritePolicy p, CancellationToken ct = default) => Task.FromResult(p);
        public Task<bool> DeleteAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) => Task.FromResult(false);
    }

    private sealed class StaticDecisionPoint(TableAccessDecision decision) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(decision);
        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(objects.Select(_ => decision).ToList());
        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class NoOpAuditWriter : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class ConditionalConnectionFactory(GatedDbConnection conn, Action? onOpen = null) : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            onOpen?.Invoke();
            return Task.FromResult<DbConnection>(conn);
        }
    }

    private sealed class NoOpSessionInitializer : IDbSessionContextInitializer
    {
        public Task<DbTransaction?> InitializeSessionAsync(DbConnection connection, DatabaseDialect dialect, TenantId tenantId, string? userSid = null, string? purpose = null, bool requireTransaction = true, CancellationToken ct = default) =>
            Task.FromResult<DbTransaction?>(null);
        public Task<DbTransaction?> InitializeSessionAsync(DbConnection connection, string? provider, TenantId tenantId, string? userSid = null, string? purpose = null, bool requireTransaction = true, CancellationToken ct = default) =>
            Task.FromResult<DbTransaction?>(null);
        public Task InitializeSessionAsync(DbConnection connection, DbTransaction? tx, DatabaseDialect dialect, TenantId tenantId, string? userSid = null, string? purpose = null, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class GatedDbConnection(Func<Task>? onExecute = null) : DbConnection
    {
        private int _executeCount;
        public int ExecuteCount => Volatile.Read(ref _executeCount);
        public Func<Task>? OnExecute { get; } = onExecute;
        public bool ThrowOnCommit { get; set; }
        public int CommitCount { get; set; }
        public int RollbackCount { get; set; }
        public int IncrementExecuteCount() => Interlocked.Increment(ref _executeCount);

        [AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "prod";
        public override string DataSource => "databricks";
        public override string ServerVersion => "1.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new GatedDbTransaction(this);
        protected override DbCommand CreateDbCommand() => new GatedDbCommand(this);
    }

    private sealed class GatedDbTransaction(GatedDbConnection conn) : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection? DbConnection => conn;

        public override void Commit()
        {
            conn.CommitCount++;
            if (conn.ThrowOnCommit)
            {
                throw new InvalidOperationException("Simulated commit failure.");
            }
        }

        public override void Rollback() => conn.RollbackCount++;
    }

    private sealed class RejectingRowsWriteBudgetStore : IWriteBudgetStore
    {
        public Task<WriteBudgetAcquisition> TryAcquireStatementAsync(TenantId tenantId, string subjectSid, WriteBudgetLimit limit, CancellationToken ct = default) =>
            Task.FromResult(new WriteBudgetAcquisition(true, long.MaxValue, 10, 0));

        public Task<bool> TryRecordAffectedRowsAsync(TenantId tenantId, string subjectSid, long affectedRows, long rowsPerHourLimit, CancellationToken ct = default) =>
            Task.FromResult(false);
    }

    private sealed class StuckAllowAuditWriter : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) =>
            entry.Decision == "ALLOW" ? new TaskCompletionSource().Task.WaitAsync(ct) : Task.CompletedTask;

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FailingAllowAuditWriter : IAuditWriter
    {
        public Task RecordRequiredAsync(AuditLogEntry entry, CancellationToken ct = default) =>
            entry.Decision == "ALLOW"
                ? throw new InvalidOperationException("Simulated audit outage.")
                : Task.CompletedTask;

        public Task RecordBestEffortAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
        public Task RecordAsync(AuditLogEntry entry, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class RemoveFailingIdempotencyStore(IIdempotencyStore inner) : IIdempotencyStore
    {
        public Task<T?> GetAsync<T>(string key, CancellationToken ct = default) where T : class => inner.GetAsync<T>(key, ct);
        public Task<bool> SetIfNotExistsAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class => inner.SetIfNotExistsAsync(key, value, ttl, ct);
        public Task SetAsync<T>(string key, T value, TimeSpan ttl, CancellationToken ct = default) where T : class => inner.SetAsync(key, value, ttl, ct);
        public Task RemoveAsync(string key, CancellationToken ct = default) => throw new InvalidOperationException("Simulated release failure.");
    }

    private sealed class GatedDbCommand(GatedDbConnection conn) : DbCommand
    {
        private readonly GatedParamCollection _params = new();
        [AllowNull]
        public override string CommandText { get; set; } = string.Empty;
        public override int CommandTimeout { get; set; }
        public override CommandType CommandType { get; set; } = CommandType.Text;
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection? DbConnection { get; set; } = conn;
        protected override DbParameterCollection DbParameterCollection => _params;
        protected override DbTransaction? DbTransaction { get; set; }
        public override void Cancel() { }
        public override int ExecuteNonQuery()
        {
            conn.IncrementExecuteCount();
            return 1;
        }
        public override async Task<int> ExecuteNonQueryAsync(CancellationToken cancellationToken)
        {
            conn.IncrementExecuteCount();
            if (conn.OnExecute is not null)
            {
                await conn.OnExecute().ConfigureAwait(false);
            }

            return 1;
        }
        public override object? ExecuteScalar() => null;
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => new GatedDbParameter();
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => throw new NotSupportedException();
    }

    private sealed class GatedParamCollection : DbParameterCollection
    {
        private readonly List<DbParameter> _items = [];
        public override int Count => _items.Count;
        public override object SyncRoot => this;
        public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (var v in values) _items.Add((DbParameter)v!); }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains((DbParameter)value);
        public override bool Contains(string value) => _items.Exists(p => p.ParameterName == value);
        public override void CopyTo(Array array, int index) => ((System.Collections.ICollection)_items).CopyTo(array, index);
        public override System.Collections.IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
        public override int IndexOf(string parameterName) => _items.FindIndex(p => p.ParameterName == parameterName);
        public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
        public override void Remove(object value) => _items.Remove((DbParameter)value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) { var i = IndexOf(parameterName); if (i >= 0) _items.RemoveAt(i); }
        protected override DbParameter GetParameter(int index) => _items[index];
        protected override DbParameter GetParameter(string parameterName) => _items[IndexOf(parameterName)];
        protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, DbParameter value) => _items[IndexOf(parameterName)] = value;
    }

    private sealed class GatedDbParameter : DbParameter
    {
        public override DbType DbType { get; set; }
        public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
        public override bool IsNullable { get; set; } = true;
        [AllowNull]
        public override string ParameterName { get; set; } = string.Empty;
        public override int Size { get; set; }
        [AllowNull]
        public override string SourceColumn { get; set; } = string.Empty;
        public override bool SourceColumnNullMapping { get; set; }
        public override object? Value { get; set; }
        public override void ResetDbType() { }
    }
}

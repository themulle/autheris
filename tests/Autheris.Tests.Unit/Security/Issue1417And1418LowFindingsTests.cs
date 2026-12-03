using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests.Events;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Ownership;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Governance.Requests;
using Autheris.Application.Identity;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Application.Products.Sync;
using Autheris.Application.Security;
using Autheris.Application.State;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Dialects;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance.Requests;
using Autheris.Tests.Unit.Persistence.DialectSql;
using Autheris.Tests.Unit.Products;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Npgsql;
using Shouldly;
using TrinoSqlEngine;
using Xunit;
using static Autheris.Tests.Unit.Governance.Requests.DeputyTestSupport;

namespace Autheris.Tests.Unit.Security;

/// <summary>Tests for #1417 (#4 fence unique race, #5 deputy memoization) and #1418 (#4 compensation logging and audit).</summary>
[Trait("Category", "Security")]
public sealed class Issue1417And1418LowFindingsTests
{
    private static string ProcYaml(string name, string procedure) =>
        $"name: {name}\n" +
        "schema: sales\n" +
        "product_owner: S-1-5-21-1001\n" +
        "data_source: procedures\n" +
        $"procedure: {procedure}\n" +
        "mode: read\n" +
        "rls: session-context\n" +
        "result_table: public.orders\n" +
        "tables:\n" +
        "  - public.orders\n" +
        "outputs:\n" +
        "  - order_id\n" +
        "  - total\n" +
        "integrity:\n" +
        "  ddl_hash: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    [Fact]
    public async Task UcProvisioningStore_ClaimFenceAsync_MapsFirstInsertRaceUniqueViolation_ToUpdateRetryOrRejection()
    {
        bool connRetryWins = false;
        var updateCalls = 0;
        var conn = new FenceScriptedConnection(sql =>
        {
            if (sql.StartsWith("UPDATE ", StringComparison.OrdinalIgnoreCase))
            {
                updateCalls++;
                return updateCalls >= 2 && connRetryWins ? 1 : 0;
            }

            if (sql.StartsWith("INSERT ", StringComparison.OrdinalIgnoreCase))
            {
                throw new FakeUniqueDbException();
            }

            return 0;
        });

        var dialect = new ScriptedDialect(conn) { TreatAsUniqueViolation = true };
        var store = new UcProvisioningStore(new GovernanceRepository(dialect), dialect, timeProvider: new FakeTimeProvider(Now));

        // Case 1: loser holds lower token so retry UPDATE affects 0 rows -> FencingTokenRejectedException
        await Should.ThrowAsync<FencingTokenRejectedException>(() => store.ClaimFenceAsync("sales_dw", 10, CancellationToken.None));
        updateCalls.ShouldBe(2);

        // Case 2: concurrent insert raced before our higher/equal token -> retry UPDATE succeeds with 1 row
        updateCalls = 0;
        connRetryWins = true;
        await store.ClaimFenceAsync("sales_dw", 20, CancellationToken.None);
        updateCalls.ShouldBe(2);
    }

    [Fact]
    public async Task UcProvisioningStore_ClaimFenceAsync_UsesAtomicUpsertForPostgresAndSqlServer()
    {
        var pgConn = new RecordingDbConnection(() => new NpgsqlCommand()) { NonQueryResult = 0 };
        var pgDialect = new PostgreSqlGovernanceDialect(() => pgConn);
        var pgStore = new UcProvisioningStore(new GovernanceRepository(pgDialect), pgDialect, timeProvider: new FakeTimeProvider(Now));

        await Should.ThrowAsync<FencingTokenRejectedException>(() => pgStore.ClaimFenceAsync("sales_dw", 7, CancellationToken.None));
        pgConn.Commands.ShouldHaveSingleItem().CommandText.ShouldContain("ON CONFLICT (data_source) DO UPDATE");
        pgConn.Commands[0].CommandText.ShouldContain("<= EXCLUDED.fencing_token");

        var ssConn = new RecordingDbConnection(() => new SqlCommand()) { NonQueryResult = 0, ScalarResult = 1 };
        var ssDialect = new SqlServerGovernanceDialect(() => ssConn);
        var ssStore = new UcProvisioningStore(new GovernanceRepository(ssDialect), ssDialect, timeProvider: new FakeTimeProvider(Now));

        await Should.ThrowAsync<FencingTokenRejectedException>(() => ssStore.ClaimFenceAsync("sales_dw", 7, CancellationToken.None));
        ssConn.Commands.ShouldContain(c => c.CommandText.Contains("MERGE dbo.UC_PROVISIONING_FENCES WITH (HOLDLOCK)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ContainerGrants_And_DeputyList_MemoizePrincipalMembershipPerPrincipal()
    {
        var relations = new InMemoryDeputyRelationRepository();
        relations.Rows.AddRange(
        [
            Relation(Alice, Bob, Now.AddDays(-1), Now.AddDays(5), source: "hr1", externalId: "b1"),
            Relation(Carol, Bob, Now.AddDays(-1), Now.AddDays(5), source: "hr2", externalId: "b2"),
            Relation(Dave, Bob, Now.AddDays(-1), Now.AddDays(5), source: "hr3", externalId: "b3"),
            Relation(new Person("eve-key", "S-1-5-21-10-20-30-1005"), Bob, Now.AddDays(-1), Now.AddDays(5), source: "hr4", externalId: "b4"),
            Relation(Alice, Carol, Now.AddDays(-1), Now.AddDays(5), source: "hr1", externalId: "c1")
        ]);

        var directory = Directory();
        var inner = new DeputyAuthority(relations, directory, new FakeTimeProvider(Now));

        // 1. PermissionInboxService.GetContainerGrantsAsync
        var inboxCounter = new CountingDeputyAuthority(inner);
        var domains = DomainRepository();
        var caps = new GovernanceCapabilities(domainRepository: domains);
        var inbox = new PermissionInboxService(
            NullFake.Create<IConsentApprovalRepository>(),
            NullFake.Create<IConsentRepository>((m, _) => m.Name == nameof(IConsentRepository.GetConsentPageAsync)
                ? Task.FromResult(new ConsentPage([], null))
                : m.Name == nameof(IConsentRepository.GetPatternConsentsWithPendingDeniesAsync)
                    ? Task.FromResult<IReadOnlyList<Consent>>([])
                    : NullFake.UseDefault),
            new ApproverResolver(domains),
            new ApproverEligibility(caps),
            new SeparationOfDutiesService(),
            caps,
            domains,
            new FakeTimeProvider(Now),
            deputies: inboxCounter,
            deputyRelations: relations);

        var govCaller = ContextFor("user:gov", role: "GovernanceAdmin");
        var page = await inbox.GetContainerGrantsAsync(govCaller, TenantA, new ContainerRef(ContainerKind.Domain, DomainId), null, 20, false);

        page.ShouldNotBeNull();
        page!.Deputies!.Count.ShouldBe(5);
        inboxCounter.MembershipChecks.ShouldBe(2);

        // 2. DeputyRelationService.ListAsync with Container filter (called as owner Bob)
        var listCounter = new CountingDeputyAuthority(inner);
        var deputyService = new DeputyRelationService(
            relations,
            new ScimDeputyIdentityResolver(directory, Realms(), directory),
            caps,
            listCounter,
            domains,
            timeProvider: new FakeTimeProvider(Now));

        var ownerBob = ContextFor(Bob, groups: [OwnerGroupSid]);
        var listed = await deputyService.ListAsync(ownerBob, TenantA, holdsSyncRight: false, new DeputyRelationQuery(Container: new ContainerRef(ContainerKind.Domain, DomainId)));

        listed.Outcome.ShouldBe(DeputyRelationOutcome.Ok);
        listed.Relations!.Count.ShouldBe(5);
        listCounter.MembershipChecks.ShouldBe(2);
    }

    [Fact]
    public async Task ProductSyncService_LogsAndAuditsCompensationFailure_WhileContinuingRemainingRollbacks()
    {
        var store = new InMemoryDataProductRepository();
        var audit = new RecordingAuditWriter();
        var registry = new InMemoryProcedureRegistry();
        var procRepo = new FailSecondUpsertAndDeleteProcRepo("proc_two");
        var tableRepo = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = new TableIdentifier("procedures", "public", "orders"),
            Table = new Table { TableName = "orders", SchemaName = "public", SourceName = "procedures" },
            Columns =
            [
                new TableColumn { ColumnName = "order_id", DataType = "int" },
                new TableColumn { ColumnName = "total", DataType = "decimal" }
            ]
        });

        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["procedures"] = new() { Provider = "SqlServer", ConnectionString = "Server=.;Database=proc;" }
                }
            },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions
                {
                    Enabled = true,
                    Directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "empty-" + Guid.NewGuid().ToString("N")),
                    ConnectionName = "procedures",
                    AllowedSchemas = ["api"],
                    RequireDdlHashForDeclared = true,
                    MaxTimeoutSeconds = 60
                }
            }
        });

        var loader = new ProcedureDefinitionLoader(registry, options);
        var ownership = new AllowOwnerOwnership(ProductHarness.SyncIdentity);
        var authority = new ProductAuthorityService(ownership, store);
        var productService = new DataProductService(
            store,
            authority,
            new ProductCatalogColumns(tableRepo),
            FastSqlEngine.Default,
            ownership,
            audit,
            NullFake.Create<IConsentEventOutbox>());
        var logger = new CapturingProductSyncLogger();

        var sync = new ProductSyncService(
            productService,
            store,
            audit,
            registry,
            new FakeTimeProvider(Now),
            loader,
            procRepo,
            tableRepo,
            logger: logger);

        var caller = new ProductCaller(ProductHarness.SyncIdentity, ProductHarness.Tenant, false, true, false);
        var req = new ProductSyncRequest(
            caller,
            "abcdef1",
            [
                new ProductSyncFile("sales/proc_one.proc.yaml", ProcYaml("proc_one", "api.usp_one")),
                new ProductSyncFile("sales/proc_two.proc.yaml", ProcYaml("proc_two", "api.usp_two"))
            ]);

        await Should.ThrowAsync<InvalidOperationException>(() => sync.ApplyAsync(req));

        // Product rollback compensations still ran for both items even though procedure DeleteAsync threw during compensation.
        (await store.GetProductAsync(ProductHarness.Tenant, "sales", "proc_one")).ShouldBeNull();
        (await store.GetProductAsync(ProductHarness.Tenant, "sales", "proc_two")).ShouldBeNull();

        logger.Messages.ShouldContain(m => m.Contains("InvalidOperationException", StringComparison.Ordinal));
        var rejected = audit.Entries.Last(e => e.EventType == AuditEventTypes.ProductSyncRejected);
        using var doc = JsonDocument.Parse(rejected.DetailsJson!);
        doc.RootElement.GetProperty("detail").GetProperty("compensation_failed").GetInt32().ShouldBe(1);
    }

    private static IIdentityRealmRegistry Realms() =>
        NullFake.Create<IIdentityRealmRegistry>((m, args) => m.Name switch
        {
            nameof(IIdentityRealmRegistry.GetAllRealms) => (IReadOnlyList<IdentityRealm>)[new IdentityRealm(Realm, IdentityRealmKind.Customer, TenantBindingSpecification.Fixed(TenantA))],
            nameof(IIdentityRealmRegistry.TryGetRealm) => string.Equals((string?)args![0], Realm, StringComparison.OrdinalIgnoreCase),
            _ => NullFake.UseDefault
        });

    private sealed class CountingDeputyAuthority(IDeputyAuthority inner) : IDeputyAuthority
    {
        public int MembershipChecks { get; private set; }

        public ValueTask<IReadOnlyList<DeputyRelation>> GetActiveRelationsAsync(SecurityPrincipalContext? caller, TenantId tenant, CancellationToken ct = default) =>
            inner.GetActiveRelationsAsync(caller, tenant, ct);

        public ValueTask<bool> IsPrincipalOwnerMemberAsync(TenantId tenant, DeputyRelation relation, Sid ownerGroupSid, CancellationToken ct = default)
        {
            MembershipChecks++;
            return inner.IsPrincipalOwnerMemberAsync(tenant, relation, ownerGroupSid, ct);
        }

        public ValueTask<bool> IsPrincipalSubjectAsync(TenantId tenant, DeputyRelation relation, string? subjectRef, CancellationToken ct = default) =>
            inner.IsPrincipalSubjectAsync(tenant, relation, subjectRef, ct);
    }

    private sealed class AllowOwnerOwnership(Sid owner) : IContainerOwnership
    {
        public Task<IReadOnlyList<ContainerOwnerEntry>> GetDataOwnersForTableAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ContainerOwnerEntry>>([new ContainerOwnerEntry { AdSid = owner, IsActive = true }]);

        public Task<bool> IsAuthorizedApproverForTableAsync(TableIdentifier table, Sid approverSid, CancellationToken ct = default) =>
            Task.FromResult(approverSid == owner);
    }

    private sealed class FailSecondUpsertAndDeleteProcRepo(string failUpsertName) : IProcedureDefinitionRepository
    {
        public Task<SyncedProcedureDefinition?> GetAsync(TenantId tenantId, string name, CancellationToken ct = default) =>
            Task.FromResult<SyncedProcedureDefinition?>(null);

        public Task<IReadOnlyList<SyncedProcedureDefinition>> ListActiveAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<SyncedProcedureDefinition>>([]);

        public Task UpsertAsync(SyncedProcedureDefinition definition, CancellationToken ct = default) =>
            string.Equals(definition.Name, failUpsertName, StringComparison.OrdinalIgnoreCase)
                ? throw new InvalidOperationException("simulated upsert failure")
                : Task.CompletedTask;

        public Task DeactivateByProductAsync(TenantId tenantId, string productSchema, string productName, string commitSha, DateTimeOffset updatedAt, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task DeleteAsync(TenantId tenantId, string name, CancellationToken ct = default) =>
            throw new InvalidOperationException("simulated delete compensation failure");
    }

    private sealed class CapturingProductSyncLogger : ILogger<ProductSyncService>
    {
        public List<string> Messages { get; } = [];
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => DummyScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));

        private sealed class DummyScope : IDisposable
        {
            public static readonly DummyScope Instance = new();
            public void Dispose() { }
        }
    }

    private sealed class FakeUniqueDbException : DbException;

    private sealed class ScriptedDialect(DbConnection conn) : IGovernanceSqlDialect
    {
        public bool TreatAsUniqueViolation { get; set; }
        public string Upsert(GovernanceTable table, ReadOnlySpan<string> keyColumns, ReadOnlySpan<string> valueColumns) => string.Empty;
        public string UpsertAccumulate(GovernanceTable table, ReadOnlySpan<string> keyColumns, ReadOnlySpan<string> setOnInsertColumns, ReadOnlySpan<string> counterColumns) => string.Empty;
        public string InsertReturning(string column) => string.Empty;
        public string LockRowsForUpdate => string.Empty;
        public string UtcNow => string.Empty;
        public string JsonValue(string column, string path) => string.Empty;
        public string StringAggregate(string expr, string separator) => string.Empty;
        public string LimitWithoutOrder(int n) => string.Empty;
        public bool IsUniqueViolation(DbException ex) => TreatAsUniqueViolation;
        public bool IsTransient(DbException ex) => false;
        public IParameterBudgetProvider ParameterBudget => DatabaseParameterBudgetProvider.Instance;
        public DbConnection CreateConnection() => conn;
    }

    private sealed class FenceScriptedConnection(Func<string, int> onNonQuery) : DbConnection
    {
        public Func<string, int> OnNonQuery { get; set; } = onNonQuery;
        [AllowNull] public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "scripted";
        public override string DataSource => "scripted";
        public override string ServerVersion => "0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new ScriptedTx(this);
        protected override DbCommand CreateDbCommand() => new ScriptedCmd(this);

        private sealed class ScriptedTx(DbConnection conn) : DbTransaction
        {
            public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
            protected override DbConnection DbConnection => conn;
            public override void Commit() { }
            public override void Rollback() { }
        }

        private sealed class ScriptedCmd(FenceScriptedConnection owner) : DbCommand
        {
            private readonly NpgsqlCommand _inner = new();
            [AllowNull] public override string CommandText { get; set; } = string.Empty;
            public override int CommandTimeout { get; set; }
            public override CommandType CommandType { get; set; }
            public override bool DesignTimeVisible { get; set; }
            public override UpdateRowSource UpdatedRowSource { get; set; }
            protected override DbConnection? DbConnection { get => owner; set { } }
            protected override DbParameterCollection DbParameterCollection => _inner.Parameters;
            protected override DbTransaction? DbTransaction { get; set; }
            public override void Cancel() { }
            public override int ExecuteNonQuery() => owner.OnNonQuery(CommandText);
            public override object? ExecuteScalar() => 0L;
            public override void Prepare() { }
            protected override DbParameter CreateDbParameter() => _inner.CreateParameter();
            protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => new DataTable().CreateDataReader();
            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    _inner.Dispose();
                }

                base.Dispose(disposing);
            }
        }
    }
}

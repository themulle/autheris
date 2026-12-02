namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Olap;
using Autheris.Application.Policy;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.State.Caching.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Mcp;
using Autheris.Infrastructure.RateLimiting;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

public sealed class McpQuerySqlCostQuotaTests
{
    private const string Tenant = "tenant-1";
    private const string UserSid = "S-1-5-21-1402-1";

    private static McpToolDefinition QuerySqlTool =>
        McpDatasetTools.Definitions().First(t => t.Name == McpDatasetTools.QuerySql);

    private static McpSessionContext CreateSession(string userSid = UserSid, string tenantId = Tenant) =>
        new(
            SessionId: "mcp-sess-1402",
            ServicePrincipalId: "agent-client",
            TenantId: tenantId,
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: userSid,
            Roles: ["Consumer"],
            GroupSids: [],
            ClientIp: "127.0.0.1",
            IsReadOnly: false,
            AdditionalClaims: new Dictionary<string, string>());

    private static ClaimsPrincipal CreateHttpUser(string userSid = UserSid, string tenantId = Tenant) =>
        new(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, userSid),
                new Claim(ClaimTypes.NameIdentifier, userSid),
                new Claim(ClaimTypes.Role, "Consumer"),
                new Claim("client_id", "agent-client"),
                new Claim("tenant_id", tenantId),
                new Claim("tid", tenantId),
                Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
                Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete)
            ],
            "TestAuth"));

    private static TableMetadata TableMeta(string source, string tableName, params string[] extraColumns)
    {
        var columns = new List<TableColumn>
        {
            new() { ColumnName = "id", DataType = "integer" },
            new() { ColumnName = "name", DataType = "varchar" }
        };
        foreach (var col in extraColumns)
        {
            columns.Add(new TableColumn { ColumnName = col, DataType = "integer" });
        }

        return new TableMetadata
        {
            Identifier = new TableIdentifier(source, "public", tableName),
            Table = new Table
            {
                TableName = tableName,
                SchemaName = "public",
                SourceName = source,
                SourceType = "PostgreSQL",
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns = columns,
            PrimaryKeyColumns = ["id"]
        };
    }

    private static string SqlArgs(string sql, string? dataSource = null) =>
        dataSource is null
            ? JsonSerializer.Serialize(new { sql })
            : JsonSerializer.Serialize(new { sql, dataSource });

    private static (
        GatewayMcpQueryExecutor McpExecutor,
        GovernedSqlExecutionService SqlService,
        TransactionalSqlConnectionFactory ConnectionFactory,
        FakeTimeProvider Time,
        CountingStagingService Staging)
        CreateHarness(
            int maxStatementCost = 2000,
            int maxTokensCapacity = 1000,
            double refillRatePerSecond = 0.0,
            int baseCost = 1,
            double rowCostFactor = 0.5,
            int executionSecondCost = 0,
            bool enableCrossSource = false)
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));
        var options = new GatewayOptions
        {
            Mcp = new McpOptions { Enabled = true, MaxResultRows = 1000 },
            QueryCost = new QueryCostOptions
            {
                BaseCost = baseCost,
                FailureFee = 5,
                RowCostFactor = rowCostFactor
            },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "sales",
                AllowedDataSources = enableCrossSource ? ["sales", "warehouse"] : ["sales"],
                Cost = new WebSqlCostOptions
                {
                    MaxStatementCost = maxStatementCost,
                    ExecutionSecondCost = executionSecondCost
                },
                CrossSource = new CrossSourceOptions
                {
                    Enabled = enableCrossSource,
                    AllowedTransports = enableCrossSource ? ["WebSql", "Mcp"] : ["WebSql"]
                }
            },
            RateLimiting = new RateLimitingOptions
            {
                ClientTiers = new ClientTierOptions
                {
                    TierLimits = new Dictionary<string, ClientTierLimitOverride>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["Standard"] = new ClientTierLimitOverride
                        {
                            MaxCostPerQuery = 250,
                            MaxTokensCapacity = maxTokensCapacity,
                            TokenRefillRatePerSecond = refillRatePerSecond
                        }
                    }
                }
            },
            DataSources = new SqlDataSourceOptions
            {
                Connections =
                {
                    ["sales"] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSQL",
                        ConnectionString = "Host=localhost;Database=sales;Username=u;Password=p"
                    },
                    ["warehouse"] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSQL",
                        ConnectionString = "Host=localhost;Database=warehouse;Username=u;Password=p"
                    }
                }
            }
        };

        var optsWrapper = Options.Create(options);
        var tableRepo = new InMemoryTableMetadataRepository(
            TableMeta("sales", "orders", "cid"),
            TableMeta("sales", "customers"),
            TableMeta("warehouse", "shipments", "order_id"));
        var consentResolution = new StubConsentResolutionService(table =>
            TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), hasUnconstrainedColumnAllow: true));

        var limiter = new InMemoryRateLimiterService(timeProvider: time);
        var tierResolver = new ClientTierResolver(NullLogger<ClientTierResolver>.Instance, optsWrapper);
        var costQuota = new QueryCostQuota(tierResolver, limiter, optsWrapper);

        var connFactory = new TransactionalSqlConnectionFactory(() => new SingleRowReader());

        var env = new TestHostEnvironment("Development");
        var digester = new CompiledSqlAuditDigester(optsWrapper, null, env);
        var staging = new CountingStagingService();
        var olapEngine = new StubDuckDbOlapEngine();

        IFederatedQueryExecutionService? federatedService = enableCrossSource
            ? new FederatedDuckDbExecutionService(
                optsWrapper,
                NullAuditLogRepository.Instance,
                new CrossSourceQueryRouter(tableRepo, options.WebSql.CrossSource, options.WebSql),
                new CrossSourcePlanner(FastSqlEngine.Default),
                staging,
                olapEngine,
                sqlEngine: FastSqlEngine.Default,
                consentResolution: consentResolution,
                consentRepository: new InMemoryConsentRepository(),
                auditDigester: digester,
                costQuota: costQuota)
            : null;

        var sqlService = GovernedSqlExecutionServiceFactory.Create(
            optsWrapper,
            NullAuditLogRepository.Instance,
            executionGuard: GovernedTestSupport.Guard,
            consentResolution: consentResolution,
            tableRepository: tableRepo,
            connectionFactory: connFactory,
            policyFactory: GovernedTestSupport.PolicyFactory(tableRepo, optsWrapper),
            typedPolicies: GovernedTestSupport.TypedPolicies(optsWrapper),
            consentRepository: new InMemoryConsentRepository(),
            auditDigester: digester,
            auditWriter: new InMemoryAuditWriter(),
            environment: env,
            federatedExecutionService: federatedService,
            costQuota: costQuota,
            logger: NullLogger<GovernedSqlExecutionService>.Instance);

        var handler = new McpToolExecutionHandler(
            sqlService,
            new StubDataQueryService(),
            new StubCatalogDiscoveryService(),
            new StubApiDispatcherService(),
            new InMemoryLineageGraphStore(),
            tableRepo,
            gatewayOptions: optsWrapper,
            logger: NullLogger<McpToolExecutionHandler>.Instance,
            timeProvider: time);

        var mcpExecutor = new GatewayMcpQueryExecutor(
            new UnusedExecutorProvider(),
            new StubGatewayExecutionService(),
            NullLogger<GatewayMcpQueryExecutor>.Instance,
            new FixedOptionsMonitor(options),
            new PersistedToolValidator(),
            toolExecutionHandler: handler);

        return (mcpExecutor, sqlService, connFactory, time, staging);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_OverCost_RejectedWithQueryCostExceededAndMatchesWebSql()
    {
        var (mcp, sqlService, connFactory, _, _) = CreateHarness(maxStatementCost: 100, maxTokensCapacity: 10_000);
        var session = CreateSession();
        var httpUser = CreateHttpUser();
        var tenant = new TenantId(Tenant);

        const string expensiveSql = "SELECT o.id, c.name FROM sales.public.orders o JOIN sales.public.customers c ON o.cid = c.id";
        const string cheapSql = "SELECT id, name FROM sales.public.orders LIMIT 5";

        // 1. Expensive statement over MCP query_sql fails with QUERY_COST_QUOTA_EXCEEDED and cost members before opening a DB connection.
        var mcpExpensiveJson = await mcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(expensiveSql), session);
        using (var doc = JsonDocument.Parse(mcpExpensiveJson))
        {
            var err = doc.RootElement.GetProperty("error");
            err.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.QueryCostExceeded);
            err.GetProperty("message").GetString().ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.QueryCostExceeded));
            int mcpEstimated = err.GetProperty("estimatedCost").GetInt32();
            int mcpMaxAllowed = err.GetProperty("maxAllowedCost").GetInt32();
            mcpEstimated.ShouldBeGreaterThan(100);
            mcpMaxAllowed.ShouldBe(100);

            connFactory.CreateCalls.Count.ShouldBe(0, "over-cost MCP query_sql must fail before opening any data source connection");

            // 2. The exact same statement over HTTP WebSQL fails with the identical EstimatedCost and MaxAllowedCost.
            var httpEx = await Should.ThrowAsync<SqlCostExceededException>(() =>
                sqlService.ExecuteQueryBufferedAsync(
                    new GovernedSqlQueryRequest(expensiveSql, Transport: SqlTransports.WebSql),
                    httpUser,
                    tenant));
            httpEx.EstimatedCost.ShouldBe(mcpEstimated);
            httpEx.MaxAllowedCost.ShouldBe(mcpMaxAllowed);
            connFactory.CreateCalls.Count.ShouldBe(0);
        }

        // 3. Counter-check: cheap statement passes on both MCP query_sql and HTTP WebSQL.
        var mcpCheapJson = await mcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(cheapSql), session);
        using (var cheapDoc = JsonDocument.Parse(mcpCheapJson))
        {
            cheapDoc.RootElement.TryGetProperty("error", out _).ShouldBeFalse(mcpCheapJson);
            cheapDoc.RootElement.GetProperty("rowCount").GetInt32().ShouldBe(1);
        }

        var httpCheap = await sqlService.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(cheapSql, Transport: SqlTransports.WebSql),
            httpUser,
            tenant);
        httpCheap.RowCount.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_DrawsFromSharedCostTokenBucket_WithWebSql_AndRefills()
    {
        // Deterministic cost: BaseCost = 30, RowCostFactor = 0, ExecutionSecondCost = 0 => reserve = 30, settle = 30.
        var (mcp, sqlService, _, time, _) = CreateHarness(
            maxStatementCost: 2000,
            maxTokensCapacity: 50,
            refillRatePerSecond: 5.0,
            baseCost: 30,
            rowCostFactor: 0.0,
            executionSecondCost: 0);
        var session = CreateSession();
        var httpUser = CreateHttpUser();
        var tenant = new TenantId(Tenant);
        const string cheapSql = "SELECT id, name FROM sales.public.orders LIMIT 5";

        // 1. First query via MCP query_sql succeeds and consumes 30 of the 50-token bucket (20 left).
        var firstMcp = await mcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(cheapSql), session);
        using (var firstDoc = JsonDocument.Parse(firstMcp))
        {
            firstDoc.RootElement.TryGetProperty("error", out _).ShouldBeFalse(firstMcp);
        }

        // 2. Subsequent HTTP WebSQL call for the same caller requires 30 tokens -> exhausted (only 20 left in shared bucket).
        var webSqlEx = await Should.ThrowAsync<SqlQuotaExhaustedException>(() =>
            sqlService.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(cheapSql, Transport: SqlTransports.WebSql),
                httpUser,
                tenant));
        webSqlEx.RetryAfterSeconds.ShouldBeGreaterThan(0);

        // 3. Another MCP query_sql call is also rejected with RATE_LIMIT_EXCEEDED and retryAfterSeconds.
        var secondMcp = await mcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(cheapSql), session);
        using (var secondDoc = JsonDocument.Parse(secondMcp))
        {
            var err = secondDoc.RootElement.GetProperty("error");
            err.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.RateLimitExceeded);
            err.GetProperty("retryAfterSeconds").GetInt32().ShouldBeGreaterThan(0);
        }

        // 4. Advance FakeTimeProvider by 3 seconds (refills 15 tokens => 35 available) -> query_sql succeeds again.
        time.Advance(TimeSpan.FromSeconds(3));
        var refilledMcp = await mcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(cheapSql), session);
        using (var refilledDoc = JsonDocument.Parse(refilledMcp))
        {
            refilledDoc.RootElement.TryGetProperty("error", out _).ShouldBeFalse(refilledMcp);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QuerySql_FederatedDuckDb_EnforcesCostAndSharedBucketOnMcp()
    {
        var (mcp, sqlService, _, _, staging) = CreateHarness(
            maxStatementCost: 100,
            maxTokensCapacity: 10_000,
            enableCrossSource: true);
        var session = CreateSession();
        var httpUser = CreateHttpUser();
        var tenant = new TenantId(Tenant);

        const string expensiveFederatedSql =
            "SELECT o.id, s.order_id FROM sales.public.orders o JOIN warehouse.public.shipments s ON o.id = s.order_id";

        var mcpJson = await mcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(expensiveFederatedSql), session);
        using (var doc = JsonDocument.Parse(mcpJson))
        {
            var err = doc.RootElement.GetProperty("error");
            err.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.QueryCostExceeded);
            int est = err.GetProperty("estimatedCost").GetInt32();
            int max = err.GetProperty("maxAllowedCost").GetInt32();
            est.ShouldBeGreaterThan(100);
            max.ShouldBe(100);
            staging.CallCount.ShouldBe(0, "over-cost federated MCP query_sql must reject before staging");

            var httpEx = await Should.ThrowAsync<SqlCostExceededException>(() =>
                sqlService.ExecuteQueryBufferedAsync(
                    new GovernedSqlQueryRequest(expensiveFederatedSql, Transport: SqlTransports.WebSql),
                    httpUser,
                    tenant));
            httpEx.EstimatedCost.ShouldBe(est);
            httpEx.MaxAllowedCost.ShouldBe(max);
            staging.CallCount.ShouldBe(0);
        }

        // Cheap federated query passes on MCP (estimatedCost = 30 + 25 = 55 <= 58), settles at BaseCost (30),
        // leaving 28 tokens in the shared bucket so a subsequent 30-cost WebSQL query is exhausted.
        var (cheapMcp, cheapSqlService, _, _, cheapStaging) = CreateHarness(
            maxStatementCost: 2000,
            maxTokensCapacity: 58,
            refillRatePerSecond: 0.0,
            baseCost: 30,
            rowCostFactor: 0.0,
            executionSecondCost: 0,
            enableCrossSource: true);
        const string cheapFederatedSql =
            "SELECT o.id FROM sales.public.orders o JOIN warehouse.public.shipments s ON o.id = s.order_id LIMIT 1";

        var okJson = await cheapMcp.ExecuteOperationAsync(QuerySqlTool, SqlArgs(cheapFederatedSql), session);
        using (var okDoc = JsonDocument.Parse(okJson))
        {
            okDoc.RootElement.TryGetProperty("error", out _).ShouldBeFalse(okJson);
            cheapStaging.CallCount.ShouldBe(1);
        }

        var bucketEx = await Should.ThrowAsync<SqlQuotaExhaustedException>(() =>
            cheapSqlService.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id, name FROM sales.public.orders LIMIT 1", Transport: SqlTransports.WebSql),
                httpUser,
                tenant));
        bucketEx.RetryAfterSeconds.ShouldBeGreaterThan(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlannedTableRead_OverMcp_IsNotChargedByWebSqlCostGate()
    {
        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = "sales", AllowedDataSources = ["sales"] },
            DataSources = new SqlDataSourceOptions
            {
                Connections =
                {
                    ["sales"] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSQL",
                        ConnectionString = "Host=localhost;Database=sales;Username=u;Password=p"
                    }
                }
            }
        };

        var optsWrapper = Options.Create(options);
        var tableRepo = new InMemoryTableMetadataRepository(TableMeta("sales", "orders"));
        var consentResolution = new StubConsentResolutionService(table =>
            TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), hasUnconstrainedColumnAllow: true));
        var connFactory = new TransactionalSqlConnectionFactory(() => new SingleRowReader());
        var recordingQuota = new RecordingCostQuota();

        var sqlService = GovernedSqlExecutionServiceFactory.Create(
            optsWrapper,
            NullAuditLogRepository.Instance,
            executionGuard: GovernedTestSupport.Guard,
            consentResolution: consentResolution,
            tableRepository: tableRepo,
            connectionFactory: connFactory,
            policyFactory: GovernedTestSupport.PolicyFactory(tableRepo, optsWrapper),
            typedPolicies: GovernedTestSupport.TypedPolicies(optsWrapper),
            consentRepository: new InMemoryConsentRepository(),
            auditWriter: new InMemoryAuditWriter(),
            environment: new TestHostEnvironment("Development"),
            costQuota: recordingQuota,
            logger: NullLogger<GovernedSqlExecutionService>.Instance);

        var result = await sqlService.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest("SELECT id, name FROM sales.public.orders LIMIT 1", Transport: SqlTransports.Mcp, PlannedTableRead: true),
            CreateHttpUser(),
            new TenantId(Tenant));

        result.RowCount.ShouldBe(1);
        recordingQuota.Calls.ShouldBeEmpty();
    }

    private sealed class FixedOptionsMonitor(GatewayOptions value) : IOptionsMonitor<GatewayOptions>
    {
        public GatewayOptions CurrentValue => value;
        public GatewayOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<GatewayOptions, string?> listener) => null;
    }

    private sealed class UnusedExecutorProvider : IRequestExecutorProvider
    {
        public ImmutableArray<string> SchemaNames { get; } = [ISchemaDefinition.DefaultName];
        public ValueTask<IRequestExecutor> GetExecutorAsync(string? schemaName = null, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed class StubDataQueryService : IGovernedDataQueryService
    {
        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, Autheris.Domain.Model.RequestContext context, CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    private sealed class StubApiDispatcherService : IApiDispatcherService
    {
        public Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> InvokeApiAsync(string endpoint, string method, IReadOnlyDictionary<string, object?>? parameters = null, object? body = null, Autheris.Domain.Model.RequestContext? context = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetOpenApiJsonAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class CountingStagingService : IFederatedStagingService
    {
        public int CallCount { get; private set; }

        public Task<IReadOnlyList<OlapTableSource>> StageAsync(
            IReadOnlyList<StagingTableRequest> tables,
            ClaimsPrincipal user,
            TenantId tenantId,
            FederationBudget budget,
            CancellationToken ct = default)
        {
            CallCount++;
            IReadOnlyList<OlapTableSource> result = [];
            return Task.FromResult(result);
        }
    }

    private sealed class StubDuckDbOlapEngine : IDuckDbOlapEngine
    {
        public Task<OlapQueryResult> ExecuteOlapQueryAsync(OlapQueryRequest request, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<OlapQueryResult> ExecuteGeneratedAsync(
            GeneratedOlapQuery query,
            IReadOnlyList<OlapTableSource> sources,
            int? limit = null,
            CancellationToken ct = default)
            => Task.FromResult(new OlapQueryResult(["id"], [[1]], 1, TimeSpan.FromMilliseconds(1)));

        public void Dispose() { }
    }

    private sealed class SingleRowReader : DbDataReader
    {
        private int _row = -1;

        public override int FieldCount => 2;
        public override bool HasRows => true;
        public override bool IsClosed => false;
        public override int RecordsAffected => -1;
        public override int Depth => 0;
        public override object this[int ordinal] => GetValue(ordinal);
        public override object this[string name] => GetValue(GetOrdinal(name));
        public override bool GetBoolean(int ordinal) => throw new NotSupportedException();
        public override byte GetByte(int ordinal) => throw new NotSupportedException();
        public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length) => 0;
        public override char GetChar(int ordinal) => throw new NotSupportedException();
        public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) => 0;
        public override string GetDataTypeName(int ordinal) => ordinal == 0 ? "integer" : "varchar";
        public override DateTime GetDateTime(int ordinal) => throw new NotSupportedException();
        public override decimal GetDecimal(int ordinal) => throw new NotSupportedException();
        public override double GetDouble(int ordinal) => throw new NotSupportedException();
        public override Type GetFieldType(int ordinal) => ordinal == 0 ? typeof(int) : typeof(string);
        public override float GetFloat(int ordinal) => throw new NotSupportedException();
        public override Guid GetGuid(int ordinal) => throw new NotSupportedException();
        public override short GetInt16(int ordinal) => throw new NotSupportedException();
        public override int GetInt32(int ordinal) => ordinal == 0 ? 1 : throw new NotSupportedException();
        public override long GetInt64(int ordinal) => ordinal == 0 ? 1L : throw new NotSupportedException();
        public override string GetName(int ordinal) => ordinal == 0 ? "id" : "name";
        public override int GetOrdinal(string name) => string.Equals(name, "id", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
        public override string GetString(int ordinal) => ordinal == 1 ? "row-1" : "1";
        public override object GetValue(int ordinal) => ordinal == 0 ? 1 : "row-1";
        public override int GetValues(object[] values) { values[0] = 1; values[1] = "row-1"; return 2; }
        public override bool IsDBNull(int ordinal) => false;
        public override bool NextResult() => false;
        public override bool Read() => ++_row == 0;
        public override System.Collections.IEnumerator GetEnumerator() => throw new NotSupportedException();
    }

    private sealed class TransactionalSqlConnectionFactory(Func<DbDataReader> readerFactory) : ISqlConnectionFactory
    {
        public List<DataSourceConnectionOptions> CreateCalls { get; } = [];

        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            CreateCalls.Add(options);
            return Task.FromResult<DbConnection>(new TransactionalDbConnection(readerFactory));
        }
    }

    private sealed class TransactionalDbConnection(Func<DbDataReader> readerFactory) : DbConnection
    {
        [System.Diagnostics.CodeAnalysis.AllowNull]
        public override string ConnectionString { get; set; } = string.Empty;
        public override string Database => "sales";
        public override string DataSource => "localhost";
        public override string ServerVersion => "16.0";
        public override ConnectionState State => ConnectionState.Open;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => new NoOpDbTransaction(this);
        protected override DbCommand CreateDbCommand() => new SpyDbCommand { OnExecuteReader = (_, _) => readerFactory() };
    }

    private sealed class NoOpDbTransaction(DbConnection connection) : DbTransaction
    {
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection DbConnection => connection;
        public override void Commit() { }
        public override void Rollback() { }
    }
}

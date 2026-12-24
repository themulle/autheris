namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Connectors;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

public sealed class FederatedExecutionParityAndQuotaTests
{

    private static ClaimsPrincipal Caller() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-FED-1")
        ], "TestAuth")));

    private static (GovernedSqlExecutionService Governed, FederatedDuckDbExecutionService Federated, CountingQueryCostQuota Quota) CreateHarness(int orderRows = 1, string? deniedTable = null)
    {
        var ordersMeta = new TableMetadata
        {
            Identifier = new TableIdentifier("crm", "public", "orders"),
            Table = new Table
            {
                TableName = "orders",
                SchemaName = "public",
                SourceType = "PostgreSql",
                DataSourceType = DataSourceType.Sql,
                SourceName = "crm",
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "tracking_id", DataType = "varchar" }
            ]
        };

        var shipmentsMeta = new TableMetadata
        {
            Identifier = new TableIdentifier("logistics", "v1", "shipments"),
            Table = new Table
            {
                TableName = "shipments",
                SchemaName = "v1",
                SourceType = "Http",
                DataSourceType = DataSourceType.HttpDeclarative,
                SourceName = "logistics",
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://api.logistics.internal",
                    PathTemplate = "/shipments",
                    CompleteResponse = true
                }
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "varchar" },
                new TableColumn { ColumnName = "status", DataType = "varchar" }
            ]
        };

        var tables = new InMemoryTableMetadataRepository([ordersMeta, shipmentsMeta]);
        var connectors = new InMemoryConnectorRegistry();
        connectors.RegisterConnector("crm", new StubAutherisConnector("crm",
            Enumerable.Range(0, orderRows)
                .Select(i => (Dictionary<string, object?>)new() { ["id"] = 101 + i, ["tracking_id"] = "TRK-1" })
                .ToList()));
        connectors.RegisterConnector("logistics", new StubAutherisConnector("logistics",
        [
            new Dictionary<string, object?> { ["id"] = "TRK-1", ["status"] = "IN_TRANSIT" }
        ]));

        var gatewayOptions = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["other_default", "crm", "logistics"] },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "other_default",
                CrossSource = new CrossSourceOptions
                {
                    Enabled = true,
                    AllowedTransports = ["WebSql", "Trino"]
                }
            },
            DuckDbOlap = new DuckDbOlapOptions
            {
                Enabled = true,
                MaxMemory = "128MB",
                MaxTempDirectorySize = "0B"
            }
        };
        var options = Options.Create(gatewayOptions);
        var auditRepo = new InMemoryAuditLogRepository();
        var quota = new CountingQueryCostQuota();
        var pdp = new AllowAllAccessDecisionPoint(deniedTable);
        var staging = new FederatedStagingService(
            connectors,
            StubColumnMaskingProvider.Null,
            auditRepo,
            options,
            NullLogger<FederatedStagingService>.Instance);
        var duckDb = new DuckDbOlapEngine(gatewayOptions.DuckDbOlap, NullLogger<DuckDbOlapEngine>.Instance);
        var router = new CrossSourceQueryRouter(tables, gatewayOptions.WebSql.CrossSource, gatewayOptions);
        var planner = new CrossSourcePlanner(FastSqlEngine.Default);

        var federated = new FederatedDuckDbExecutionService(
            options,
            auditRepo,
            router,
            planner,
            staging,
            duckDb,
            sqlEngine: FastSqlEngine.Default,
            consentResolution: StubConsentResolutionService.AllowUnconstrained(),
            consentRepository: new InMemoryConsentRepository(),
            logger: NullLogger<FederatedDuckDbExecutionService>.Instance,
            costQuota: quota,
            accessDecisionPoint: pdp);

        var governed = GovernedSqlExecutionServiceFactory.Create(
            options: options,
            auditLogRepository: auditRepo,
            executionGuard: GovernedTestSupport.Guard,
            tableRepository: tables,
            connectionFactory: new SpySqlConnectionFactory(),
            sqlEngine: FastSqlEngine.Default,
            policyFactory: GovernedTestSupport.PolicyFactory(tables, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options),
            federatedExecutionService: federated,
            accessDecisionPoint: pdp,
            costQuota: quota);

        return (governed, federated, quota);
    }

    [Fact]
    public async Task ExecuteQueryBufferedAsync_WithPreAdmittedRequest_MakesZeroExtraAdmitCalls()
    {
        var (_, federated, quota) = CreateHarness();
        var preAdmitted = new QueryCostAdmission(
            QueryCostOutcome.Admitted,
            "S-1-5-21-FED-1",
            ClientQuotaPolicy.ForTier(ClientTier.Standard),
            ReservedCost: 50,
            MaxAllowedCost: 2000,
            RemainingTokens: 9950,
            RetryAfterSeconds: 0,
            Scope: "tenant_test");

        var request = new GovernedSqlQueryRequest(
            "SELECT o.id, s.status FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.tracking_id = s.id",
            Transport: SqlTransports.Trino)
        {
            Admission = preAdmitted
        };

        var result = await federated.ExecuteQueryBufferedAsync(request, Caller());

        result.RowCount.ShouldBe(1);
        quota.AdmitCalls.ShouldBe(0);
        quota.SettledAdmissions.ShouldHaveSingleItem().ShouldBeSameAs(preAdmitted);
    }

    [Theory]
    [InlineData(3, 2, true)]
    [InlineData(2, 2, false)]
    [InlineData(1, 0, false)]
    public async Task ExecuteGovernedQueryAsync_Streaming_ReportsTruncationThroughTheRowLimitProbe(int orderRows, int maxRows, bool expectedTruncated)
    {
        var (_, federated, _) = CreateHarness(orderRows);
        var request = new GovernedSqlQueryRequest(
            "SELECT o.id, s.status FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.tracking_id = s.id ORDER BY o.id",
            RowLimit: maxRows > 0 ? new SqlRowLimit(maxRows, maxRows) : null,
            Transport: SqlTransports.Trino);

        bool? hasMore = null;
        int rows = 0;
        await federated.ExecuteGovernedQueryAsync(request, Caller(), async (reader, ct) =>
        {
            hasMore = (reader as IRowLimitProbe)?.HasMoreRows;
            while (await reader.ReadAsync(ct))
            {
                rows++;
            }
        });

        hasMore.ShouldNotBeNull();
        hasMore.Value.ShouldBe(expectedTruncated);
        rows.ShouldBe(maxRows > 0 ? Math.Min(orderRows, maxRows) : orderRows);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(null)]
    [InlineData("shipments")]
    [InlineData("orders")]
    public async Task CrossSource_MaskedAggregatesOption_IsRefusedOnceEveryTableIsAuthorized(string? deniedTable)
    {
        var (governed, _, _) = CreateHarness(deniedTable: deniedTable);
        const string sql = "SELECT s.status, COUNT(o.id) AS n FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.tracking_id = s.id GROUP BY s.status";
        var request = new GovernedSqlQueryRequest(sql, Transport: SqlTransports.WebSql) { MaskedAggregates = MaskedAggregateMode.Null };

        var refusals = new[]
        {
            await Should.ThrowAsync<Exception>(() => governed.ExecuteQueryBufferedAsync(request, Caller())),
            await Should.ThrowAsync<Exception>(() => governed.ValidateWithHintsAsync(sql, Caller(), null, MaskedAggregateMode.Null))
        };

        foreach (var refusal in refusals)
        {
            Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(refusal, out var mapped).ShouldBeTrue();
            if (deniedTable is null)
            {
                Autheris.Tests.Unit.Governance.MaskedAggregatesOptionTests.AssertOptionRefused(mapped);
            }
            else
            {
                mapped.Code.ShouldBe("SQL_POLICY_DENIED");   // a caller without access learns nothing about the option
            }
        }
    }

    [Fact]
    public async Task CrossSource_ValidateAndExecute_ExplicitDataSourceAndClientParameter_MatchVerdict()
    {
        var (governed, _, quota) = CreateHarness();
        var user = Caller();
        const string crossSourceSql = "SELECT o.id, s.status FROM crm.public.orders o JOIN logistics.v1.shipments s ON o.tracking_id = s.id WHERE o.id = @orderId";
        var orderParams = new Dictionary<string, object?> { ["orderId"] = 101 };

        // Cross-source join with client parameter succeeds identically in ValidateAsync and ExecuteQueryBufferedAsync.
        await governed.ValidateAsync(crossSourceSql, user, dataSourceName: null, parameters: orderParams, transport: SqlTransports.WebSql);
        quota.AdmitCalls.ShouldBe(0);

        var crossSourceResult = await governed.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(crossSourceSql, Parameters: orderParams, DataSourceName: null, Transport: SqlTransports.WebSql),
            user);
        crossSourceResult.RowCount.ShouldBe(1);

        // Unqualified table on an explicit HTTP data source resolves identically in ValidateAsync and ExecuteQueryBufferedAsync when forwarded.
        const string httpSql = "SELECT id, status FROM v1.shipments WHERE id = @shipmentId";
        var shipmentParams = new Dictionary<string, object?> { ["shipmentId"] = "TRK-1" };
        await governed.ValidateAsync(httpSql, user, dataSourceName: "logistics", parameters: shipmentParams, transport: SqlTransports.WebSql);
        var httpResult = await governed.ExecuteQueryBufferedAsync(
            new GovernedSqlQueryRequest(httpSql, Parameters: shipmentParams, DataSourceName: "logistics", Transport: SqlTransports.WebSql),
            user);
        httpResult.RowCount.ShouldBe(1);

        // Wrong default data source fails identically in validate and execute.
        var valWrongDs = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            governed.ValidateAsync(httpSql, user, dataSourceName: "other_default", parameters: shipmentParams, transport: SqlTransports.WebSql));
        var execWrongDs = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            governed.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(httpSql, Parameters: shipmentParams, DataSourceName: "other_default", Transport: SqlTransports.WebSql),
                user));
        valWrongDs.GetType().ShouldBe(execWrongDs.GetType());

        // Disallowed transport is rejected identically in validate and execute.
        var valBadTransport = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            governed.ValidateAsync(crossSourceSql, user, dataSourceName: null, parameters: orderParams, transport: SqlTransports.Olap));
        var execBadTransport = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            governed.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest(crossSourceSql, Parameters: orderParams, DataSourceName: null, Transport: SqlTransports.Olap),
                user));
        valBadTransport.Message.ShouldBe(execBadTransport.Message);
    }

    [Fact]
    public async Task GovernedSqlExecutionService_ValidateAsync_ForwardsDataSourceNameToFederatedService()
    {
        var tables = new InMemoryTableMetadataRepository(
        [
            new TableMetadata
            {
                Identifier = new TableIdentifier("logistics", "v1", "shipments"),
                Table = new Table
                {
                    TableName = "shipments",
                    SchemaName = "v1",
                    SourceType = "Http",
                    DataSourceType = DataSourceType.HttpDeclarative,
                    SourceName = "logistics",
                    IsActive = true
                },
                Columns = [new TableColumn { ColumnName = "id", DataType = "varchar" }]
            }
        ]);

        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["logistics"] },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "logistics",
                CrossSource = new CrossSourceOptions { Enabled = true }
            }
        });

        var spyFederated = new SpyFederatedService();
        var governed = GovernedSqlExecutionServiceFactory.Create(
            options: options,
            auditLogRepository: new InMemoryAuditLogRepository(),
            executionGuard: GovernedTestSupport.Guard,
            tableRepository: tables,
            connectionFactory: new SpySqlConnectionFactory(),
            sqlEngine: FastSqlEngine.Default,
            policyFactory: GovernedTestSupport.PolicyFactory(tables, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options),
            federatedExecutionService: spyFederated,
            accessDecisionPoint: new AllowAllAccessDecisionPoint());

        await governed.ValidateAsync("SELECT id FROM v1.shipments", Caller(), dataSourceName: "logistics");

        spyFederated.CapturedDataSourceName.ShouldBe("logistics");
    }

    private sealed class SpyFederatedService : IFederatedQueryExecutionService
    {
        public string? CapturedDataSourceName { get; private set; }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task ValidateAsync(
            string rawSql,
            ClaimsPrincipal user,
            string? dataSourceName,
            IReadOnlyDictionary<string, object?>? parameters,
            string? transport = SqlTransports.WebSql,
            bool readOnlyRequired = false,
            CancellationToken ct = default)
        {
            CapturedDataSourceName = dataSourceName;
            return Task.CompletedTask;
        }
    }

    private sealed class CountingQueryCostQuota : IQueryCostQuota
    {
        public int AdmitCalls { get; private set; }
        public List<QueryCostAdmission> SettledAdmissions { get; } = [];

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            AdmitCalls++;
            return Task.FromResult(new QueryCostAdmission(
                QueryCostOutcome.Admitted,
                "S-1-5-21-FED-1",
                ClientQuotaPolicy.ForTier(ClientTier.Standard),
                ReservedCost: request.EstimatedCost,
                MaxAllowedCost: 2000,
                RemainingTokens: 9000,
                RetryAfterSeconds: 0,
                Scope: "tenant_test"));
        }

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct)
        {
            if (admission.TryMarkSettled())
            {
                SettledAdmissions.Add(admission);
            }
            return Task.FromResult<CostQuotaResult?>(null);
        }

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class AllowAllAccessDecisionPoint(string? deniedTable = null) : IAccessDecisionPoint
    {
        private TableAccessDecision Decide(TableIdentifier table) =>
            string.Equals(table.TableName, deniedTable, StringComparison.Ordinal)
                ? TableAccessDecision.Denied(table, "denied")
                : TableAccessDecision.Allowed(table, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(Decide(request.Object.Identifier));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(
                objects.Select(o => Decide(o.Identifier)).ToList());

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

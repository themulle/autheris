namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Olap;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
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
using TrinoSqlEngine.Ast.Emit;
using Xunit;

[Trait("Category", "Security")]
public sealed class WebSqlSourceAndDialectOracleSecurityTests
{
    private static readonly TenantId Tenant = new("tenant_test");

    private static ClaimsPrincipal Caller() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ORACLE"),
            new Claim("tenant_id", Tenant.Value)
        ], "TestAuth")));

    private static TableMetadata MakeTable(string domain, string table, DataSourceType dsType, string sourceType) => new()
    {
        Identifier = new TableIdentifier(domain, "public", table),
        Table = new Table
        {
            TableName = table,
            SchemaName = "public",
            SourceName = domain,
            SourceType = sourceType,
            DataSourceType = dsType,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }
        ]
    };

    private static (GovernedSqlExecutionService Service, FederatedDuckDbExecutionService Federated) CreateServices(
        bool crossSourceEnabled,
        bool allowAllTables)
    {
        var tables = new InMemoryTableMetadataRepository(
        [
            MakeTable("sales", "http_declarative", DataSourceType.HttpDeclarative, "Http"),
            MakeTable("sales", "http_plugin", DataSourceType.HttpPlugin, "Http"),
            MakeTable("sales", "lake_iceberg", DataSourceType.LakehouseIceberg, "PostgreSql"),
            MakeTable("sales", "duckdb_tbl", DataSourceType.Sql, "DuckDb"),
            MakeTable("sales", "pg_tbl", DataSourceType.Sql, "PostgreSql")
        ]);

        var gatewayOptions = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["sales"] },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "sales",
                CrossSource = new CrossSourceOptions
                {
                    Enabled = crossSourceEnabled,
                    AllowedTransports = ["WebSql"]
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
        var pdp = new FixedAccessDecisionPoint(allowAllTables);
        var registry = new InMemoryConnectorRegistry();
        var staging = new FederatedStagingService(
            registry,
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
            accessDecisionPoint: pdp);

        return (governed, federated);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeniedCaller_ReceivesByteIdenticalDenial_AcrossUnknown_HttpDeclarative_HttpPlugin_Lakehouse_AndNonExecutableDialect(bool crossSourceEnabled)
    {
        var (service, _) = CreateServices(crossSourceEnabled, allowAllTables: false);
        var user = Caller();

        var queries = new[]
        {
            "SELECT id FROM sales.public.does_not_exist",
            "SELECT id FROM sales.public.http_declarative",
            "SELECT id FROM sales.public.http_plugin",
            "SELECT id FROM sales.public.lake_iceberg",
            "SELECT id FROM sales.public.duckdb_tbl"
        };

        var mappings = new List<SqlErrorMapping>();
        foreach (var sql in queries)
        {
            var ex = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
                service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest(sql, Transport: SqlTransports.WebSql), user, Tenant));
            SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue(sql);
            mappings.Add(mapped);
        }

        foreach (var mapped in mappings)
        {
            mapped.ShouldBe(mappings[0]);
            mapped.Status.ShouldBe(403);
            mapped.Code.ShouldBe(GovernedSqlErrorCodes.PolicyDenied);
            mapped.Title.ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.PolicyDenied));
        }
    }

    [Fact]
    public async Task DeniedCaller_OnFederatedPath_WithUnsupportedSourceType_MatchesUnknownTableDenial()
    {
        var (_, federated) = CreateServices(crossSourceEnabled: true, allowAllTables: false);
        var user = Caller();

        var exMissing = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            federated.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM sales.public.does_not_exist", Transport: SqlTransports.WebSql), user, Tenant));
        var exPlugin = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            federated.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM sales.public.http_plugin", Transport: SqlTransports.WebSql), user, Tenant));
        var exLake = await Should.ThrowAsync<WebSqlTableDeniedException>(() =>
            federated.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM sales.public.lake_iceberg", Transport: SqlTransports.WebSql), user, Tenant));

        SqlCompilerErrorMapper.TryMap(exMissing, out var m0).ShouldBeTrue();
        SqlCompilerErrorMapper.TryMap(exPlugin, out var m1).ShouldBeTrue();
        SqlCompilerErrorMapper.TryMap(exLake, out var m2).ShouldBeTrue();
        m1.ShouldBe(m0);
        m2.ShouldBe(m0);
    }

    [Fact]
    public async Task AllowedCaller_StillReceivesUnsupportedSourceTypeAndDialectMessages()
    {
        var (pushdownOnly, _) = CreateServices(crossSourceEnabled: false, allowAllTables: true);
        var (_, federated) = CreateServices(crossSourceEnabled: true, allowAllTables: true);
        var user = Caller();

        var httpEx = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            pushdownOnly.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM sales.public.http_declarative", Transport: SqlTransports.WebSql), user, Tenant));
        httpEx.ShouldNotBeOfType<WebSqlTableDeniedException>();
        httpEx.Message.ShouldContain("HttpDeclarative");

        var dialectEx = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            pushdownOnly.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM sales.public.duckdb_tbl", Transport: SqlTransports.WebSql), user, Tenant));
        dialectEx.ShouldNotBeOfType<WebSqlTableDeniedException>();
        dialectEx.Message.ShouldBe(SqlDialectMapper.UnsupportedDialectMessage);

        var fedPluginEx = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            federated.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT id FROM sales.public.http_plugin", Transport: SqlTransports.WebSql), user, Tenant));
        fedPluginEx.ShouldNotBeOfType<WebSqlTableDeniedException>();
        fedPluginEx.Message.ShouldContain("HttpPlugin");
    }

    private sealed class FixedAccessDecisionPoint(bool allowed) : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            var decision = allowed
                ? TableAccessDecision.Allowed(request.Object.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
                : TableAccessDecision.Denied(request.Object.Identifier, "Access denied.");
            return ValueTask.FromResult(decision);
        }

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(
                objects.Select(o => allowed
                    ? TableAccessDecision.Allowed(o.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
                    : TableAccessDecision.Denied(o.Identifier, "Access denied.")).ToList());

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

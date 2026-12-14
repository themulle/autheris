namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GovernedSqlExecutionMultiSchemaShortNameTests
{
    private const string DataSource = "pg_multi";

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER-1"),
                new Claim(ClaimTypes.Role, "Admin")
            ],
            "Test")));

    private static TableMetadata CreateTable(TableIdentifier id, bool hasRegionColumn) => new()
    {
        Identifier = id,
        Table = new Table
        {
            TableName = id.TableName,
            SchemaName = id.Schema,
            SourceName = DataSource,
            SourceType = "PostgreSql"
        },
        Columns = hasRegionColumn
            ?
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "region", DataType = "varchar" },
                new TableColumn { ColumnName = "amount", DataType = "decimal" }
            ]
            :
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "amount", DataType = "decimal" }
            ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>()
    };

    [Fact]
    public async Task MultiSchema_Same_TableName_Does_Not_Overwrite_Rls_On_Protected_Table()
    {
        var publicId = new TableIdentifier(DataSource, "public", "orders");
        var archiveId = new TableIdentifier(DataSource, "archive", "orders");

        var publicMeta = CreateTable(publicId, hasRegionColumn: true);
        var archiveMeta = CreateTable(archiveId, hasRegionColumn: false);

        var repo = new InMemoryTableMetadataRepository(publicMeta, archiveMeta);
        var consents = new InMemoryConsentRepository();
        // public.orders carries a row policy (region filter); archive.orders has none.
        var resolution = new StubConsentResolutionService(tbl =>
        {
            var allowed = TableAccessDecision.Allowed(
                tbl,
                new Dictionary<string, ColumnAccessLevel>
                {
                    ["id"] = ColumnAccessLevel.Clear,
                    ["region"] = ColumnAccessLevel.Clear,
                    ["amount"] = ColumnAccessLevel.Clear
                },
                null,
                hasUnconstrainedColumnAllow: true);
            return tbl == publicId
                ? allowed.WithAdditionalRowPolicy(Autheris.Tests.Unit.GraphQL.TypedTreeRowPolicy.Text("region", TrinoSqlEngine.Ast.Nodes.BinaryOperator.Equal, "region_multi"))
                : allowed;
        });

        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = DataSource
            },
            DataSources = new SqlDataSourceOptions
            {
                Allowlist = [DataSource],
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    [DataSource] = new() { Provider = "PostgreSql", ConnectionString = "Host=localhost;Database=testdb" }
                }
            }
        };

        var cmd = new SpyDbCommand { Reader = new SpyDbDataReader { ConfiguredFieldCount = 0 } };
        var factory = new SpySqlConnectionFactory(_ => new SpyDbConnection(cmd));

        var service = global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(options), global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo, policyFactory: global::Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(repo), typedPolicies: global::Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            connectionFactory: factory,
            clientIpResolver: null,
            environment: null,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consents,
            secretProvider: null,
            sessionInitializer: NoopSessionInitializer.Instance,
            mandatoryFilters: null);

        // Query referencing both public.orders and archive.orders
        var sql = "SELECT p.id, a.id FROM public.orders p JOIN archive.orders a ON p.id = a.id";
        var request = new GovernedSqlQueryRequest(sql, null, DataSource);

        await service.ExecuteQueryBufferedAsync(request, CreateUser());

        cmd.CommandText.ShouldNotBeNull();
        // the row policy of public.orders must NOT have been removed by archive.orders
        cmd.CommandText.ShouldNotContain("region_multi");
        cmd.BoundValues().ShouldContain("region_multi");
        cmd.CommandText.ShouldContain("region");
    }

    [Fact]
    public async Task FallbackToDefaultDomain_WithEmptyOrMismatchedSourceName_ThrowsWebSqlPolicyException()
    {
        // SR15-43: If table is not catalogued under the requested data source, fallback to domain 'default'
        // must be rejected when SourceName is empty or does not match the active data source.
        var targetId = new TableIdentifier(DataSource, "crm", "leads");
        var defaultId = new TableIdentifier("default", "crm", "leads");

        var defaultMeta = new TableMetadata
        {
            Identifier = defaultId,
            Table = new Table
            {
                TableName = "leads",
                SchemaName = "crm",
                SourceName = "", // Empty source name
                SourceType = "PostgreSql"
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = "name", DataType = "varchar" }
            ]
        };

        var repo = new InMemoryTableMetadataRepository(defaultMeta);

        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = DataSource
            },
            DataSources = new SqlDataSourceOptions
            {
                Allowlist = [DataSource],
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    [DataSource] = new() { Provider = "PostgreSql", ConnectionString = "Host=localhost;Database=testdb" }
                }
            }
        };

        var resolution = new StubConsentResolutionService(tbl =>
            TableAccessDecision.Allowed(
                tbl,
                new Dictionary<string, ColumnAccessLevel>
                {
                    ["id"] = ColumnAccessLevel.Clear,
                    ["name"] = ColumnAccessLevel.Clear
                },
                null,
                hasUnconstrainedColumnAllow: true));

        var cmd = new SpyDbCommand { Reader = new SpyDbDataReader { ConfiguredFieldCount = 0 } };
        var factory = new SpySqlConnectionFactory(_ => new SpyDbConnection(cmd));

        var service = global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(options), global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance, executionGuard: GovernedTestSupport.Guard,
            consentResolution: resolution,
            tableRepository: repo, policyFactory: global::Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(repo), typedPolicies: global::Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(),
            connectionFactory: factory,
            clientIpResolver: null,
            environment: null,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: new InMemoryConsentRepository(),
            secretProvider: null,
            sessionInitializer: NoopSessionInitializer.Instance,
            mandatoryFilters: null);

        var request = new GovernedSqlQueryRequest("SELECT id, name FROM crm.leads", null, DataSource);

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(async () =>
            await service.ExecuteQueryBufferedAsync(request, CreateUser()));
        ex.Message.ShouldContain("is denied or the table is not registered");
    }

    private sealed class NoopSessionInitializer : IDbSessionContextInitializer
    {
        public static readonly NoopSessionInitializer Instance = new();

        public Task<DbTransaction?> InitializeSessionAsync(
            DbConnection connection,
            DatabaseDialect dialect,
            string? userSid = null,
            string? purpose = null,
            bool requireTransaction = true,
            CancellationToken ct = default)
            => Task.FromResult<DbTransaction?>(null);

        public Task<DbTransaction?> InitializeSessionAsync(
            DbConnection connection,
            string? provider,
            string? userSid = null,
            string? purpose = null,
            bool requireTransaction = true,
            CancellationToken ct = default)
            => Task.FromResult<DbTransaction?>(null);

        public Task InitializeSessionAsync(
            DbConnection connection,
            DbTransaction? tx,
            DatabaseDialect dialect,
            string? userSid = null,
            string? purpose = null,
            CancellationToken ct = default)
            => Task.CompletedTask;
    }
}

namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Security;
using Autheris.Application.DataSources;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;
using Doubles = GovernedSqlExecutorResultByteBudgetAndStreamTests;

/// <summary>The overall statement deadline covers the streaming of the rows to a slow caller, not only the driver calls.</summary>
public sealed class GovernedSqlExecutorStatementDeadlineTests
{
    private const string Tenant = "tenant_a";
    private const string DataSource = "sales";

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-LOW1433"),
            new Claim("tenant_id", Tenant)
        ], "TestAuth")));

    private static GatewayOptions Gateway() => new()
    {
        WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = DataSource, DefaultMaxRows = 1000, MaxAllowedRows = 10000 },
        DataSources = new SqlDataSourceOptions
        {
            Allowlist = [DataSource],
            Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
            {
                [DataSource] = new DataSourceConnectionOptions { Provider = "PostgreSql", ConnectionString = "Host=localhost;Database=sales" }
            }
        }
    };

    private static (GovernedSqlExecutor Executor, InMemoryAuditLogRepository Audit) CreateExecutor(TimeSpan? deadline, IDataSourceOptionsResolver? profiles = null)
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier(DataSource, "public", "items"),
            Table = new Table
            {
                TableName = "items", SchemaName = "public", SourceName = DataSource, SourceType = "PostgreSql",
                DataSourceType = DataSourceType.Sql, IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };

        var repo = new Doubles.SingleTableMetadataRepository(table);
        var options = Options.Create(Gateway());
        var factory = new SpySqlConnectionFactory(_ => new SpyDbConnection(new SpyDbCommand
        {
            OnExecuteReader = (_, _) =>
            {
                int row = 0;
                return new SpyDbDataReader
                {
                    ConfiguredFieldCount = 1,
                    ConfiguredHasRows = true,
                    OnRead = _ => ++row <= 1000,
                    OnGetName = _ => "id",
                    OnGetFieldType = _ => typeof(int),
                    OnGetValue = _ => row
                };
            }
        }));

        var rewriter = new GovernedSqlRewriter(
            options,
            new Doubles.AllowAllConsentResolutionService(),
            repo,
            clientIpResolver: null,
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: new Doubles.EmptyConsentRepository(),
            policyFactory: GovernedTestSupport.PolicyFactory(repo, options),
            typedPolicies: GovernedTestSupport.TypedPolicies(options));

        var auditRepo = new InMemoryAuditLogRepository();
        var executor = new GovernedSqlExecutor(
            rewriter,
            options,
            new AuditWriter(auditRepo, NullLogger<AuditWriter>.Instance),
            GovernedTestSupport.Guard,
            connectionFactory: factory,
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutor>.Instance,
            sessionInitializer: new Doubles.NoOpDbSessionContextInitializer(),
            liveEnablement: profiles)
        {
            StatementDeadlineOverride = deadline
        };
        return (executor, auditRepo);
    }

    /// <summary>A caller that reads one row and then stalls (a slow client), honouring only the token it is given.</summary>
    private static async Task SlowClient(DbDataReader reader, GovernedResultInfo _, CancellationToken ct)
    {
        await reader.ReadAsync(ct);
        await new TaskCompletionSource().Task.WaitAsync(ct);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Deadline_cancels_streaming_and_returns_timeout_code()
    {
        var (executor, audit) = CreateExecutor(TimeSpan.FromMilliseconds(200));

        var run = executor.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("SELECT id FROM items"), CreateUser(), new TenantId(Tenant), SlowClient);
        var ex = await Should.ThrowAsync<Exception>(() => run.WaitAsync(TimeSpan.FromSeconds(10)));
        run.IsCompleted.ShouldBeTrue("the deadline must end the stalled stream");

        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Status.ShouldBe(504);
        mapping.Code.ShouldBe(GovernedSqlErrorCodes.Timeout);
        audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.QueryExecutionError && !e.DetailsJson!.Contains("CLIENT_ABORTED"));
    }

    [Fact]
    public async Task Caller_abort_stays_a_cancellation_not_a_timeout()
    {
        var (executor, _) = CreateExecutor(TimeSpan.FromMinutes(5));
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Should.ThrowAsync<OperationCanceledException>(() => executor.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("SELECT id FROM items"), CreateUser(), new TenantId(Tenant), SlowClient, cts.Token)
            .WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task Fast_statement_is_unaffected_by_the_deadline()
    {
        var (executor, _) = CreateExecutor(TimeSpan.FromSeconds(30));
        int rows = 0;

        await executor.ExecuteGovernedQueryAsync(
            new GovernedSqlQueryRequest("SELECT id FROM items"), CreateUser(), new TenantId(Tenant),
            async (reader, _, ct) =>
            {
                while (await reader.ReadAsync(ct))
                {
                    rows++;
                }
            });

        rows.ShouldBeGreaterThan(0);
    }

    [Fact]
    public void Deadline_comes_from_the_source_profile_query_timeout()
    {
        var configuration = new DataSourceConfigurationOptions
        {
            Profiles = new Dictionary<string, DataSourceProfileOptions>(StringComparer.OrdinalIgnoreCase)
            {
                [DataSource] = new DataSourceProfileOptions { QueryTimeoutSeconds = 42 }
            }
        };
        using var resolver = new HierarchicalDataSourceOptionsResolver(
            new StaticOptionsMonitor<DataSourceConfigurationOptions>(configuration),
            new StaticOptionsMonitor<GatewayOptions>(Gateway()));

        var (executor, _) = CreateExecutor(null, resolver);

        executor.ResolveStatementDeadline(DataSource).ShouldBe(TimeSpan.FromSeconds(42));
        executor.ResolveStatementDeadline("unknown").ShouldBe(TimeSpan.FromSeconds(HierarchicalDataSourceOptionsResolver.DefaultQueryTimeoutSeconds));
    }

    [Fact]
    public void Deadline_without_profiles_is_the_default()
    {
        var (executor, _) = CreateExecutor(null);

        executor.ResolveStatementDeadline(DataSource).ShouldBe(TimeSpan.FromSeconds(300));
    }
}

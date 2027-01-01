namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Services;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.RateLimiting;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Autheris.Tests.Unit.TestSupport;

/// <summary>
/// One <see cref="GatewayOptions"/> and one tier resolver shared by the real governed executor (cost admission through the real
/// <see cref="QueryCostQuota"/>) and the query analysis, so a test can compare what analyze reports with what execution admits.
/// </summary>
internal sealed class SqlCostParityHarness
{
    public const string Big = "S-1-BIG";
    public const string Small = "S-1-SMALL";
    public const string Tiny = "S-1-TINY";

    public GatewayOptions Options { get; }
    public AdmissionProbeCostQuota Probe { get; }
    public GovernedSqlExecutionService Governed { get; }
    public QueryAnalysisService Analysis { get; }

    public SqlCostParityHarness()
    {
        Options = new GatewayOptions
        {
            QueryCost = new QueryCostOptions { RowCostFactor = 0.5, BaseCost = 1, UnindexedRootListSurchargeMultiplier = 2.0 },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = SqlCompileParityHarness.DataSource,
                DefaultMaxRows = 1000,
                MaxAllowedRows = 10_000,
                Cost = new WebSqlCostOptions { MaxStatementCost = 6000 },
            },
            DataSources = new SqlDataSourceOptions
            {
                Connections =
                {
                    [SqlCompileParityHarness.DataSource] = new DataSourceConnectionOptions
                    {
                        Provider = "PostgreSQL",
                        ConnectionString = "Server=localhost;Database=demo;User Id=postgres;Password=postgres;",
                    },
                },
            },
        };

        var resolver = new PerSidResolver(new Dictionary<string, ClientQuotaPolicy>(StringComparer.Ordinal)
        {
            [Big] = Policy(10_000, null),
            [Small] = Policy(1000, 3000),
            [Tiny] = Policy(1000, 100),
        });
        var options = Microsoft.Extensions.Options.Options.Create(Options);
        Probe = new AdmissionProbeCostQuota(new QueryCostQuota(resolver, new InMemoryRateLimiterService(), options));

        var tables = new InMemoryTableMetadataRepository([SqlCompileParityHarness.DemoTable()]);
        var consentRepository = new InMemoryConsentRepository(
            SqlCompileParityHarness.AllowConsent(Big), SqlCompileParityHarness.AllowConsent(Small), SqlCompileParityHarness.AllowConsent(Tiny));
        var audit = new InMemoryAuditLogRepository();
        Governed = GovernedSqlExecutionServiceFactory.Create(
            options,
            audit,
            executionGuard: Autheris.Tests.Unit.GovernedTestSupport.Guard,
            consentResolution: new ConsentResolutionService(),
            tableRepository: tables,
            policyFactory: Autheris.Tests.Unit.GovernedTestSupport.PolicyFactory(tables, options),
            typedPolicies: Autheris.Tests.Unit.GovernedTestSupport.TypedPolicies(options),
            connectionFactory: new SpySqlConnectionFactory(),
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consentRepository,
            costQuota: Probe,
            scopeGuard: new ScopeQueryExecutionGuard(resolver));
        Analysis = new QueryAnalysisService(
            tables,
            consentRepository,
            AnalysisDecisions.Over(consentRepository),
            audit,
            gatewayOptions: options,
            compileCheck: new GovernedSqlCompileParityCheck(Governed),
            clientTierResolver: resolver);
    }

    private static ClientQuotaPolicy Policy(int capacity, int? maxRows) =>
        new(ClientTier.Enterprise, 5000, 20, capacity, 100.0, true, MaxResultRows: maxRows);

    public static ClaimsPrincipal Caller(string sid) => SqlCompileParityHarness.Caller(sid);

    /// <summary>The cost execution admits for the statement (recorded by the probe; execution never connects).</summary>
    public async Task<ProbedAdmission> ExecuteAsync(string sql, string sid, SqlPageWindow? page)
    {
        var user = Caller(sid);
        try
        {
            await Governed.ExecuteGovernedQueryAsync(
                new GovernedSqlQueryRequest(sql, DataSourceName: SqlCompileParityHarness.DataSource, Transport: SqlTransports.WebSql, Page: page),
                user,
                (_, _) => Task.CompletedTask,
                CancellationToken.None);
        }
        catch (Exception) when (Probe.Last is not null)
        {
            // The probe ends the execution after the admission decision.
        }

        return Probe.Last ?? throw new InvalidOperationException("Execution did not reach the cost admission.");
    }

    public async Task<QueryStatementCost> AnalyzeAsync(string sql, string sid, long? pageSize, long? pageOffset)
    {
        var result = await Analysis.AnalyzeQueriesAsync(
            [new QueryAnalysisItem(SqlQuery: sql, DataSource: SqlCompileParityHarness.DataSource, Name: "q", PageSize: pageSize, PageOffset: pageOffset)],
            Caller(sid));
        return result.ValidationReport.CostEstimate.Statements is { Count: 1 } statements
            ? statements[0]
            : throw new InvalidOperationException("Analysis returned no statement cost: " + string.Join(" | ", System.Linq.Enumerable.Select(result.ValidationReport.Diagnostics, d => d.Code)));
    }

    private sealed class PerSidResolver(IReadOnlyDictionary<string, ClientQuotaPolicy> policies) : IClientTierResolver
    {
        public Task<ClientQuotaContext> ResolveAsync(ClaimsPrincipal? principal, string? apiKey, string? clientIp, CancellationToken ct = default)
        {
            var sid = principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? throw new InvalidOperationException("No subject.");
            var policy = policies[sid];
            return Task.FromResult(new ClientQuotaContext(sid, policy.Tier, policy));
        }
    }
}

internal sealed record ProbedAdmission(int EstimatedCost, int MaxAllowedCost, QueryCostOutcome Outcome);

/// <summary>Admits through the real quota, records the decision and ends the execution before any connection is opened.</summary>
internal sealed class AdmissionProbeCostQuota(IQueryCostQuota inner) : IQueryCostQuota
{
    public ProbedAdmission? Last { get; private set; }

    public async Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
    {
        var admission = await inner.AdmitAsync(request, ct);
        Last = new ProbedAdmission(request.EstimatedCost, admission.MaxAllowedCost, admission.Outcome);
        throw new InvalidOperationException("Admission probe: execution ends here.");
    }

    public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) => inner.SettleAsync(admission, actualCost, ct);

    public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => inner.ChargeFailureFeeAsync(principal, ct);
}

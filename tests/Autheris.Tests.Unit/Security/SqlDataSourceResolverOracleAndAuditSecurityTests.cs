namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SqlDataSourceResolverOracleAndAuditSecurityTests
{
    private static WebSqlOptions CreateWebSqlOptions() => new()
    {
        Enabled = true,
        DefaultDataSourceName = "sales",
        AllowedDataSources = ["sales", "restricted_ds"],
        TenantDataSourceAllowlist = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["tenant-a"] = ["sales"]
        }
    };

    private static ClaimsPrincipal CreateUser(string tenantId) =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ORACLE-7"),
            new Claim("tenant_id", tenantId)
        ], "TestAuth")));

    [Fact]
    public void SqlDataSourceResolver_UnknownAndTenantDisallowed_ReturnIdenticalNonOracleMessage()
    {
        var resolver = new SqlDataSourceResolver(Options.Create(new GatewayOptions { WebSql = CreateWebSqlOptions() }));
        var tenantA = new TenantId("tenant-a");

        var unknownEx = Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("unknown_ds", tenantA));
        var tenantDeniedEx = Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("restricted_ds", tenantA));

        unknownEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        tenantDeniedEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        tenantDeniedEx.Message.ShouldBe(unknownEx.Message);
        tenantDeniedEx.Message.ShouldNotContain("tenant", Case.Insensitive);
    }

    [Fact]
    public void DataSourceAllowlistGuard_EmptyUnknownAndTenantDisallowed_ReturnIdenticalNonOracleMessage()
    {
        var webSql = CreateWebSqlOptions();
        var tenantA = new TenantId("tenant-a");

        var emptyEx = Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(webSql, tenantA, " "));
        var unknownEx = Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(webSql, tenantA, "unknown_ds"));
        var tenantDeniedEx = Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(webSql, tenantA, "restricted_ds"));

        emptyEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        unknownEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        tenantDeniedEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
    }

    [Theory]
    [InlineData("restricted_secret_source")]
    [InlineData("unknown_secret_source")]
    public async Task GovernedSqlExecutor_DisallowedDataSource_IsAuditedAndChargesFailureFee_WithoutLeakingSourceName(string requestedDataSource)
    {
        var audits = new List<AuditLogEntry>();
        var auditRepo = Substitute.For<IAuditLogRepository>();
        auditRepo.RecordAuditEventAsync(Arg.Do<AuditLogEntry>(audits.Add), Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);

        var quota = new FeeTrackingQuota();
        var options = new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "sales",
                AllowedDataSources = ["sales", "restricted_secret_source"],
                TenantDataSourceAllowlist = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["tenant-a"] = ["sales"]
                }
            }
        };

        var service = GovernedSqlExecutionServiceFactory.Create(
            Options.Create(options),
            auditRepo,
            executionGuard: GovernedTestSupport.Guard,
            tableRepository: Substitute.For<ITableMetadataRepository>(),
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            costQuota: quota);

        var ex = await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.ExecuteQueryBufferedAsync(
                new GovernedSqlQueryRequest("SELECT 1", DataSourceName: requestedDataSource),
                CreateUser("tenant-a"),
                new TenantId("tenant-a")));

        ex.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);

        var denied = audits.ShouldHaveSingleItem();
        denied.EventType.ShouldBe(AuditEventTypes.WebSqlQueryDenied);
        denied.Decision.ShouldBe("DENY");
        denied.TargetTable.ShouldBe("sales");
        denied.DetailsJson.ShouldNotContain(requestedDataSource, Case.Insensitive);
        denied.DetailsJson.ShouldContain("POLICY_VIOLATION");

        quota.FailureFeeCalls.ShouldBe(1);
    }

    [Fact]
    public void SqlDataSourceResolver_NonEmptyTenantAllowlist_UnlistedOrEmptyTenant_AllowsWithWarning()
    {
        var logger = new CapturingLogger();
        var baseOpts = CreateWebSqlOptions();
        var optIn = new WebSqlOptions
        {
            Enabled = baseOpts.Enabled,
            DefaultDataSourceName = baseOpts.DefaultDataSourceName,
            AllowedDataSources = baseOpts.AllowedDataSources,
            TenantDataSourceAllowlist = baseOpts.TenantDataSourceAllowlist,
            TenantDataSourceAllowlistMode = TenantDataSourceAllowlistMode.AllowGlobalForUnlisted
        };
        var resolver = new SqlDataSourceResolver(
            Options.Create(new GatewayOptions { WebSql = optIn }),
            logger);

        resolver.ResolveAllowedDataSource("sales", new TenantId("tenant-a")).ShouldBe("sales");
        logger.Entries.ShouldBeEmpty();

        resolver.ResolveAllowedDataSource("sales", new TenantId("tenant-unlisted")).ShouldBe("sales");
        resolver.ResolveAllowedDataSource("sales", default(TenantId)).ShouldBe("sales");

        logger.Entries.Count.ShouldBe(2);
        logger.Entries.ShouldAllBe(e => e.Level == LogLevel.Warning && e.Message.Contains("TenantDataSourceAllowlist", StringComparison.Ordinal));
    }

    [Fact]
    public void SqlDataSourceResolver_NonEmptyTenantAllowlist_DefaultDenyUnlisted_DeniesUnlistedAndEmptyTenant()
    {
        var resolver = new SqlDataSourceResolver(
            Options.Create(new GatewayOptions { WebSql = CreateWebSqlOptions() }));

        resolver.ResolveAllowedDataSource("sales", new TenantId("tenant-a")).ShouldBe("sales");

        Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("sales", new TenantId("tenant-unlisted")))
            .Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("sales", default(TenantId)))
            .Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
    }

    [Fact]
    public void SqlDataSourceResolver_NonEmptyTenantAllowlist_WildcardKey_AllowsOnlyWildcardSourcesForUnlistedTenant()
    {
        var webSql = new WebSqlOptions
        {
            Enabled = true,
            DefaultDataSourceName = "sales",
            AllowedDataSources = ["sales", "restricted_ds"],
            TenantDataSourceAllowlist = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["tenant-a"] = ["sales"],
                ["*"] = ["restricted_ds"]
            }
        };
        var resolver = new SqlDataSourceResolver(Options.Create(new GatewayOptions { WebSql = webSql }));

        // Unlisted tenant matches wildcard "*" -> only restricted_ds allowed, not sales
        resolver.ResolveAllowedDataSource("restricted_ds", new TenantId("tenant-unlisted")).ShouldBe("restricted_ds");
        Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("sales", new TenantId("tenant-unlisted")));

        // Explicit tenant entry overrides wildcard "*" -> tenant-a keeps sales, remains denied restricted_ds
        resolver.ResolveAllowedDataSource("sales", new TenantId("tenant-a")).ShouldBe("sales");
        Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("restricted_ds", new TenantId("tenant-a")));

        // Empty tenant still denied under DenyUnlisted
        Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("restricted_ds", default(TenantId)));
    }

    // Helper types placed after all [Fact]/[Theory] methods so SecurityTestInventoryTests records outer class FQN cleanly.
    private sealed class FeeTrackingQuota : IQueryCostQuota
    {
        public int FailureFeeCalls { get; private set; }

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct) =>
            Task.FromResult(new QueryCostAdmission(
                QueryCostOutcome.Admitted,
                "user",
                ClientQuotaPolicy.ForTier(ClientTier.Standard),
                1, 100, 99, 0, null));

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) =>
            Task.FromResult<CostQuotaResult?>(null);

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct)
        {
            FailureFeeCalls++;
            return Task.CompletedTask;
        }
    }

    private sealed class CapturingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }
}

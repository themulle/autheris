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
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class SqlDataSourceResolverOracleAndAuditSecurityTests
{
    private static GatewayOptions Gw(WebSqlOptions webSql) => new()
    {
        WebSql = webSql,
        DataSources = new SqlDataSourceOptions { Allowlist = ["sales"] }
    };

    private static WebSqlOptions CreateWebSqlOptions() => new()
    {
        Enabled = true,
        DefaultDataSourceName = "sales"    };

    private static ClaimsPrincipal CreateUser() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ORACLE-7")        ], "TestAuth")));

    [Fact]
    public void SqlDataSourceResolver_UnknownAndTenantDisallowed_ReturnIdenticalNonOracleMessage()
    {
        var resolver = new SqlDataSourceResolver(Options.Create(Gw(CreateWebSqlOptions())));

        var unknownEx = Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("unknown_ds"));
        var tenantDeniedEx = Should.Throw<WebSqlPolicyException>(() => resolver.ResolveAllowedDataSource("restricted_ds"));

        unknownEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        tenantDeniedEx.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);
        tenantDeniedEx.Message.ShouldBe(unknownEx.Message);
        tenantDeniedEx.Message.ShouldNotContain("tenant", Case.Insensitive);
    }

    [Fact]
    public void DataSourceAllowlistGuard_EmptyUnknownAndTenantDisallowed_ReturnIdenticalNonOracleMessage()
    {
        var webSql = CreateWebSqlOptions();

        var emptyEx = Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(Gw(webSql), " "));
        var unknownEx = Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(Gw(webSql), "unknown_ds"));
        var tenantDeniedEx = Should.Throw<WebSqlPolicyException>(() => DataSourceAllowlistGuard.EnsureAllowed(Gw(webSql), "restricted_ds"));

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
            DataSources = new SqlDataSourceOptions { Allowlist = ["sales"] },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "sales"            }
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
                CreateUser()));

        ex.Message.ShouldBe(SqlDataSourceResolver.DataSourceNotEnabledMessage);

        var denied = audits.ShouldHaveSingleItem();
        denied.EventType.ShouldBe(AuditEventTypes.WebSqlQueryDenied);
        denied.Decision.ShouldBe("DENY");
        denied.TargetTable.ShouldBe("sales");
        denied.DetailsJson.ShouldNotContain(requestedDataSource, Case.Insensitive);
        denied.DetailsJson.ShouldContain("POLICY_VIOLATION");

        quota.FailureFeeCalls.ShouldBe(1);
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
}

namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// The governed executor parses a client statement once: the paging pre-check and Stage 1 share one cached analysis with the client
/// token policy, and a rejection audit takes its cost estimate from that analysis instead of parsing the statement again.
/// </summary>
public sealed class GovernedSqlExecutorDenyPathParseTests
{
    private const string Tenant = "tenant_a";

    private static ClaimsPrincipal User() =>
        Autheris.Tests.Unit.TestSupport.PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1553"), new Claim("tenant_id", Tenant)], "Test")));

    private static (GovernedSqlExecutionService Service, InMemoryAuditLogRepository Audit) CreateService(ISqlEngine engine)
    {
        var audit = new InMemoryAuditLogRepository();
        var repo = new InMemoryTableMetadataRepository();
        var service = global::Autheris.Tests.Unit.TestDoubles.GovernedSqlExecutionServiceFactory.Create(
            Options.Create(new GatewayOptions
            {
                WebSql = new WebSqlOptions { Enabled = true, AllowDml = true, DefaultDataSourceName = "default", DefaultMaxRows = 100, MaxAllowedRows = 500 }
            }),
            executionGuard: GovernedTestSupport.Guard,
            auditLogRepository: audit,
            tableRepository: repo,
            policyFactory: GovernedTestSupport.PolicyFactory(repo),
            typedPolicies: GovernedTestSupport.TypedPolicies(),
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            sqlEngine: engine);
        return (service, audit);
    }

    private static JsonElement Details(AuditLogEntry entry) => JsonDocument.Parse(entry.DetailsJson).RootElement;

    [Fact]
    [Trait("Category", "Security")]
    public async Task ParseTimeout_IsParsedOnce_AndAuditedWithoutEstimatedCost()
    {
        var engine = new AnalyzeCountingSqlEngine((_, _, _) =>
            throw new Antlr4.Runtime.Misc.ParseCanceledException("SQL parsing exceeded the time budget.", new TimeoutException("budget")));
        var (service, audit) = CreateService(engine);

        await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("SELECT 1", Transport: SqlTransports.WebSql), User(), new TenantId(Tenant)));

        engine.Calls.Count.ShouldBe(1);
        var denied = audit.Entries.ShouldHaveSingleItem();
        denied.EventType.ShouldBe(AuditEventTypes.WebSqlQueryDenied);
        Details(denied).TryGetProperty("estimatedCost", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task PolicyDenialAfterStage1_CarriesTheStage1CostEstimate_WithoutAnotherParse()
    {
        var engine = new AnalyzeCountingSqlEngine();
        var (service, audit) = CreateService(engine);

        await Should.ThrowAsync<WebSqlPolicyException>(() =>
            service.ExecuteQueryBufferedAsync(new GovernedSqlQueryRequest("DROP TABLE default.public.orders", Transport: SqlTransports.WebSql), User(), new TenantId(Tenant)));

        engine.Calls.Count.ShouldBe(1);
        var denied = audit.Entries.ShouldHaveSingleItem();
        Details(denied).GetProperty("estimatedCost").GetInt32().ShouldBeGreaterThan(0);
    }

    [Fact]
    public async Task RepeatedPages_OfOneStatement_AreParsedOnce()
    {
        var engine = new AnalyzeCountingSqlEngine();
        var (service, _) = CreateService(engine);

        for (var page = 0; page < 3; page++)
        {
            var request = new GovernedSqlQueryRequest("DELETE FROM default.public.orders WHERE id = 1", Transport: SqlTransports.WebSql)
            {
                Page = new SqlPageWindow(page * 10, 10, page + 1)
            };
            await Should.ThrowAsync<SqlPagingUnsupportedException>(() => service.ExecuteQueryBufferedAsync(request, User(), new TenantId(Tenant)));
        }

        engine.Calls.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PagedRequest_IsAnalyzedWithTheClientTokenPolicy_AndRejectedLikeStage1()
    {
        var engine = new AnalyzeCountingSqlEngine();
        var (service, audit) = CreateService(engine);
        var request = new GovernedSqlQueryRequest("SELECT id FROM default.public.orders WHERE dept = 'a\\b'", Transport: SqlTransports.WebSql)
        {
            Page = new SqlPageWindow(0, 10, 1)
        };

        var ex = await Should.ThrowAsync<Exception>(() => service.ExecuteQueryBufferedAsync(request, User(), new TenantId(Tenant)));

        ex.ShouldNotBeOfType<SqlPagingUnsupportedException>();
        engine.Calls.ShouldAllBe(options => ClientSqlTokenPolicy.Analysis.Equals(options));
        engine.Calls.Count.ShouldBe(1);
        audit.Entries.ShouldHaveSingleItem().EventType.ShouldBe(AuditEventTypes.WebSqlQueryDenied);
    }
}

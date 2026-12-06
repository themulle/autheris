using Autheris.Tests.Unit.TestSupport;
namespace Autheris.Tests.Unit.Olap;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Connectors;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Olap;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>OLAP client SQL pays the statement cost and runs under the per-scope limits (#1556 A1/A2).</summary>
[Trait("Category", "Security")]
public sealed class OlapScopeAndCostTests : IDisposable
{
    public void Dispose() => _engine.Dispose();

    private readonly RecordingOlapEngine _engine = new();
    private readonly FakeQueryCostQuota _quota = new() { Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.Admitted, reserved: 1500) };

    private static SecurityPrincipalContext Caller() => new()
    {
        UserSid = new Sid("S-1-5-21-USER"),
        TenantId = new TenantId("tenant-1"),
        GroupSids = new HashSet<Sid>(),
        TenantRoles = new HashSet<string>(),
        ClusterRoles = new HashSet<string>(),
        AuthenticationScheme = "Bearer"
    };

    private static ClaimsPrincipal User() => new(new ClaimsIdentity([DefaultTenantCaller.Claim, new Claim("user_sid", "S-1-5-21-USER")], "Bearer"));

    private OlapStagingService Create(IScopeQueryExecutionGuard? guard = null)
    {
        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { AllowedDataSources = ["sales"] },
            DuckDbOlap = new DuckDbOlapOptions { Enabled = true }
        });
        // The commands stage no table: the catalog, connector, resolver and masking collaborators are never reached.
        return new OlapStagingService(
            _engine, null!, null!, null!, null!, options,
            new Autheris.Application.Audit.AuditWriter(new InMemoryAuditLogRepository(), NullLogger<Autheris.Application.Audit.AuditWriter>.Instance),
            NullLogger<OlapStagingService>.Instance,
            new Autheris.Application.Federation.FederationGate(options), TrinoSqlEngine.FastSqlEngine.Default, new OlapRequestLimiter(options),
            scopeGuard: guard, costQuota: _quota);
    }

    private static OlapQueryCommand Command(int? limit = null) => new("SELECT 1", [], limit);

    private Task<OlapStagingOutcome> Run(OlapStagingService sut, int? limit = null) =>
        sut.ExecuteAsync(User(), Caller(), Command(limit), isDevelopment: false, "trace-1", CancellationToken.None);

    [Fact]
    public async Task Olap_QuotaExhausted_Refuses429BeforeTheEngine()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.QuotaExhausted, retryAfter: 13);

        var outcome = await Run(Create());

        outcome.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        outcome.ErrorCode.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.RateLimitExceeded);
        outcome.RetryAfterSeconds.ShouldBe(13);
        outcome.Result.ShouldBeNull();
        _engine.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Olap_OverCost_Refuses400BeforeTheEngine()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.OverCost);

        var outcome = await Run(Create());

        outcome.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        outcome.ErrorCode.ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.QueryCostExceeded);
        _engine.Requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("FROM t a CROSS JOIN t b CROSS JOIN t c SELECT a.x")]
    [InlineData("FROM t a, t b, t c SELECT a.x")]
    [InlineData("SELECT a.x FROM t a CROSS JOIN t b CROSS JOIN t c QUALIFY true")]
    public async Task Olap_SqlTheGatewayCannotParse_PaysForTheJoinsDuckDbFound(string duckDbOnly)
    {
        // Made unparsable for the gateway analyzer on purpose, the statement must not pass the MaxStatementCost gate at the price
        // of one scan: it costs what the same joins cost in the gateway dialect.
        await RunSql(Create(), "SELECT a.x FROM t a");
        await RunSql(Create(), "SELECT a.x FROM t a CROSS JOIN t b CROSS JOIN t c");
        await RunSql(Create(), duckDbOnly);

        var estimates = _quota.Admits.Select(a => a.EstimatedCost).ToList();
        estimates.Count.ShouldBe(3);
        estimates[2].ShouldBe(estimates[1]);
        estimates[2].ShouldBeGreaterThan(estimates[0]);
    }

    private Task<OlapStagingOutcome> RunSql(OlapStagingService sut, string sql) =>
        sut.ExecuteAsync(User(), Caller(), new OlapQueryCommand(sql, [], null), isDevelopment: false, "trace-1", CancellationToken.None);

    [Fact]
    public async Task Olap_Admitted_SettlesOnceWithTheResultRows()
    {
        var outcome = await Run(Create());

        outcome.StatusCode.ShouldBe(StatusCodes.Status200OK);
        _quota.Admits.Count.ShouldBe(1);
        var settle = _quota.Settles.ShouldHaveSingleItem();
        settle.ActualCost.ShouldBeInRange(1, 1499);
    }

    [Theory]
    [InlineData(null, 5)]
    [InlineData(3, 3)]
    [InlineData(500, 5)]
    public async Task Olap_ScopeMaxResultRows_ClampsEngineLimit(int? clientLimit, int expected)
    {
        var outcome = await Run(Create(ScopeGuards.With(maxRows: 5)), clientLimit);

        outcome.StatusCode.ShouldBe(StatusCodes.Status200OK);
        _engine.Requests.ShouldHaveSingleItem().Limit.ShouldBe(expected);
    }

    [Fact]
    public async Task Olap_WithoutScopeRowLimit_KeepsTheClientLimit()
    {
        await Run(Create(ScopeGuards.With()), 42);

        _engine.Requests.ShouldHaveSingleItem().Limit.ShouldBe(42);
    }

    [Fact]
    public async Task Olap_ScopeConcurrencyExceeded_Returns429()
    {
        var guard = ScopeGuards.With(maxConcurrent: 1);
        await using (await ScopeGuards.HoldSlotAsync(guard, User()))
        {
            var outcome = await Run(Create(guard));

            outcome.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
            outcome.ErrorCode.ShouldBe("SCOPE_CONCURRENCY_EXCEEDED");
            outcome.RetryAfterSeconds.ShouldNotBeNull();
        }

        _engine.Requests.ShouldBeEmpty();
        _quota.Touched.ShouldBeFalse();
    }
}

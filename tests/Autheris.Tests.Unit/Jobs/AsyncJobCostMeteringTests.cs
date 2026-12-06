using Autheris.Tests.Common;
namespace Autheris.Tests.Unit.Jobs;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Runtime.Jobs.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>Async jobs pay the client SQL cost at submit with the submitting identity; a refused job never exists (#1556 A1).</summary>
public sealed class AsyncJobCostMeteringTests : IDisposable
{
    private static readonly TenantId Tenant = new("t");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "autheris-job-cost-" + Guid.NewGuid().ToString("N"));
    private readonly InMemoryAuditLogRepository _audit = new();
    private readonly FakeQueryCostQuota _quota = new();

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private IOptions<GatewayOptions> Opts(int maxQueued = 10) => Options.Create(new GatewayOptions
    {
        WebSql = new WebSqlOptions { Cost = new WebSqlCostOptions { MaxStatementCost = 2000 } },
        AsyncJobs = new AsyncJobOptions { MaxQueuedJobsPerTenant = maxQueued, MaxTimeoutSeconds = 60, DefaultTimeoutSeconds = 20, ScratchDirectory = _dir }
    });

    private static ClaimsPrincipal User() => new(new ClaimsIdentity(
        [new Claim(ClaimTypes.NameIdentifier, "alice"), new Claim("sub", "alice"), new Claim("tenant_id", "t")], "Test"));

    private AsyncQueryJobManager Manager(IOptions<GatewayOptions>? options = null) =>
        new(_audit, options: options ?? Opts(), costQuota: _quota, sqlEngine: new FastSqlEngine());

    [Fact]
    [Trait("Category", "Security")]
    public async Task Submit_QuotaExhausted_RefusesAndDoesNotEnqueue()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.QuotaExhausted, retryAfter: 12);
        var manager = Manager();

        var ex = await Should.ThrowAsync<SqlQuotaExhaustedException>(() => manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User(), Tenant));

        ex.RetryAfterSeconds.ShouldBe(12);
        manager.Reader.TryRead(out _).ShouldBeFalse();
        _audit.Entries.ShouldBeEmpty();
        var admit = _quota.Admits.ShouldHaveSingleItem();
        admit.Principal!.FindFirst("sub")!.Value.ShouldBe("alice");
        admit.TransportMaxCost.ShouldBe(2000);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Submit_OverCost_RefusesAndDoesNotEnqueue()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.OverCost);
        var manager = Manager();

        await Should.ThrowAsync<SqlCostExceededException>(() => manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User(), Tenant));

        manager.Reader.TryRead(out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Submit_Admitted_CarriesAdmissionToQueuedItem()
    {
        var manager = Manager();

        await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User(), Tenant);

        manager.Reader.TryRead(out var item).ShouldBeTrue();
        item!.Admission.ShouldNotBeNull();
        item.Admission!.Outcome.ShouldBe(QueryCostOutcome.Admitted);
        _quota.Settles.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Submit_BacklogRefusal_RefundsReservation()
    {
        var manager = Manager(Opts(maxQueued: 1));

        await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 1"), User(), Tenant);
        await Should.ThrowAsync<AsyncJobQueueLimitExceededException>(() => manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT 2"), User(), Tenant));

        manager.Reader.TryRead(out var queued).ShouldBeTrue();
        var settle = _quota.Settles.ShouldHaveSingleItem();
        settle.ActualCost.ShouldBe(0);
        settle.Admission.ShouldNotBe(queued!.Admission);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Worker_SettlesTheSubmitReservation_WithDeliveredRows()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.Admitted, reserved: 400);
        var options = Opts();
        var manager = Manager(options);
        var rows = Enumerable.Range(0, 3).Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?> { ["id"] = i }).ToList();
        var sql = new StubGovernedSqlExecutionService { OnBuffered = (_, _, _, _) => Task.FromResult(new GovernedSqlResult("s", ["id"], rows, rows.Count, 1)) };
        var services = new ServiceCollection();
        services.AddScoped<IGovernedSqlExecutionService>(_ => sql);
        var worker = new AsyncQueryJobBackgroundWorker(
            manager, manager, services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>(), _audit,
            NullLogger<AsyncQueryJobBackgroundWorker>.Instance, options, costQuota: _quota);

        var job = await manager.SubmitJobAsync(new AsyncQueryJobRequest("SELECT id FROM t"), User(), Tenant);
        await worker.StartAsync(CancellationToken.None);
        await WaitHelper.WaitUntil(() => !_quota.Settles.IsEmpty, TimeSpan.FromSeconds(10));
        await worker.StopAsync(CancellationToken.None);

        (await manager.GetJobAsync(job.JobId, Tenant, "alice"))!.State.ShouldBe(AsyncJobState.Completed);
        var settle = _quota.Settles.ShouldHaveSingleItem();
        settle.Admission.ReservedCost.ShouldBe(400);
        settle.ActualCost.ShouldBeInRange(1, 399);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Endpoint_QuotaExhausted_Returns429_WithRetryAfter_AndNoJob()
    {
        _quota.Outcome = _ => FakeQueryCostQuota.Admission(QueryCostOutcome.QuotaExhausted, retryAfter: 7);
        var manager = Manager();
        var http = new DefaultHttpContext { User = User() };
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();

        var result = await Autheris.Api.Endpoints.AsyncJobEndpoints.SubmitJobHandler(new AsyncQueryJobRequest("SELECT 1"), manager, http, CancellationToken.None);

        var problem = result.ShouldBeOfType<ProblemHttpResult>();
        problem.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        problem.ProblemDetails.Extensions["code"]?.ToString().ShouldBe(GovernedSqlErrorCodes.RateLimitExceeded);
        (problem.ProblemDetails.Detail ?? string.Empty).ShouldNotContain("SELECT");
        http.Response.Headers.RetryAfter.ToString().ShouldBe("7");
        manager.Reader.TryRead(out _).ShouldBeFalse();
    }
}

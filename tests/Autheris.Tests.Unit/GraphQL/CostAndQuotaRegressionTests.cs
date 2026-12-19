namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Options;
using Autheris.GraphQL.Interceptors;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class CostAndQuotaRegressionTests
{
    [Fact]
    public void CountResultRows_NestedListInsideDictionaryRoot_CountsAllRows()
    {
        var rows = Enumerable.Range(1, 50)
            .Select(i => (object?)new Dictionary<string, object?> { ["id"] = i })
            .ToList();

        var root = new Dictionary<string, object?>
        {
            ["groups"] = rows
        };

        CostAndQuotaMiddleware.CountResultRows(root).ShouldBe(50);
    }

    [Fact]
    public void CountResultRows_NestedDictionaryWithListInsideRoot_CountsNestedRows()
    {
        var nestedItems = Enumerable.Range(1, 10)
            .Select(i => (object?)new Dictionary<string, object?> { ["itemId"] = i })
            .ToList();

        var childDict = new Dictionary<string, object?>
        {
            ["items"] = nestedItems
        };

        var root = new Dictionary<string, object?>
        {
            ["parent"] = childDict
        };

        // 1 for parent dictionary + 10 for nested list items.
        CostAndQuotaMiddleware.CountResultRows(root).ShouldBe(11);
    }

    [Fact]
    public void CountResultRows_LegacyHashtableRootWithNestedHashtableList_CountsNestedRows()
    {
        var nestedItems = new ArrayList();
        for (int i = 0; i < 5; i++)
        {
            nestedItems.Add(new Hashtable { ["id"] = i });
        }

        var child = new Hashtable { ["items"] = nestedItems };
        var root = new Hashtable { ["parent"] = child };

        CostAndQuotaMiddleware.CountResultRows(root).ShouldBe(6);
    }

    [Fact]
    public async Task InvokeAsync_WhenDownstreamThrowsUnhandledException_SettlesFailedCostWithRefund()
    {
        var quota = new RecordingQueryCostQuota(admittedRemaining: 100);
        var options = new GatewayOptions
        {
            QueryCost = new QueryCostOptions
            {
                BaseCost = 1,
                FailureFee = 2,
                RowCostFactor = 1.0,
                NestedCostFactor = 1,
                EnablePostExecutionSettlement = true
            }
        };

        var httpContext = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "tester")], "Test"))
        };

        var services = new ServiceCollection();
        services.AddSingleton(Options.Create(options));
        services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor { HttpContext = httpContext });
        services.AddSingleton<IQueryCostQuota>(quota);
        services.AddGraphQLServer()
            .AddQueryType<ThrowingTestQuery>()
            .UseRequest<CostAndQuotaMiddleware>()
            .UseRequest(_ => _ => throw new InvalidOperationException("Simulated unhandled pipeline failure"))
            .UseDefaultPipeline();

        await using var sp = services.BuildServiceProvider();
        httpContext.RequestServices = sp;
        var executor = await sp.GetRequestExecutorAsync();

        await Should.ThrowAsync<InvalidOperationException>(async () =>
            await executor.ExecuteAsync(OperationRequestBuilder.New().SetDocument("{ items(first: 20) }").Build()));

        quota.SettledActualCost.ShouldNotBeNull();
        quota.SettledActualCost!.Value.ShouldBe(2);
        quota.ReservedCost.ShouldBeGreaterThan(quota.SettledActualCost.Value);
    }

    public sealed class ThrowingTestQuery
    {
        public string Hello() => "world";
        public IReadOnlyList<string> Items(int first = 10) => [];
    }

    private sealed class RecordingQueryCostQuota : IQueryCostQuota
    {
        private readonly int _remaining;
        public int ReservedCost { get; private set; }
        public int? SettledActualCost { get; private set; }

        public RecordingQueryCostQuota(int admittedRemaining)
        {
            _remaining = admittedRemaining;
        }

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            ReservedCost = request.EstimatedCost;
            var policy = new Autheris.Domain.Model.ClientQuotaPolicy(
                Autheris.Domain.Model.ClientTier.Standard,
                MaxCostPerQuery: 1000,
                MaxComplexityDepth: 10,
                MaxTokensCapacity: 1000,
                TokenRefillRatePerSecond: 20.0,
                ExposeCostExtensions: true);

            return Task.FromResult(new QueryCostAdmission(
                Outcome: QueryCostOutcome.Admitted,
                SubjectId: "test-bucket",
                Policy: policy,
                ReservedCost: request.EstimatedCost,
                MaxAllowedCost: 1000,
                RemainingTokens: _remaining,
                RetryAfterSeconds: 0,
                Scope: null));
        }

        public Task<Autheris.Domain.Model.CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct)
        {
            SettledActualCost = actualCost;
            int refund = Math.Max(0, admission.ReservedCost - actualCost);
            return Task.FromResult<Autheris.Domain.Model.CostQuotaResult?>(new Autheris.Domain.Model.CostQuotaResult(
                Allowed: true,
                RemainingTokens: _remaining + refund,
                RetryAfterSeconds: 0));
        }

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }
}

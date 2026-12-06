using Autheris.Tests.Unit.TestSupport;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Autheris.Application.Common.Quota;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Unit.TestDoubles;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Procedures;

/// <summary>Procedures (REST, WebSQL CALL, MCP, GraphQL) run under the caller's per-scope limits (#1556 A2).</summary>
[Trait("Category", "Security")]
[Collection(TransportGateFallbackCollection.Name)]
public sealed class ProcedureScopeLimitTests
{
    private static readonly Autheris.Domain.Common.TenantId Tenant = new("tenant-a");

    private readonly ProcedureTransportGateTests.Rig _rig = new();

    private GovernedProcedureExecutionService Create(IScopeQueryExecutionGuard guard) =>
        _rig.Create(AllowAllTransportGate.Instance, "ds-ok", "src-ok", scopeGuard: guard);

    private static ClaimsPrincipal Caller() => ProcedureTransportGateTests.Caller();

    private static Dictionary<string, object?> Inputs(int? limit = null)
    {
        var inputs = new Dictionary<string, object?> { ["customer_id"] = 7 };
        if (limit is { } l)
        {
            inputs["limit"] = l;
        }

        return inputs;
    }

    private Task ReceivedRowBudget(int expected) =>
        _rig.Invoker.Received(1).ExecuteReadAsync(Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), expected, Arg.Any<CancellationToken>());

    [Theory]
    [InlineData(null, 3)]
    [InlineData(2, 2)]
    [InlineData(100, 3)]
    public async Task Procedure_ScopeMaxResultRows_ClampsRowBudget(int? requested, int expected)
    {
        var svc = Create(ScopeGuards.With(maxRows: 3));

        await svc.ExecuteAsync("get_orders", Inputs(requested), Caller(), Tenant);

        await ReceivedRowBudget(expected);
    }

    [Fact]
    public async Task Procedure_WithoutScopeRowLimit_KeepsProceduresMaxRows()
    {
        var svc = Create(ScopeGuards.With());

        await svc.ExecuteAsync("get_orders", Inputs(), Caller(), Tenant);

        await ReceivedRowBudget(new SqlEndpointsOptions().Procedures.MaxRows);
    }

    [Fact]
    public async Task Procedure_ScopeConcurrencyExceeded_Throws()
    {
        var guard = ScopeGuards.With(maxConcurrent: 1);
        var svc = Create(guard);
        await using (await ScopeGuards.HoldSlotAsync(guard, Caller()))
        {
            await Should.ThrowAsync<ScopeConcurrencyExceededException>(() => svc.ExecuteAsync("get_orders", Inputs(), Caller(), Tenant));
        }

        await _rig.Invoker.DidNotReceiveWithAnyArgs().ExecuteReadAsync(default!, default!, default!, default, default);
    }

    [Fact]
    public async Task Procedure_NestedUnderOuterLease_DoesNotAcquireSecondSlot()
    {
        // MCP call_procedure and GraphQL hold the outer lease; at MaxConcurrentQueries=1 the nested call must not self-throttle.
        var guard = ScopeGuards.With(maxConcurrent: 1, maxRows: 4);
        var svc = Create(guard);

        var result = await guard.RunAsync(Caller(), null, null, (_, ct) => svc.ExecuteAsync("get_orders", Inputs(), Caller(), Tenant, ct));

        result.RowCount.ShouldBe(1);
        await ReceivedRowBudget(4);
    }

    [Fact]
    public async Task Procedure_OnFlowThatOutlivedTheOuterLease_AcquiresItsOwnSlot()
    {
        // A task started inside an outer lease (fire-and-forget, a lazily started loop) captures the ambient lease; once the outer
        // call returned it must not count as nested, or it would run without a slot while another call holds the only one.
        var guard = ScopeGuards.With(maxConcurrent: 1);
        var svc = Create(guard);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<GovernedProcedureResult>? leaked = null;
        await guard.RunAsync(Caller(), null, null, (_, _) =>
        {
            leaked = Task.Run(async () =>
            {
                await release.Task;
                return await svc.ExecuteAsync("get_orders", Inputs(), Caller(), Tenant);
            });
            return Task.FromResult(0);
        });

        await using (await ScopeGuards.HoldSlotAsync(guard, Caller()))
        {
            release.SetResult();
            await Should.ThrowAsync<ScopeConcurrencyExceededException>(() => leaked!);
        }

        await _rig.Invoker.DidNotReceiveWithAnyArgs().ExecuteReadAsync(default!, default!, default!, default, default);
    }

    [Fact]
    public async Task Procedure_ScopeDurationExceeded_SurfacesAsTimeout()
    {
        var svc = Create(ScopeGuards.With(maxDurationSeconds: 1));
        _rig.Invoker.ExecuteReadAsync(Arg.Any<ProcedureDefinition>(), Arg.Any<IReadOnlyDictionary<string, object?>>(), Arg.Any<ProcedureSecurityContext>(), Arg.Any<int>(), Arg.Any<CancellationToken>())
            .Returns(async ci =>
            {
                // Blocks until the scope's duration cap cancels the call.
                var blocked = new TaskCompletionSource<RawProcedureResult>(TaskCreationOptions.RunContinuationsAsynchronously);
                var ct = ci.ArgAt<CancellationToken>(4);
                await using var registration = ct.Register(() => blocked.TrySetCanceled(ct));
                return await blocked.Task;
            });

        await Should.ThrowAsync<TimeoutException>(() => svc.ExecuteAsync("get_orders", Inputs(), Caller(), Tenant));
    }

    [Fact]
    public async Task Rest_ScopeConcurrencyExceeded_Returns429_WithScopeCode()
    {
        var guard = ScopeGuards.With(maxConcurrent: 1);
        var svc = Create(guard);
        var http = new DefaultHttpContext { User = Caller() };
        http.RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider();
        http.Response.Body = new MemoryStream();

        await using (await ScopeGuards.HoldSlotAsync(guard, Caller()))
        {
            await Autheris.Api.Endpoints.ProcedureEndpointRoutes.HandleGet("get_orders", http, svc, Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
        }

        http.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        http.Response.Headers.RetryAfter.ToString().ShouldNotBeEmpty();
        http.Response.Body.Position = 0;
        (await new StreamReader(http.Response.Body).ReadToEndAsync()).ShouldContain("SCOPE_CONCURRENCY_EXCEEDED");
        await _rig.Invoker.DidNotReceiveWithAnyArgs().ExecuteReadAsync(default!, default!, default!, default, default);
    }
}

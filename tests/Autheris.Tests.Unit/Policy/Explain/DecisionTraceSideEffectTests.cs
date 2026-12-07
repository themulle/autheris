namespace Autheris.Tests.Unit.Policy.Explain;

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Explain.Contributors;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Explaining must not consume anything a real access consumes: no ticket, token, budget slot or audit record.</summary>
[Trait("Category", "Security")]
public sealed class DecisionTraceSideEffectTests
{
    private static readonly ClaimsPrincipal Restricted = StepUpFixture.Principal("Agent.Read");

    private static DecisionTraceContext Context(
        AccessTransport transport = AccessTransport.Rest, AccessOperation operation = AccessOperation.Read) =>
        TraceFixtures.Context(DecisionTraceAudience.Administrator, table: StepUpFixture.Sensitive()) with
        {
            Transport = transport,
            Operation = operation,
            Subject = TraceFixtures.Caller() with { Principal = Restricted }
        };

    [Fact]
    public async Task HitLApplicability_CreatesNoTicketAndNoAudit()
    {
        var audit = new InMemoryAuditWriter();
        var fixture = new StepUpFixture(audit: audit);

        var entry = await new HitLStepUpTraceContributor(fixture.Enforcer).ContributeAsync(Context(), CancellationToken.None);

        entry.ShouldNotBeNull();
        fixture.Approvals.GetPendingTickets().ShouldBeEmpty();
        audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task CostQuotaInspector_ReservesNoTokens()
    {
        var resolver = Substitute.For<IClientTierResolver>();
        resolver.ResolveAsync(default, default, default, default).ReturnsForAnyArgs(
            new ClientQuotaContext("sid-1", ClientTier.Standard, ClientQuotaPolicy.ForTier(ClientTier.Standard)));
        var limiter = Substitute.For<IRateLimiterService>();
        var quota = new QueryCostQuota(resolver, limiter, Options.Create(new GatewayOptions()));

        var entry = await new CostQuotaTraceContributor(quota).ContributeAsync(Context(AccessTransport.Mcp), CancellationToken.None);

        entry.ShouldNotBeNull();
        limiter.ReceivedCalls().Select(c => c.GetMethodInfo().Name)
            .ShouldNotContain(n => n.Contains("Reserve") || n.Contains("Settle") || n.Contains("CheckCostQuota"));
    }

    [Fact]
    public async Task WriteBudget_DoesNotAcquire()
    {
        var store = new StatementPhaseServiceTraceContributorTests.CountingBudgetStore();

        var entry = await new WriteBudgetTraceContributor(store).ContributeAsync(Context(operation: AccessOperation.Update), CancellationToken.None);

        entry.ShouldNotBeNull();
        store.Acquisitions.ShouldBe(0);
    }

    [Fact]
    public async Task Contributors_WriteNoAudit()
    {
        var audit = new InMemoryAuditWriter();
        var fixture = new StepUpFixture(audit: audit);
        var resolver = Substitute.For<IClientTierResolver>();
        resolver.ResolveAsync(default, default, default, default).ReturnsForAnyArgs(
            new ClientQuotaContext("sid-1", ClientTier.Standard, ClientQuotaPolicy.ForTier(ClientTier.Standard)));
        var quota = new QueryCostQuota(resolver, Substitute.For<IRateLimiterService>(), Options.Create(new GatewayOptions()));
        var contributors = DecisionTraceContributors.Create(
            Options.Create(new GatewayOptions()), null, null, fixture.Enforcer, quota, new StatementPhaseServiceTraceContributorTests.CountingBudgetStore());

        contributors.Select(c => c.Mechanism).Order().ShouldBe(TraceFixtures.All.Order());
        var context = Context(AccessTransport.Mcp, AccessOperation.Update);
        foreach (var contributor in contributors)
        {
            await contributor.ContributeAsync(context, CancellationToken.None);
        }

        audit.Entries.ShouldBeEmpty();
        fixture.Approvals.GetPendingTickets().ShouldBeEmpty();
    }
}

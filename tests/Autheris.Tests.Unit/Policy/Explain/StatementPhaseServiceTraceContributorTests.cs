namespace Autheris.Tests.Unit.Policy.Explain;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Quota;
using Autheris.Application.Policy.Explain;
using Autheris.Application.Policy.Explain.Contributors;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class StatementPhaseServiceTraceContributorTests
{
    private static DecisionTraceContext Context(
        TableMetadata table, AccessTransport transport = AccessTransport.Rest, AccessOperation operation = AccessOperation.Read, ClaimsPrincipal? principal = null) =>
        TraceFixtures.Context(DecisionTraceAudience.Administrator, table: table) with
        {
            Transport = transport,
            Operation = operation,
            Subject = TraceFixtures.Caller() with { Principal = principal }
        };

    private static Task<DecisionTraceEntry?> Run(IDecisionTraceContributor c, DecisionTraceContext context) =>
        c.ContributeAsync(context, CancellationToken.None).AsTask();

    [Fact]
    public async Task HitL_RestrictedScopeOverHttp_Reports()
    {
        var entry = await Run(
            new HitLStepUpTraceContributor(new StepUpFixture().Enforcer),
            Context(StepUpFixture.Sensitive(), principal: StepUpFixture.Principal("Agent.Read")));

        entry.ShouldNotBeNull();
        entry.Effect.ShouldBe(DecisionTraceEffect.RequiresApproval);
        entry.Summary.ShouldBe(DecisionTraceSummaries.HitLStepUp);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(AccessTransport.Rest)]
    [InlineData(AccessTransport.GraphQl)]
    [InlineData(AccessTransport.OData)]
    [InlineData(AccessTransport.WebSql)]
    [InlineData(AccessTransport.Mcp)]
    public async Task HitL_NoRestrictedScope_ReportsOnEveryChannel(AccessTransport transport)
    {
        var contributor = new HitLStepUpTraceContributor(new StepUpFixture().Enforcer);
        var plain = StepUpFixture.Principal("Apps.Read");

        (await Run(contributor, Context(StepUpFixture.Sensitive(), transport, principal: plain))).ShouldNotBeNull();
    }

    [Fact]
    public async Task HitL_NoEnforcerRegistered_IsAbsent() =>
        (await Run(new HitLStepUpTraceContributor(), Context(StepUpFixture.Sensitive()))).ShouldBeNull();

    [Fact]
    public async Task HitL_EnforcerWithoutApplicability_Throws() =>
        await Should.ThrowAsync<InvalidOperationException>(
            () => Run(new HitLStepUpTraceContributor(new OpaqueEnforcer()), Context(StepUpFixture.Sensitive())));

    [Theory]
    [InlineData(AccessTransport.Mcp, true)]
    [InlineData(AccessTransport.GraphQl, true)]
    [InlineData(AccessTransport.WebSql, true)]
    [InlineData(AccessTransport.Rest, false)]
    [InlineData(AccessTransport.OData, false)]
    public async Task CostQuota_ReportsOnlyMeteredTransports(AccessTransport transport, bool expected)
    {
        var entry = await Run(new CostQuotaTraceContributor(new FakeQuota(metered: true)), Context(TraceFixtures.Table("id"), transport));

        (entry is not null).ShouldBe(expected);
        entry?.Summary.ShouldBe(DecisionTraceSummaries.CostQuota);
    }

    [Fact]
    public async Task CostQuota_NotMetered_IsAbsent() =>
        (await Run(new CostQuotaTraceContributor(new FakeQuota(metered: false)), Context(TraceFixtures.Table("id"), AccessTransport.Mcp))).ShouldBeNull();

    [Fact]
    public async Task CostQuota_NoQuotaRegistered_IsAbsent() =>
        (await Run(new CostQuotaTraceContributor(), Context(TraceFixtures.Table("id"), AccessTransport.Mcp))).ShouldBeNull();

    [Fact]
    public async Task CostQuota_WithoutInspector_Throws() =>
        await Should.ThrowAsync<InvalidOperationException>(
            () => Run(new CostQuotaTraceContributor(new OpaqueQuota()), Context(TraceFixtures.Table("id"), AccessTransport.Mcp)));

    [Theory]
    [InlineData(AccessOperation.Insert, true)]
    [InlineData(AccessOperation.Update, true)]
    [InlineData(AccessOperation.Delete, true)]
    [InlineData(AccessOperation.Read, false)]
    public async Task WriteBudget_ReportsWritesOnly(AccessOperation operation, bool expected)
    {
        var entry = await Run(new WriteBudgetTraceContributor(new CountingBudgetStore()), Context(TraceFixtures.Table("id"), operation: operation));

        (entry is not null).ShouldBe(expected);
        entry?.Summary.ShouldBe(DecisionTraceSummaries.WriteBudget);
    }

    [Fact]
    public async Task WriteBudget_NoStoreRegistered_IsAbsent() =>
        (await Run(new WriteBudgetTraceContributor(), Context(TraceFixtures.Table("id"), operation: AccessOperation.Insert))).ShouldBeNull();

    internal sealed class FakeQuota(bool metered) : IQueryCostQuota, IQueryCostQuotaInspector
    {
        public int Admissions { get; private set; }

        public Task<bool> IsMeteredAsync(ClaimsPrincipal? principal, CancellationToken ct) => Task.FromResult(metered);

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            Admissions++;
            throw new InvalidOperationException("The trace must never admit a statement.");
        }

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) =>
            throw new InvalidOperationException("The trace must never settle.");

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) =>
            throw new InvalidOperationException("The trace must never charge.");
    }

    internal sealed class OpaqueQuota : IQueryCostQuota
    {
        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct) => throw new NotSupportedException();

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) => throw new NotSupportedException();

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => throw new NotSupportedException();
    }

    internal sealed class OpaqueEnforcer : IHitLStepUpEnforcer
    {
        public ValueTask<bool> IsTableStepUpRestrictedAsync(
            TableIdentifier table, TableAccessDecision? decision, TableMetadata? metadata, string? tenantId, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<HitLStepUpOutcome> EnforceAsync(HitLStepUpRequest request, CancellationToken ct = default) => throw new NotSupportedException();
    }

    internal sealed class CountingBudgetStore : IWriteBudgetStore
    {
        public int Acquisitions { get; private set; }

        public Task<WriteBudgetAcquisition> TryAcquireStatementAsync(TenantId tenantId, string subjectSid, WriteBudgetLimit limit, CancellationToken ct = default)
        {
            Acquisitions++;
            return Task.FromResult(new WriteBudgetAcquisition(true, 1, 1, 0));
        }

        public Task<bool> TryRecordAffectedRowsAsync(TenantId tenantId, string subjectSid, long affectedRows, long rowsPerHourLimit, CancellationToken ct = default)
        {
            Acquisitions++;
            return Task.FromResult(true);
        }
    }
}

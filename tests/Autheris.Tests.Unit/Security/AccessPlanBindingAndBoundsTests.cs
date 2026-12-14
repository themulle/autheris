namespace Autheris.Tests.Unit.Security;

using Autheris.Application.Governance.Ownership;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using System;
using System.Collections.Generic;
using System.Security;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Security.Totp.Interfaces;
using Autheris.Application.Security.Totp.Services;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>SR-L-06: confirmer binding at apply, bounded plan state, demo directory gating.</summary>
[Trait("Category", "Security")]
public sealed class AccessPlanBindingAndBoundsTests
{
    private const string AdminA = "S-1-5-21-1-500";
    private const string AdminB = "S-1-5-21-1-501";
    private const string DatasetId = "sales.public.orders";

    private readonly IConsentRepository _consentRepo = Substitute.For<IConsentRepository>();
    private readonly IAuditLogRepository _audit = new InMemoryAuditLogRepository();
    private readonly ITotpSecretStore _secrets = new InMemoryTotpSecretStore();
    private readonly TotpVerificationService _totp = new();
    private readonly MutableTimeProvider _time = new();

    private AccessPlanningService CreateService(AccessPlanOptions? options = null, IHostEnvironment? env = null)
        => new(
            global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(_audit),
            global::Autheris.Tests.Unit.TestDoubles.AccessPlanTestTables.OrdersRepository(),
            _consentRepo,
            _totp,
            _secrets,
            planOptions: Options.Create(options ?? new AccessPlanOptions()),
            hostEnvironment: env,
            timeProvider: _time);

    private AdminPlanAccessRequest Request() => new(
        DatasetId,
        [new PrincipalAccessGrant("analyst_bob", new Dictionary<string, string> { ["id"] = "clear" }, null, _time.GetUtcNow().AddDays(30))],
        "test");

    private async Task<string> ConfirmAsync(AccessPlanningService service, string planId, string adminSid)
    {
        var enrollment = _totp.GenerateEnrollment(adminSid, "admin@autheris.local");
        await _secrets.SetSecretAsync(adminSid, enrollment.SecretBase32);
        var code = _totp.GenerateTotpCode(enrollment.SecretBase32);
        return (await service.ConfirmPlanAsync(planId, code, adminSid)).ConfirmationToken;
    }

    [Fact]
    public async Task GovernancePlanGet_OtherAdmin_NotFound()
    {
        var planningService = Substitute.For<IAccessPlanningService>();
        var planResult = new AdminPlanAccessResult(
            PlanId: "plan-123",
            DatasetId: "sales.public.orders",
            Diffs: [],
            Warnings: [],
            ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(15),
            AdminSid: "S-1-5-21-CREATOR");
        planningService.GetPlanAsync("plan-123", Arg.Any<CancellationToken>()).Returns(planResult);

        static async Task<int?> GetAsync(IAccessPlanningService service, string sid, string role)
        {
            var context = new Microsoft.AspNetCore.Http.DefaultHttpContext
            {
                User = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
                [
                    new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.PrimarySid, sid),
                    new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Role, role)
                ], "TestAuth"))
            };
            var result = await Autheris.Api.Endpoints.GovernancePlanEndpoints.HandleGetAsync("plan-123", context, service, CancellationToken.None);
            return (result as Microsoft.AspNetCore.Http.IStatusCodeHttpResult)?.StatusCode;
        }

        // Another admin never sees the plan, answered like a missing one.
        (await GetAsync(planningService, "S-1-5-21-OTHER", "GovernanceAdmin")).ShouldBe(Microsoft.AspNetCore.Http.StatusCodes.Status404NotFound);

        // The creating admin sees the plan.
        (await GetAsync(planningService, "S-1-5-21-CREATOR", "GovernanceAdmin")).ShouldBe(Microsoft.AspNetCore.Http.StatusCodes.Status200OK);

        // A canonical GatewayAdmin sees every plan.
        (await GetAsync(planningService, "S-1-5-21-GATEWAY-ADMIN", "GatewayAdmin")).ShouldBe(Microsoft.AspNetCore.Http.StatusCodes.Status200OK);
    }

    [Fact]
    public async Task ApplyAccess_TokenFromDifferentAdmin_Throws()
    {
        var service = CreateService();
        var plan = await service.PlanAccessAsync(Request(), AdminA);
        var token = await ConfirmAsync(service, plan.PlanId, AdminA);

        await Should.ThrowAsync<SecurityException>(() =>
            service.ApplyAccessAsync(new AdminApplyAccessRequest(plan.PlanId, token), AdminB));

        await _consentRepo.DidNotReceiveWithAnyArgs().CreateConsentAsync(default!, default);
        await _consentRepo.DidNotReceiveWithAnyArgs().ReplaceConsentsAsync(default!, default!, default, default!, default!, default, default);

        // The legitimate admin can still apply: the failed attempt did not consume the token.
        var ok = await service.ApplyAccessAsync(new AdminApplyAccessRequest(plan.PlanId, token), AdminA);
        ok.Success.ShouldBeTrue();
    }

    [Fact]
    public async Task ApplyAccess_SidContainingColons_RoundTrips()
    {
        const string colonSid = "corp:S-1-5-21:500";
        var service = CreateService();
        var plan = await service.PlanAccessAsync(Request(), colonSid);
        var token = await ConfirmAsync(service, plan.PlanId, colonSid);

        var ok = await service.ApplyAccessAsync(new AdminApplyAccessRequest(plan.PlanId, token), colonSid);
        ok.Success.ShouldBeTrue();
    }

    [Fact]
    public async Task PlanAccess_ExceedsPerAdminCap_Throws()
    {
        var service = CreateService(new AccessPlanOptions { MaxPendingPlansPerAdmin = 2 });

        await service.PlanAccessAsync(Request(), AdminA);
        await service.PlanAccessAsync(Request(), AdminA);

        await Should.ThrowAsync<SecurityException>(() => service.PlanAccessAsync(Request(), AdminA));

        // Another administrator is unaffected by the cap of the first.
        (await service.PlanAccessAsync(Request(), AdminB)).ShouldNotBeNull();
    }

    [Fact]
    public async Task ExpiredPlans_AreSweptFromStore()
    {
        var service = CreateService(new AccessPlanOptions { PlanTtlMinutes = 5, SweepIntervalSeconds = 1 });
        var plan = await service.PlanAccessAsync(Request(), AdminA);
        var token = await ConfirmAsync(service, plan.PlanId, AdminA);
        await service.ApplyAccessAsync(new AdminApplyAccessRequest(plan.PlanId, token), AdminA);

        service.PlanCount.ShouldBe(1);
        service.ConsumedTokenCount.ShouldBe(1);

        _time.Advance(TimeSpan.FromMinutes(6));
        service.SweepExpired(force: true);

        service.PlanCount.ShouldBe(0);
        service.ConsumedTokenCount.ShouldBe(0);
    }

    [Fact]
    public async Task PlanAccess_OpportunisticallyPrunesExpiredPlans_SoCapFrees()
    {
        var service = CreateService(new AccessPlanOptions { MaxPendingPlansPerAdmin = 1, PlanTtlMinutes = 1, SweepIntervalSeconds = 1 });
        await service.PlanAccessAsync(Request(), AdminA);

        _time.Advance(TimeSpan.FromMinutes(2));

        await service.PlanAccessAsync(Request(), AdminA);
        service.PlanCount.ShouldBe(1);
    }

    [Fact]
    public async Task ResolvePrincipal_NonDevelopment_DoesNotReturnDemoDirectory()
    {
        var ownership = Substitute.For<IContainerOwnership>();
        IHostEnvironment prod = new TestHostEnvironment("Production");
        var service = new AccessPlanningService(
            global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(_audit), dataOwnershipRepository: ownership, hostEnvironment: prod, timeProvider: _time);

        var result = await service.ResolvePrincipalAsync(new AdminResolvePrincipalRequest("a"), AdminA);

        result.Matches.ShouldBeEmpty();
        await ownership.DidNotReceiveWithAnyArgs().GetDataOwnersForTableAsync(default!, default);
    }

    [Fact]
    public async Task ResolvePrincipal_NoHostEnvironment_DoesNotReturnDemoDirectory()
    {
        var service = CreateService();
        var result = await service.ResolvePrincipalAsync(new AdminResolvePrincipalRequest("David"), AdminA);
        result.Matches.ShouldBeEmpty();
    }

    [Fact]
    public async Task ResolvePrincipal_Development_ReturnsDemoDirectory()
    {
        IHostEnvironment dev = new TestHostEnvironment("Development");
        var service = CreateService(env: dev);

        var result = await service.ResolvePrincipalAsync(new AdminResolvePrincipalRequest("David"), AdminA);
        result.Matches.ShouldNotBeEmpty();
    }

    private sealed class MutableTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}

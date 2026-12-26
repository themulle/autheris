namespace Autheris.Tests.Unit.Governance;

using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Mcp.Tools;
using Autheris.Application.Security.Totp.Services;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Shouldly;

/// <summary>An access plan carries only what a grant record can store, and knows the groups of its caller on every channel.</summary>
[Trait("Category", "Security")]
public sealed class AccessPlanShapeAndCallerTests
{
    private const string AdminSid = "S-1-5-21-PLAN-ADMIN";
    private const string OwnGroup = "S-1-5-21-1000-2000-3000-5002";
    private const string OtherGroup = "S-1-5-21-1000-2000-3000-5003";

    private readonly InMemoryAccessPlanStore _plans = new(TimeProvider.System, TimeSpan.FromMinutes(1));
    private readonly List<Consent> _stored = [];
    private readonly InMemoryTotpSecretStore _secrets = new();
    private readonly TotpVerificationService _totp = new();
    private readonly AccessPlanningService _service;

    public AccessPlanShapeAndCallerTests()
    {
        var consents = NullFake.Create<IConsentRepository>((m, args) =>
        {
            if (m.Name == nameof(IConsentRepository.ReplaceConsentsAsync))
            {
                _stored.AddRange((IReadOnlyList<Consent>)args![1]!);
            }

            return NullFake.UseDefault;
        });
        _service = new AccessPlanningService(
            AuditWriterTestServices.Over(new InMemoryAuditLogRepository()), AccessPlanTestTables.OrdersRepository(), consents, _totp, _secrets,
            accessPlanStore: _plans);
    }

    [Theory]
    [InlineData("region = 'EU'", GrantErrorCodes.PlanRowFilterUnsupported)]
    [InlineData(null, GrantErrorCodes.PlanColumnsRequired)]
    public async Task Plan_that_a_grant_record_cannot_store_is_refused(string? rowFilter, string code)
    {
        var refused = await Should.ThrowAsync<GrantPolicyViolationException>(() => _service.PlanAccessAsync(Unrepresentable(rowFilter), AdminSid));

        refused.ErrorCode.ShouldBe(code);
    }

    [Theory]
    [InlineData("region = 'EU'", GrantErrorCodes.PlanRowFilterUnsupported)]
    [InlineData(null, GrantErrorCodes.PlanColumnsRequired)]
    public async Task Stored_plan_that_a_grant_record_cannot_store_is_refused_when_applied(string? rowFilter, string code)
    {
        // A plan stored before the check existed: made for a valid request, then stored with the other content.
        var plan = await _service.PlanAccessAsync(Request(OtherGroup), AdminSid);
        var stored = (await _plans.GetPlanAsync(plan.PlanId))!;
        (await _plans.TrySavePlanAsync(stored with { Request = Unrepresentable(rowFilter) }, TimeSpan.FromMinutes(5), 10)).ShouldBeTrue();
        var apply = await ConfirmAsync(plan.PlanId);

        var refused = await Should.ThrowAsync<GrantPolicyViolationException>(() => _service.ApplyAccessAsync(apply, AdminSid));

        refused.ErrorCode.ShouldBe(code);
        _stored.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public async Task Blank_row_filter_counts_as_absent(string rowFilter)
    {
        var request = Request(OtherGroup);
        var plan = await _service.PlanAccessAsync(request with { Grants = [request.Grants[0] with { RowFilter = rowFilter }] }, AdminSid);

        (await _service.ApplyAccessAsync(await ConfirmAsync(plan.PlanId), AdminSid)).AppliedGrantCount.ShouldBe(1);
    }

    [Fact]
    public async Task Rest_answers_a_refused_plan_with_the_code_of_the_rule()
    {
        var context = new DefaultHttpContext
        {
            User = AccessPlanCaller.WithoutGroups(AdminSid),
            RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider()
        };
        context.Response.Body = new MemoryStream();

        var result = await GovernancePlanEndpoints.HandlePlanAsync(Unrepresentable("region = 'EU'"), context, _service, CancellationToken.None);
        await result.ExecuteAsync(context);

        context.Response.StatusCode.ShouldBe(400);
        context.Response.Body.Position = 0;
        using var body = await JsonDocument.ParseAsync(context.Response.Body);
        body.RootElement.GetProperty("code").GetString().ShouldBe(GrantErrorCodes.PlanRowFilterUnsupported);
    }

    [Fact]
    public void Mcp_schema_of_a_plan_does_not_offer_a_row_filter()
    {
        var schema = McpAdminTools.Definitions().Single(d => d.Name == McpAdminTools.PlanAccess).InputJsonSchema;

        using var parsed = JsonDocument.Parse(schema);
        parsed.RootElement.GetProperty("properties").GetProperty("grants").GetProperty("items").GetProperty("properties")
            .TryGetProperty("rowFilter", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData(OwnGroup, false, false)]
    [InlineData(OtherGroup, false, true)]
    [InlineData(OtherGroup, true, false)] // unknown groups: no group grant
    public async Task Mcp_plan_and_apply_know_the_groups_of_the_session(string group, bool degraded, bool allowed)
    {
        var session = Session(degraded);

        var planned = await CallAsync(McpAdminTools.PlanAccess, PlanArguments(group), session);

        planned.IsSuccess.ShouldBe(allowed, planned.ErrorMessage);

        // The same answer for a plan that is already stored: it is checked again when it is applied.
        var plan = await _service.PlanAccessAsync(Request(group), AdminSid);
        var applied = await CallAsync(McpAdminTools.ApplyAccess, JsonSerializer.Serialize(await ConfirmAsync(plan.PlanId)), session);

        applied.IsSuccess.ShouldBe(allowed, applied.ErrorMessage);
        _stored.Count.ShouldBe(allowed ? 1 : 0);
    }

    [Fact]
    public async Task Mcp_plan_for_a_user_works_with_degraded_groups()
    {
        var planned = await CallAsync(McpAdminTools.PlanAccess, PlanArguments("S-1-5-21-ALICE", "user"), Session(degraded: true));

        planned.IsSuccess.ShouldBeTrue(planned.ErrorMessage);
    }

    private ValueTask<McpToolCallResult> CallAsync(string tool, string arguments, McpSessionContext session) =>
        McpAdminTools.ExecuteAdminToolAsync(tool, arguments, session, _service);

    private static McpSessionContext Session(bool degraded) => new(
        "session", "client", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: AdminSid, Roles: ["GatewayAdmin"], GroupSids: [OwnGroup],
        GroupsDegraded: degraded);

    private static string PlanArguments(string grantee, string type = "group") => JsonSerializer.Serialize(new
    {
        datasetId = "sales.public.orders",
        grants = new[] { new { principal = $"{type}:{grantee}", columns = new { id = "clear" }, validUntil = DateTimeOffset.UtcNow.AddDays(30) } },
        reason = "team report"
    });

    private static AdminPlanAccessRequest Request(string group) => new(
        "sales.public.orders",
        [new PrincipalAccessGrant($"group:{group}", new Dictionary<string, string> { ["id"] = "clear" }, null, DateTimeOffset.UtcNow.AddDays(30))],
        "team report");

    /// <summary>With a row filter, or (without one) with an empty column map.</summary>
    private static AdminPlanAccessRequest Unrepresentable(string? rowFilter)
    {
        var request = Request(OtherGroup);
        var grant = request.Grants[0];
        return request with { Grants = [rowFilter is null ? grant with { Columns = new Dictionary<string, string>() } : grant with { RowFilter = rowFilter }] };
    }

    private async Task<AdminApplyAccessRequest> ConfirmAsync(string planId)
    {
        const string seed = "JBSWY3DPEHPK3PXP";
        await _secrets.SetSecretAsync(AdminSid, seed);
        var confirmed = await _service.ConfirmPlanAsync(planId, _totp.GenerateTotpCode(seed), AdminSid);
        return new AdminApplyAccessRequest(planId, confirmed.ConfirmationToken);
    }
}

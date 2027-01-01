namespace Autheris.Tests.Unit.Databricks.Provisioning;

using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Provisioning;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.Provisioning.UcProvisioningScenario;

/// <summary>
/// Issue #1122: the provisioning field of grants and the administrators' status endpoint. Grants on other sources keep no field;
/// pattern grants are unsupported; the status shows counts only and only to governance administrators.
/// </summary>
[Trait("Category", "Security")]
public sealed class ProvisioningEndpointsTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-27T10:00:00Z");
    private readonly FakeUcStore _store = new();

    [Fact]
    public async Task Grants_on_provisioned_sources_carry_their_feedback_and_others_carry_none()
    {
        var provisioned = Grant(Now);
        var pending = Grant(Now);
        var otherSource = new Consent { TableIdentifier = new TableIdentifier("pg", "sales", "orders") };
        var pattern = new Consent { ObjectPattern = Source + ".sales.*", DataSource = Source };
        _store.Feedback[provisioned.Id] = new UcGrantFeedback(provisioned.Id, Source, UcGrantState.Provisioned, null, Now, Now);

        var result = await ProvisioningEndpoints.LookupAsync([provisioned, pending, otherSource, pattern], Options(), _store, IndividualGrantLimits.Unbounded, Now, CancellationToken.None);

        result[provisioned.Id].ShouldBe(new GrantProvisioningDto("databricks:dbx", "PROVISIONED", null, Now));
        result[pending.Id].State.ShouldBe("PENDING");
        result.ContainsKey(otherSource.Id).ShouldBeFalse();
        result[pattern.Id].ReasonCode.ShouldBe(UcReasonCodes.PatternGrant);
    }

    [Theory]
    [InlineData(0, "PENDING")]
    [InlineData(29, "PENDING")]
    [InlineData(31, "REVOKED")]
    public async Task Grant_without_feedback_is_pending_while_it_is_valid_at_the_time_of_the_answer(int daysLater, string expected)
    {
        var grant = Grant(Now);

        var result = await ProvisioningEndpoints.LookupAsync([grant], Options(), _store, IndividualGrantLimits.Unbounded, Now.AddDays(daysLater), CancellationToken.None);

        result[grant.Id].State.ShouldBe(expected);
    }

    [Theory]
    [InlineData(0, "PENDING")]
    [InlineData(31, "REVOKED")]
    public async Task Grant_endpoint_answers_the_state_at_the_time_of_its_clock(int daysLater, string expected)
    {
        var grant = Grant(Now);
        var consents = NullFake.Create<IConsentRepository>((method, _) =>
            method.Name == nameof(IConsentRepository.GetConsentByIdAsync) ? Task.FromResult<Consent?>(grant) : NullFake.UseDefault);

        var (status, body) = await ExecuteAsync(await ConsentApiEndpoints.GetGrantByIdAsync(
            grant.Id, Context("GovernanceAdmin", new FakeTimeProvider(Now.AddDays(daysLater))), consents, gatewayOptions: Monitor(), provisioningStore: _store));

        status.ShouldBe(StatusCodes.Status200OK);
        body.ShouldContain($"\"state\":\"{expected}\"");
    }

    [Fact]
    public void Grant_without_provisioning_serializes_exactly_as_before()
    {
        var dto = ConsentApiEndpoints.ToGrantDto(Grant(Now));

        JsonSerializer.Serialize(dto).ShouldNotContain("Provisioning");
        JsonSerializer.Serialize(dto with { Provisioning = new GrantProvisioningDto("databricks:dbx", "PENDING", null, null) }).ShouldContain("Provisioning");
    }

    [Fact]
    public async Task Status_shows_counts_to_the_governance_admin()
    {
        _store.Ledger[(Source, new UcPrivilegeKey(UcSecurableType.Table, "main.sales.orders", GroupOid, "SELECT"))] = new UcLedgerEntry
        {
            DataSource = Source, SecurableType = UcSecurableType.Table, FullName = "main.sales.orders", Principal = "analysts",
            PrincipalExternalId = GroupOid, Privilege = "SELECT", State = UcLedgerState.RevokePending, Attempts = 4, LastErrorCode = "UC_FORBIDDEN"
        };

        var (status, body) = await ExecuteAsync(await ProvisioningEndpoints.GetStatusAsync(Source, Context("GovernanceAdmin"), Monitor(), _store, CancellationToken.None));

        status.ShouldBe(StatusCodes.Status200OK);
        body.ShouldContain("\"overdueRevokes\":1");
        body.ShouldContain("REVOKE_PENDING");
        body.ShouldContain("UC_FORBIDDEN");
        body.ShouldNotContain("analysts");
        body.ShouldNotContain(GroupOid);
    }

    [Theory]
    [InlineData("GovernanceAdmin", "unknown", StatusCodes.Status404NotFound)]
    [InlineData("Reader", Source, StatusCodes.Status403Forbidden)]
    public async Task Status_is_hidden_from_unknown_sources_and_non_admins(string role, string source, int expected)
    {
        var (status, _) = await ExecuteAsync(await ProvisioningEndpoints.GetStatusAsync(source, Context(role), Monitor(), _store, CancellationToken.None));

        status.ShouldBe(expected);
    }

    private static StaticOptionsMonitor<GatewayOptions> Monitor() => new(Options());

    private static HttpContext Context(string role, TimeProvider? time = null)
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADMIN"), new Claim(ClaimTypes.Role, role)], "TestAuth"));
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().AddSingleton(time ?? TimeProvider.System).BuildServiceProvider(),
            User = principal,
            Response = { Body = new MemoryStream() }
        };
        context.Items[SecurityPrincipalContext.ItemKey] = SecurityPrincipalContext.FromPrincipal(principal);
        return context;
    }

    private static async Task<(int Status, string Body)> ExecuteAsync(IResult result)
    {
        var context = Context("GovernanceAdmin");
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        return (context.Response.StatusCode, Encoding.UTF8.GetString(((MemoryStream)context.Response.Body).ToArray()));
    }
}

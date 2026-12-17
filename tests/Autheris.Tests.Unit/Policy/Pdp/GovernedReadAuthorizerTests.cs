namespace Autheris.Tests.Unit.Policy.Pdp;

using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// #1859: the read-authorization stage shared by the SQL channels, and the Virtual Filter identity rule that now lives in the decision point
/// (it held only for cross-source federation before).
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernedReadAuthorizerTests
{
    private static readonly TableMetadata Orders = new()
    {
        Identifier = new TableIdentifier("erp", "public", "orders"),
        Table = new Table { SourceName = "erp", SchemaName = "public", TableName = "orders", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, IsActive = true },
        PrimaryKeyColumns = ["id"],
        Columns = [new TableColumn { ColumnName = "id", DataType = "bigint" }]
    };

    private static IOptions<GatewayOptions> Options(bool bypass) =>
        Microsoft.Extensions.Options.Options.Create(new GatewayOptions { Insecure = new InsecureGettingStartedOptions { danger_bypass_consent_checks = bypass } });

    private static ClaimsPrincipal WithSid() =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1"), new Claim(ClaimTypes.Name, "alice")], "Test")));

    private static ClaimsPrincipal WithoutSid() =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "nobody")], "Test")));

    private sealed class ProfilesResolver(bool active) : IMandatoryRowFilterResolver
    {
        public int Resolves { get; private set; }

        public ValueTask<MandatoryFilterOutcome> ResolveAsync(MandatoryFilterQuery query, CancellationToken ct = default)
        {
            Resolves++;
            return ValueTask.FromResult(MandatoryFilterOutcome.None);
        }

        public ValueTask<bool> HasActiveProfilesAsync(CancellationToken ct = default) => ValueTask.FromResult(active);
    }

    private static AccessDecisionPoint Pdp(bool bypass, IMandatoryRowFilterResolver filters) =>
        new(Options(bypass), mandatoryFilters: filters);

    [Fact]
    public void A_caller_without_sid_is_refused_unless_the_consent_bypass_is_on()
    {
        var pdp = Pdp(bypass: false, NullMandatoryRowFilterResolver.Instance);

        new GovernedReadAuthorizer(pdp, Options(false).Value).TryResolveSubject(WithoutSid(), out _).ShouldBeFalse();
        new GovernedReadAuthorizer(pdp, Options(true).Value).TryResolveSubject(WithoutSid(), out var anonymous).ShouldBeTrue();
        anonymous.Value.ShouldBe("anonymous");
        new GovernedReadAuthorizer(pdp, Options(false).Value).TryResolveSubject(WithSid(), out var sid).ShouldBeTrue();
        sid.Value.ShouldBe("S-1-5-21-1");
    }

    [Fact]
    public void Consent_services_are_required_unless_the_consent_bypass_is_on()
    {
        var pdp = Pdp(bypass: false, NullMandatoryRowFilterResolver.Instance);

        new GovernedReadAuthorizer(pdp, Options(false).Value).RequiresConsentServices.ShouldBeTrue();
        new GovernedReadAuthorizer(pdp, Options(true).Value).RequiresConsentServices.ShouldBeFalse();
    }

    [Theory]
    [InlineData(AccessTransport.WebSql)]
    [InlineData(AccessTransport.Federation)]
    [InlineData(AccessTransport.Rest)]
    [InlineData(AccessTransport.Streaming)]
    public async Task Bypass_without_sid_and_active_profiles_is_denied_on_every_transport(AccessTransport transport)
    {
        var filters = new ProfilesResolver(active: true);
        var authorizer = new GovernedReadAuthorizer(Pdp(bypass: true, filters), Options(true).Value);

        var decision = await authorizer.DecideReadAsync(WithoutSid(), null, Orders, transport, ["id"], CancellationToken.None);

        decision.IsAllowed.ShouldBeFalse();
        decision.Reasons.ShouldContain(r => r.Code == "VF_ENFORCEMENT_UNAVAILABLE");
        filters.Resolves.ShouldBe(0);
        Autheris.Application.VirtualFilters.Federation.VirtualFilterErrorCodes.IsDenyReasonCode(decision.Reasons[0].Code).ShouldBeTrue();
    }

    [Fact]
    public async Task Bypass_without_sid_and_no_profile_is_not_denied_by_the_rule()
    {
        var authorizer = new GovernedReadAuthorizer(Pdp(bypass: true, new ProfilesResolver(active: false)), Options(true).Value);

        var decision = await authorizer.DecideReadAsync(WithoutSid(), null, Orders, AccessTransport.WebSql, ["id"], CancellationToken.None);

        decision.Reasons.ShouldNotContain(r => r.Code == "VF_ENFORCEMENT_UNAVAILABLE");
    }

    [Fact]
    public async Task A_caller_with_sid_is_not_denied_by_the_rule()
    {
        var authorizer = new GovernedReadAuthorizer(Pdp(bypass: true, new ProfilesResolver(active: true)), Options(true).Value);

        var decision = await authorizer.DecideReadAsync(WithSid(), null, Orders, AccessTransport.WebSql, ["id"], CancellationToken.None);

        decision.Reasons.ShouldNotContain(r => r.Code == "VF_ENFORCEMENT_UNAVAILABLE");
    }

    [Fact]
    public async Task The_read_request_carries_operation_transport_and_columns()
    {
        var spy = new SpyPdp();
        var authorizer = new GovernedReadAuthorizer(spy, Options(false).Value);

        await authorizer.DecideReadAsync(WithSid(), System.Net.IPAddress.Parse("10.0.0.1"), Orders, AccessTransport.Federation, ["id"], CancellationToken.None);

        spy.Last!.Operation.ShouldBe(AccessOperation.Read);
        spy.Last.Transport.ShouldBe(AccessTransport.Federation);
        spy.Last.Columns.ShouldBe(["id"]);
        spy.Last.Subject.UserSid.Value.ShouldBe("S-1-5-21-1");
        spy.Last.Subject.ClientIp!.ToString().ShouldBe("10.0.0.1");
    }

    private sealed class SpyPdp : IAccessDecisionPoint
    {
        public AccessRequest? Last { get; private set; }

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default)
        {
            Last = request;
            return ValueTask.FromResult(TableAccessDecision.Denied(request.Object.Identifier, "spy"));
        }

        public ValueTask<System.Collections.Generic.IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, System.Collections.Generic.IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new System.NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) => throw new System.NotSupportedException();
    }
}

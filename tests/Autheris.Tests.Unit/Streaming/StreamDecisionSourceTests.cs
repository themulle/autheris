namespace Autheris.Tests.Unit.Streaming;

using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.TestDoubles;
using Shouldly;
using Xunit;

/// <summary>A change event is judged by the decision of the access decision point alone, and judging it changes no later decision.</summary>
[Trait("Category", "Security")]
public sealed class StreamDecisionSourceTests
{
    private static readonly Sid User = new("S-1-5-21-USER-1");
    private static readonly TableIdentifier Orders = new("prod", "sales", "orders");
    private readonly InMemoryConsentCacheService _cache = new();
    private readonly FakeConsentRepository _consents = new();

    [Fact]
    public async Task Event_for_a_grant_with_a_named_row_policy_leaves_the_decisions_of_the_other_channels_as_they_are()
    {
        await _consents.CreateConsentAsync(Grant(scope: "EU"));
        var pdp = Pdp();
        var before = await DecideAsync(pdp);
        before.RowFilterParameters!.Values.ShouldBe(["EU"]);

        var delivered = await Enforcer(pdp).EvaluateAndMaskAsync(Event("US"), Principal());

        var after = await DecideAsync(pdp);
        after.CombinedRowFilterSql.ShouldBe(before.CombinedRowFilterSql);
        after.RowFilterParameters!.Values.ShouldBe(["EU"]);
        delivered.IsAllowed.ShouldBeFalse("the key source of the policy cannot be read for one event");
    }

    [Theory]
    [InlineData("EU", true)]
    [InlineData("US", false)]
    public async Task Plain_row_filter_decides_event_and_query_alike(string region, bool delivered)
    {
        var grant = Grant(scope: null);
        grant.RowFilters = [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = "\"EU\"" }];
        await _consents.CreateConsentAsync(grant);
        var pdp = Pdp();

        (await Enforcer(pdp).EvaluateAndMaskAsync(Event(region), Principal())).IsAllowed.ShouldBe(delivered);
        (await Enforcer(pdp).EvaluateAndMaskAsync(Event(region), Principal())).IsAllowed.ShouldBe(delivered, "the second event is decided from the cache");
        (await DecideAsync(pdp)).CombinedRowFilterSql.ShouldNotBeNullOrEmpty();
    }

    [Fact]
    public async Task Table_whose_row_rules_live_in_the_source_delivers_no_event()
    {
        await _consents.CreateConsentAsync(Grant(scope: null));
        var pdp = Pdp();

        (await Enforcer(pdp, EnforcementMode.AutherisEnforced).EvaluateAndMaskAsync(Event("EU"), Principal())).IsAllowed.ShouldBeTrue();
        (await Enforcer(pdp, EnforcementMode.Delegated).EvaluateAndMaskAsync(Event("EU"), Principal())).IsAllowed.ShouldBeFalse();
    }

    private AccessDecisionPoint Pdp()
    {
        var policy = new VirtualFilter
        {
            Name = "client_scope",
            Source = "prod",
            EvaluationMode = RowPolicyEvaluationMode.Live,
            KeyColumns = ["acl.client_id"],
            Parameters = [new RowPolicyParameter("tag", RowPolicyParameterType.String)],
            Structured = new StructuredFilterDefinition
            {
                From = new TableIdentifier("prod", "conf", "acl"),
                FromAlias = "acl",
                Where = [new FilterCondition("acl.tag", FilterConditionOperator.Eq, ":tag")]
            }
        };
        return StreamRlsPolicyEnforcerTestFactory.DecisionPoint(
            _consents, new ConsentResolutionService(), _cache,
            rowScopes: new RowScopeCompiler(
                new FixedSnapshot(new VirtualFilterSnapshot(1, [policy], [])), new StructuredFilterSqlBuilder(), rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer())));
    }

    private static Autheris.Application.Streaming.Services.StreamRlsPolicyEnforcer Enforcer(IAccessDecisionPoint pdp, EnforcementMode mode = EnforcementMode.AutherisEnforced) =>
        StreamRlsPolicyEnforcerTestFactory.Create(pdp, new InMemoryTableMetadataRepository(Table(mode)), StubColumnMaskingProvider.Null);

    private static async Task<TableAccessDecision> DecideAsync(AccessDecisionPoint pdp) => await pdp.DecideAsync(new AccessRequest(
        SecurityPrincipalContext.FromPrincipal(Principal(), clientIp: IPAddress.None), Table(EnforcementMode.AutherisEnforced), AccessOperation.Read, AccessTransport.WebSql));

    private static TableMetadata Table(EnforcementMode mode) => new()
    {
        Identifier = Orders,
        Table = new Table
        {
            SourceName = Orders.Domain, SchemaName = Orders.Schema, TableName = Orders.TableName, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, IsActive = true,
            EnforcementMode = mode
        },
        Columns = [.. new[] { "id", "client_id", "region" }.Select(static c => new TableColumn { ColumnName = c, DataType = "varchar" })]
    };

    private static Consent Grant(string? scope) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = Orders,
        GranteeType = GranteeType.User,
        GranteeSid = User,
        Effect = ConsentEffect.Allow,
        ValidFrom = DateTimeOffset.UtcNow.AddHours(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1),
        RowScope = scope is null
            ? []
            : [new GrantRowScopeEntry("client_scope", new Dictionary<string, JsonElement> { ["tag"] = JsonSerializer.SerializeToElement(scope) })]
    };

    private static ClaimsPrincipal Principal() => new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, User.Value), GroupResolutionClaims.CreateMarker(), GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)], "Test"));

    private static CdcEvent Event(string region) => new(
        "evt", Orders, CdcOperation.Insert, null, new Dictionary<string, object?> { ["id"] = "1", ["client_id"] = "7", ["region"] = region }, DateTimeOffset.UtcNow);

    private sealed class FixedSnapshot(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);
        public void Invalidate() { }
    }
}

namespace Autheris.Tests.Unit.Streaming;

using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Plugins.Auth;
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
        delivered.IsNotEnforceable.ShouldBeTrue();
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

    [Theory]
    [InlineData("row filter", "territory = 'US'", false, false)] // not a column of the catalog: the filter stays text, and queries are refused
    [InlineData("columns per row", "territory = 'US'", false, false)]
    [InlineData("no filter", "territory = 'US'", false, false)]
    [InlineData("row filter", "LOWER(region) = 'us'", false, true)] // only the source can evaluate it
    [InlineData("columns per row", "LOWER(region) = 'us'", false, true)]
    [InlineData("row filter", "region = 'US'", false, true)]
    [InlineData("columns per row", "region = 'US'", false, true)]
    [InlineData("row filter", "region = 'EU'", true, true)]
    [InlineData("columns per row", "region = 'EU'", true, true)]
    [InlineData("no filter", "region = 'EU'", true, true)]
    public async Task Filter_of_an_authorization_hook_applies_to_events_as_to_queries(string grants, string hookFilter, bool delivered, bool queryAllowed)
    {
        var filtered = Grant(scope: null);
        filtered.RowFilters = grants == "no filter" ? [] : [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = "\"EU\"" }];
        if (grants == "columns per row")
        {
            filtered.ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }, new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear }];
            var unfiltered = Grant(scope: null);
            unfiltered.ColumnRules = [new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear }];
            await _consents.CreateConsentAsync(unfiltered);
        }

        await _consents.CreateConsentAsync(filtered);

        var pdp = StreamRlsPolicyEnforcerTestFactory.DecisionPoint(
            _consents, new ConsentResolutionService(), _cache,
            authorizationHooks: Autheris.Tests.Unit.Security.NullFake.Create<IAuthPluginHost>((m, _) => m.Name switch
            {
                "get_HasAuthorizationHooks" => true,
                nameof(IAuthPluginHost.EvaluateAuthorizationHooksAsync) => new ValueTask<PluginAuthorizationResult>(
                    Task.FromResult(PluginAuthorizationResult.Restrict(additionalRowFilterSql: hookFilter))),
                _ => Autheris.Tests.Unit.Security.NullFake.UseDefault
            }));
        var decision = await DecideAsync(pdp);
        decision.IsAllowed.ShouldBeTrue(string.Join(';', decision.DeniedReasons));
        (decision.PerCellColumns is not null).ShouldBe(grants == "columns per row");

        var result = await Enforcer(pdp).EvaluateAndMaskAsync(Event("EU"), Principal());

        result.IsAllowed.ShouldBe(delivered, result.FilterReason);
        result.IsNotEnforceable.ShouldBe(!hookFilter.StartsWith("region", StringComparison.Ordinal));
        decision.RequireTypedRowPolicy().IsAllowed.ShouldBe(queryAllowed);
    }

    [Fact]
    public async Task Table_whose_row_rules_live_in_the_source_delivers_no_event()
    {
        await _consents.CreateConsentAsync(Grant(scope: null));
        var pdp = Pdp();

        (await Enforcer(pdp, EnforcementMode.AutherisEnforced).EvaluateAndMaskAsync(Event("EU"), Principal())).IsAllowed.ShouldBeTrue();
        var refused = await Enforcer(pdp, EnforcementMode.Delegated).EvaluateAndMaskAsync(Event("EU"), Principal());
        refused.IsAllowed.ShouldBeFalse();
        refused.IsNotEnforceable.ShouldBeTrue();
    }

    [Theory]
    [InlineData("same", true, "EU", "7")]
    [InlineData("revoked", false, null, null)]
    [InlineData("other rows", false, null, null)]
    [InlineData("same rows, written differently", true, "EU", "7")]
    [InlineData("column masked", true, "EU", null)]
    [InlineData("column hidden", true, "EU", null)]
    [InlineData("rows by a column that is stored masked", false, null, null)]
    public async Task A_queued_event_is_judged_by_the_policy_of_now(string change, bool delivered, string? region, string? client)
    {
        static ConsentRowFilter Filter(string column, string op, string json) => new() { ColumnName = column, Operator = op, ValueType = "string", ValueJson = json };
        static ConsentColumnRule[] Rules(ColumnAccessLevel client) => [.. new[] { ("id", ColumnAccessLevel.Clear), ("region", ColumnAccessLevel.Clear), ("client_id", client) }
            .Select(static r => new ConsentColumnRule { ColumnName = r.Item1, AccessLevel = r.Item2, Origin = ColumnRuleOrigin.Stated })];
        var maskedFirst = change.StartsWith("rows by", StringComparison.Ordinal);
        var first = Grant(scope: null);
        first.RowFilters = [Filter("region", "EQ", "\"EU\"")];
        first.ColumnRules = maskedFirst ? Rules(ColumnAccessLevel.Mask) : [];
        await _consents.CreateConsentAsync(first);
        var queued = await Enforcer(Pdp()).EvaluateAndMaskAsync(Event("EU"), Principal());
        queued.PolicyStamp.ShouldNotBeNull();

        var consentsNow = new FakeConsentRepository();
        var second = Grant(scope: null);
        second.RowFilters = change switch
        {
            "other rows" => [Filter("region", "EQ", "\"US\"")],
            "same rows, written differently" => [Filter("region", "IN", "[\"EU\"]")],
            "rows by a column that is stored masked" => [Filter("client_id", "NE", "\"7\"")],
            _ => [Filter("region", "EQ", "\"EU\"")]
        };
        second.ColumnRules = change switch
        {
            "column masked" => Rules(ColumnAccessLevel.Mask),
            "column hidden" => Rules(ColumnAccessLevel.Deny),
            _ => []
        };
        if (change != "revoked")
        {
            await consentsNow.CreateConsentAsync(change == "same" ? first : second);
        }

        var policy = await Enforcer(Pdp(consentsNow, new InMemoryConsentCacheService())).ResolveAsync(Orders, [.. queued.MaskedPayload!.Keys], Principal());
        var judged = policy.Judge(queued.PolicyStamp, queued.MaskedPayload!);

        judged.IsAllowed.ShouldBe(delivered);
        judged.IsUnavailable.ShouldBeFalse();
        ReferenceEquals(judged.MaskedPayload, queued.MaskedPayload).ShouldBe(change == "same", "an unchanged policy keeps the stored body");
        if (delivered)
        {
            judged.MaskedPayload!["region"].ShouldBe(region);
            judged.MaskedPayload.GetValueOrDefault("client_id").ShouldBe(client);
            judged.MaskedPayload.ContainsKey("client_id").ShouldBe(change != "column hidden");
        }
    }

    private static readonly MaskingRule Pseudonym = new() { RuleType = "HMAC_SHA256" };

    private static MaskingRule RuleOf(string name) => name switch
    {
        "pseudonym" => Pseudonym,
        "pseudonym of another key" => Pseudonym with { HmacKeyId = "other" },
        "last characters" => new MaskingRule { RuleType = "PARTIAL_MASK", KeepPrefix = 0, KeepSuffix = 2 },
        _ => new MaskingRule { RuleType = "REDACT", Replacement = "[HIDDEN]" }
    };

    /// <summary>The enforcer with the masks of production, for one level of the other column and one mask of the client.</summary>
    private static Autheris.Application.Streaming.Services.StreamRlsPolicyEnforcer RealMasks(string mask, ColumnAccessLevel client = ColumnAccessLevel.Mask, ColumnAccessLevel id = ColumnAccessLevel.Clear)
    {
        var table = Table(EnforcementMode.AutherisEnforced) with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["client_id"] = RuleOf(mask) }
        };
        var decision = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = id, ["region"] = ColumnAccessLevel.Clear, ["client_id"] = client
        });
        return StreamRlsPolicyEnforcerTestFactory.Create(new Autheris.Tests.Unit.Catalog.Discovery.FakeAccessDecisionPoint(_ => decision), new InMemoryTableMetadataRepository(table), new ColumnMaskingProvider());
    }

    private static async Task<StreamSecurityDecision> JudgeAsync(Autheris.Application.Streaming.Services.StreamRlsPolicyEnforcer now, StreamSecurityDecision queued, bool withStamp = true) =>
        (await now.ResolveAsync(Orders, [.. queued.MaskedPayload!.Keys], Principal())).Judge(withStamp ? queued.PolicyStamp : null, queued.MaskedPayload!);

    /// <summary>A change that does not touch the mask of a column leaves its value as the receiver knows it: a mask is not applied to its own result.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("pseudonym")]
    [InlineData("last characters")]
    [InlineData("constant")]
    public async Task A_queued_value_keeps_its_mask_when_another_column_changes(string mask)
    {
        var queued = await RealMasks(mask).EvaluateAndMaskAsync(Event("EU"), Principal());
        var now = RealMasks(mask, id: ColumnAccessLevel.Deny);

        var judged = await JudgeAsync(now, queued);

        judged.MaskedPayload!.ContainsKey("id").ShouldBeFalse();
        judged.MaskedPayload["client_id"].ShouldBe(queued.MaskedPayload!["client_id"]);
        judged.MaskedPayload["client_id"].ShouldBe((await now.EvaluateAndMaskAsync(Event("EU"), Principal())).MaskedPayload!["client_id"]);
    }

    /// <summary>A column that becomes masked gets the mask a new event gets. One that gets another mask is redacted: its clear value is not stored.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("pseudonym", ColumnAccessLevel.Clear, "pseudonym", null)]
    [InlineData("last characters", ColumnAccessLevel.Mask, "pseudonym", "[REDACTED]")]
    [InlineData("pseudonym", ColumnAccessLevel.Mask, "pseudonym of another key", "[REDACTED]")]
    [InlineData("pseudonym", ColumnAccessLevel.Mask, "constant", "[HIDDEN]")]
    public async Task A_queued_value_follows_a_narrower_mask(string maskThen, ColumnAccessLevel levelThen, string maskNow, string? expected)
    {
        var queued = await RealMasks(maskThen, levelThen).EvaluateAndMaskAsync(Event("EU"), Principal());
        var now = RealMasks(maskNow);

        var judged = await JudgeAsync(now, queued);

        judged.IsAllowed.ShouldBeTrue();
        judged.MaskedPayload!["client_id"].ShouldBe(expected ?? (await now.EvaluateAndMaskAsync(Event("EU"), Principal())).MaskedPayload!["client_id"]);
    }

    /// <summary>A stored event without a stamp: a value is delivered only when the mask of now leaves it or it has the form of the pseudonym.</summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("pseudonym", ColumnAccessLevel.Mask, "pseudonym", true)]
    [InlineData("constant", ColumnAccessLevel.Mask, "constant", true)]
    [InlineData("pseudonym", ColumnAccessLevel.Clear, "constant", true)]
    [InlineData("pseudonym", ColumnAccessLevel.Clear, "pseudonym", false)]
    [InlineData("last characters", ColumnAccessLevel.Mask, "pseudonym", false)]
    public async Task A_queued_event_without_a_stamp_is_delivered_only_with_values_that_are_masked(string maskThen, ColumnAccessLevel levelThen, string maskNow, bool delivered)
    {
        var queued = await RealMasks(maskThen, levelThen).EvaluateAndMaskAsync(Event("EU"), Principal());
        var now = RealMasks(maskNow);

        var judged = await JudgeAsync(now, queued, withStamp: false);

        judged.IsAllowed.ShouldBe(delivered);
        judged.IsMaskUnknown.ShouldBe(!delivered);
        if (delivered)
        {
            judged.MaskedPayload!["client_id"].ShouldBe((await now.EvaluateAndMaskAsync(Event("EU"), Principal())).MaskedPayload!["client_id"]);
        }
    }

    private AccessDecisionPoint Pdp(FakeConsentRepository? consents = null, InMemoryConsentCacheService? cache = null)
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
            consents ?? _consents, new ConsentResolutionService(), cache ?? _cache,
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

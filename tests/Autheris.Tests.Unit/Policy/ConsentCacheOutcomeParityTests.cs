namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance;
using MemoryPack;
using Shouldly;
using Xunit;

/// <summary>A decision served from the serialized (L2) consent cache leads to the same outcome as a freshly evaluated one.</summary>
[Trait("Category", "Security")]
public sealed class ConsentCacheOutcomeParityTests
{
    private static readonly TableIdentifier TableId = new("sales", "dbo", "orders");
    private static readonly Sid CallerSid = new("S-1-5-21-CALLER-1");
    private static readonly string[] Columns = ["id", "amount", "email"];

    private sealed class RoundTripCache : IConsentCacheService
    {
        private readonly Dictionary<string, byte[]> _entries = new();
        public int Hits { get; private set; }

        public Task<TableAccessDecision?> GetCachedDecisionAsync(Sid userSid, TableIdentifier table, string? contextHash = null, CancellationToken ct = default)
        {
            if (!_entries.TryGetValue(userSid.Value + table + contextHash, out var bytes))
            {
                return Task.FromResult<TableAccessDecision?>(null);
            }

            var decision = MemoryPackSerializer.Deserialize<CachedConsentEnvelope>(bytes)!.ToDecision(RestrictedScopePolicy.Default.Fingerprint);
            if (decision is not null)
            {
                Hits++;
            }

            return Task.FromResult(decision);
        }

        public Task<IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>> GetCachedDecisionsAsync(Sid userSid, IReadOnlyList<TableIdentifier> tables, string? contextHash = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task SetCachedDecisionAsync(Sid userSid, TableIdentifier table, TableAccessDecision decision, TimeSpan ttl, string? contextHash = null, CancellationToken ct = default)
        {
            _entries[userSid.Value + table + contextHash] = MemoryPackSerializer.Serialize(CachedConsentEnvelope.FromDecision(decision, 1));
            return Task.CompletedTask;
        }

        public Task ClearL1CacheAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private static TableMetadata Metadata() => new()
    {
        Identifier = TableId,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders", IsActive = true },
        Columns = [.. Columns.Select(static c => new TableColumn { ColumnName = c, DataType = "varchar" })]
    };

    private static EffectiveProtection Protection(ProtectionClass tableClass) =>
        new(
            Container: new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            OwnerGroupSid: null,
            TableClass: tableClass,
            DeclaredTableClass: tableClass,
            TableMaskCategory: null,
            Columns: new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            Visibility: CatalogVisibilityMode.Open);

    private static Consent MakeConsent(ConsentEffect effect, ConsentGrantSource source = ConsentGrantSource.ConsentRequest, params (string Column, ColumnAccessLevel Level)[] rules)
    {
        var now = DateTimeOffset.UtcNow;
        return new Consent
        {
            Id = Guid.NewGuid(),
            GranteeType = GranteeType.User,
            GranteeSid = CallerSid,
            TableIdentifier = TableId,
            Effect = effect,
            GrantSource = source,
            ColumnSetMode = ColumnSetMode.Explicit,
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(30),
            RowFilters = [],
            ColumnRules = [.. rules.Select(static r => new ConsentColumnRule { ColumnName = r.Column, AccessLevel = r.Level })]
        };
    }

    private static TableAccessPolicy CreatePolicy(IConsentCacheService cache, ProtectionClass tableClass, params Consent[] consents)
    {
        var repository = new FakeConsentRepository();
        foreach (var consent in consents)
        {
            repository.CreateConsentAsync(consent).GetAwaiter().GetResult();
        }

        return new TableAccessPolicy(
            repository,
            new ConsentResolutionService(),
            cache,
            new GatewayOptions(),
            NullMandatoryRowFilterResolver.Instance,
            protectionProvider: new StubProtectionSnapshotProvider(_ => Protection(tableClass)),
            accessPolicySettings: new StubAccessPolicySettingsProvider(AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions())));
    }

    private static TableAccessQuery Query() => new(CallerSid, new HashSet<Sid>(), new HashSet<string>(), Metadata());

    public static TheoryData<string, ProtectionClass> Scenarios()
    {
        var data = new TheoryData<string, ProtectionClass>();
        foreach (var tableClass in new[] { ProtectionClass.Public, ProtectionClass.Internal, ProtectionClass.Confidential })
        {
            foreach (var name in new[] { "table-deny", "column-deny-plus-allow", "column-mask-plus-allow", "owner-grant", "no-grant", "column-deny-only", "column-mask-only" })
            {
                data.Add(name, tableClass);
            }
        }

        return data;
    }

    private static Consent[] ConsentsFor(string scenario) => scenario switch
    {
        "table-deny" => [MakeConsent(ConsentEffect.Deny)],
        "column-deny-plus-allow" =>
        [
            MakeConsent(ConsentEffect.Deny, rules: [("email", ColumnAccessLevel.Deny)]),
            MakeConsent(ConsentEffect.Allow)
        ],
        "column-mask-plus-allow" =>
        [
            MakeConsent(ConsentEffect.Deny, rules: [("email", ColumnAccessLevel.Mask)]),
            MakeConsent(ConsentEffect.Allow)
        ],
        "owner-grant" => [MakeConsent(ConsentEffect.Allow, ConsentGrantSource.Owner)],
        "no-grant" => [],
        "column-deny-only" => [MakeConsent(ConsentEffect.Deny, rules: [("email", ColumnAccessLevel.Deny)])],
        "column-mask-only" => [MakeConsent(ConsentEffect.Deny, rules: [("amount", ColumnAccessLevel.Mask)])],
        _ => throw new ArgumentOutOfRangeException(nameof(scenario))
    };

    [Theory]
    [MemberData(nameof(Scenarios))]
    public async Task Cached_and_fresh_decisions_lead_to_the_same_outcome(string scenario, ProtectionClass tableClass)
    {
        var consents = ConsentsFor(scenario);
        var fresh = await CreatePolicy(NullConsentCacheService.Instance, tableClass, consents).DecideAsync(Query(), CancellationToken.None);

        var cache = new RoundTripCache();
        var cachedPolicy = CreatePolicy(cache, tableClass, consents);
        var first = await cachedPolicy.DecideAsync(Query(), CancellationToken.None);
        var cached = await cachedPolicy.DecideAsync(Query(), CancellationToken.None);

        cache.Hits.ShouldBe(1, "the second decision must be served from the serialized entry");
        AssertSameOutcome(fresh, first);
        AssertSameOutcome(fresh, cached);
    }

    private static void AssertSameOutcome(TableAccessDecision expected, TableAccessDecision actual)
    {
        actual.IsAllowed.ShouldBe(expected.IsAllowed);
        actual.DenialKind.ShouldBe(expected.DenialKind);
        actual.HasUnconstrainedColumnAllow.ShouldBe(expected.HasUnconstrainedColumnAllow);
        actual.CombinedRowFilterSql.ShouldBe(expected.CombinedRowFilterSql);
        actual.CatalogEpoch.ShouldBe(expected.CatalogEpoch);
        actual.Grants.ShouldBe(expected.Grants);
        actual.Reasons.ShouldBe(expected.Reasons);
        actual.DeniedReasons.ShouldBe(expected.DeniedReasons);
        actual.ExplicitRestrictions.DeniedColumns.OrderBy(static c => c).ShouldBe(expected.ExplicitRestrictions.DeniedColumns.OrderBy(static c => c));
        actual.ExplicitRestrictions.MaskedColumns.OrderBy(static c => c).ShouldBe(expected.ExplicitRestrictions.MaskedColumns.OrderBy(static c => c));
        actual.ExplicitRestrictions.DenyNotEvaluable.ShouldBe(expected.ExplicitRestrictions.DenyNotEvaluable);
        foreach (var column in Columns)
        {
            actual.GetColumnAccess(column).ShouldBe(expected.GetColumnAccess(column), $"column {column}");
        }
    }

    private static TableAccessDecision SampleDecision(bool allowed, TableAccessDenialKind kind) =>
        new(TableId, allowed, new Dictionary<string, ColumnAccessLevel>(), null, allowed ? [] : ["denied"])
        {
            DenialKind = kind,
            ExplicitRestrictions = ExplicitRestrictions.Create(["email"], ["amount"], [])
        };

    [Fact]
    public void Entry_without_restriction_fields_is_a_miss()
    {
        var env = CachedConsentEnvelope.FromDecision(SampleDecision(false, TableAccessDenialKind.ConsentDeny), 1);
        env.ToDecision(RestrictedScopePolicy.Default.Fingerprint).ShouldNotBeNull();

        env.RestrictionLayout = CachedConsentEnvelope.CurrentRestrictionLayout - 1;
        env.ToDecision(RestrictedScopePolicy.Default.Fingerprint).ShouldBeNull();
    }

    [Theory]
    [InlineData("kind")]
    [InlineData("reasons")]
    [InlineData("grants")]
    [InlineData("restrictions")]
    [InlineData("restrictions-incomplete")]
    public void Undecodable_value_is_a_miss(string broken)
    {
        var env = CachedConsentEnvelope.FromDecision(SampleDecision(false, TableAccessDenialKind.ConsentDeny), 1);
        switch (broken)
        {
            case "kind": env.DenialKind = 99; break;
            case "reasons": env.ReasonsJson = "{not json"; break;
            case "grants": env.GrantsJson = null; break;
            case "restrictions": env.ExplicitRestrictionsJson = "[]"; break;
            default: env.ExplicitRestrictionsJson = "{}"; break;
        }

        env.ToDecision(RestrictedScopePolicy.Default.Fingerprint).ShouldBeNull();
    }

    [Fact]
    public void Round_trip_keeps_kind_reasons_grants_and_restrictions()
    {
        var grant = new DecisionGrantRef("g-1", GrantSourceKind.Owner, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var reason = new DecisionReason(DecisionStep.ExplicitDeny, "COLUMN_DENY", "Consent", "c-1", "email");
        var source = SampleDecision(false, TableAccessDenialKind.ConsentMissing) with { Grants = [grant], Reasons = [reason], PolicyEpoch = 7, CatalogEpoch = 11 };

        var bytes = MemoryPackSerializer.Serialize(CachedConsentEnvelope.FromDecision(source, 1));
        var decision = MemoryPackSerializer.Deserialize<CachedConsentEnvelope>(bytes)!.ToDecision(RestrictedScopePolicy.Default.Fingerprint)!;

        decision.DenialKind.ShouldBe(TableAccessDenialKind.ConsentMissing);
        decision.Grants.ShouldBe([grant]);
        decision.Reasons.ShouldBe([reason]);
        decision.PolicyEpoch.ShouldBe(7);
        decision.CatalogEpoch.ShouldBe(11);
        decision.ExplicitRestrictions.DeniedColumns.ShouldBe(["email"]);
        decision.ExplicitRestrictions.MaskedColumns.ShouldBe(["amount"]);
    }

    [Theory]
    [InlineData(ProtectionClass.Public)]
    [InlineData(ProtectionClass.Internal)]
    public async Task Denied_decision_without_kind_is_not_turned_into_an_allow_on_a_baseline_table(ProtectionClass tableClass)
    {
        var untyped = new FixedResolutionCache(SampleDecision(false, TableAccessDenialKind.None));
        var decision = await CreatePolicy(untyped, tableClass).DecideAsync(Query(), CancellationToken.None);
        decision.IsAllowed.ShouldBeFalse();
    }

    [Fact]
    public async Task Deny_that_cannot_be_evaluated_stays_denied_on_a_baseline_table()
    {
        var unevaluable = SampleDecision(false, TableAccessDenialKind.Policy) with
        {
            ExplicitRestrictions = ExplicitRestrictions.Create([], [], [], denyNotEvaluable: true)
        };
        var decision = await CreatePolicy(new FixedResolutionCache(unevaluable), ProtectionClass.Public).DecideAsync(Query(), CancellationToken.None);
        decision.IsAllowed.ShouldBeFalse();
    }

    private sealed class FixedResolutionCache(TableAccessDecision decision) : IConsentCacheService
    {
        public Task<TableAccessDecision?> GetCachedDecisionAsync(Sid userSid, TableIdentifier table, string? contextHash = null, CancellationToken ct = default) =>
            Task.FromResult<TableAccessDecision?>(decision);

        public Task<IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>> GetCachedDecisionsAsync(Sid userSid, IReadOnlyList<TableIdentifier> tables, string? contextHash = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task SetCachedDecisionAsync(Sid userSid, TableIdentifier table, TableAccessDecision decision, TimeSpan ttl, string? contextHash = null, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task ClearL1CacheAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StubProtectionSnapshotProvider(Func<TableIdentifier, EffectiveProtection> factory) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default)
            => ValueTask.FromResult(factory(table));
    }

    private sealed class StubAccessPolicySettingsProvider(AccessPolicy policy) : IAccessPolicySettingsProvider
    {
        public Task<AccessPolicy> GetEffectiveAsync(CancellationToken ct = default) => Task.FromResult(policy);
        public Task<AccessPolicyUpdateResult> UpdateAsync(AccessPolicyUpdate update, int expectedVersion, Sid actor, bool dryRun = false, CancellationToken ct = default) => throw new NotImplementedException();
    }
}

namespace Autheris.Tests.Unit.Policy.Pdp;

using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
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
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// Issue #2042: a stored <c>Clear</c> that was only recorded while the column was unprotected gives way to a mask override or a classification
/// that is added later; a deliberate release (a released rule, an unmask grant, an unmasked profile) keeps the column in clear.
/// </summary>
[Trait("Category", "Security")]
public sealed class SnapshotClearDecisionTests
{
    private static readonly Sid User = new("S-1-5-21-2042-1");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    public static TheoryData<ColumnRuleOrigin?> NotReleased => [null, ColumnRuleOrigin.Snapshot, ColumnRuleOrigin.Stated];

    [Theory]
    [MemberData(nameof(NotReleased))]
    public async Task A_mask_override_added_after_the_approval_masks_a_recorded_clear_column(ColumnRuleOrigin? origin)
    {
        var f = new Fixture();
        f.Add(Grant(Rule("salary", origin), Rule("region", origin)));
        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);

        f.AddOverride("salary");
        var decision = await f.DecideAsync();

        decision.GetEffectiveColumnAccess("salary", f.Table).ShouldBe(ColumnAccessLevel.Mask);
        decision.ColumnAccess["salary"].ShouldBe(ColumnAccessLevel.Mask, "consumers of the raw level see the same");
        decision.ColumnMasks!.HasMask("salary").ShouldBeTrue();
        decision.Reasons.ShouldContain(r => r.Code == TableAccessDecision.SnapshotClearMaskedCode && r.Column == "salary");
        decision.GetEffectiveColumnAccess("region", f.Table).ShouldBe(ColumnAccessLevel.Clear);
        decision.Reasons.ShouldNotContain(r => r.Code == TableAccessDecision.SnapshotClearMaskedCode && r.Column == "region");
    }

    [Fact]
    public async Task A_released_column_stays_clear_under_a_later_and_under_a_stricter_mask_override()
    {
        var f = new Fixture();
        f.Add(Grant(Rule("salary", ColumnRuleOrigin.Release)));

        f.AddOverride("salary", MaskFunction.TypeSafeRedact);
        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);
        f.AddOverride("salary", MaskFunction.Nullify);
        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task A_grant_without_column_rules_is_masked_like_a_recorded_clear_column()
    {
        var f = new Fixture();
        f.Add(Grant());
        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Mask);
        (await f.LevelAsync("region")).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Theory]
    [InlineData(ColumnRuleOrigin.Snapshot, ColumnAccessLevel.Mask)]
    [InlineData(ColumnRuleOrigin.Release, ColumnAccessLevel.Clear)]
    public async Task A_pattern_grant_follows_the_same_rule(ColumnRuleOrigin origin, ColumnAccessLevel expected)
    {
        var f = new Fixture();
        f.Add(new Consent
        {
            ObjectPattern = "prod.dbo.*",
            DataSource = "prod",
            WorkflowMode = ConsentWorkflowMode.External,
            GranteeSid = User,
            ValidFrom = Now.AddDays(-1),
            ValidTo = Now.AddDays(30),
            ColumnRules = [Rule("salary", origin)]
        });
        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldBe(expected);
    }

    [Theory]
    [InlineData(ColumnRuleOrigin.Snapshot, ColumnAccessLevel.Mask)]
    [InlineData(ColumnRuleOrigin.Release, ColumnAccessLevel.Clear)]
    public async Task A_grant_of_an_access_profile_follows_the_same_rule(ColumnRuleOrigin origin, ColumnAccessLevel expected)
    {
        var f = new Fixture();
        f.Add(Grant(ConsentGrantSource.AccessProfile, [], Rule("salary", origin)));
        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldBe(expected);
    }

    /// <summary>A classified column is clear only under an unmask grant, whatever the rule says; removing the classification restores the rule.</summary>
    [Fact]
    public async Task A_classification_that_is_added_removed_and_added_again_masks_each_time_and_leaves_the_origin()
    {
        var f = new Fixture();
        var grant = Grant(Rule("salary", ColumnRuleOrigin.Snapshot));
        f.Add(grant);

        for (var round = 0; round < 2; round++)
        {
            f.Classify("salary");
            (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Mask);
            f.Store.Store.ColumnClassifications.Clear();
            (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);
        }

        grant.ColumnRules.Single().Origin.ShouldBe(ColumnRuleOrigin.Snapshot);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_unmask_grant_releases_a_recorded_clear_column(bool classified)
    {
        var f = new Fixture { Unmasked = ["salary"] };
        f.Add(Grant(Rule("salary", ColumnRuleOrigin.Snapshot), Rule("region", ColumnRuleOrigin.Snapshot)));
        foreach (var column in new[] { "salary", "region" })
        {
            if (classified)
            {
                f.Classify(column);
            }
            else
            {
                f.AddOverride(column);
            }
        }

        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);
        (await f.LevelAsync("region")).ShouldBe(ColumnAccessLevel.Mask, "the unmask grant does not cover it");
    }

    public static TheoryData<string, Consent[]> GrantShapes => new()
    {
        { "no column rules", [Grant()] },
        { "no column rules, row filter", [Grant(ConsentGrantSource.ConsentRequest, [Region("EU")])] },
        { "no column rules, row scope", [Scoped(Grant())] },
        { "recorded, row scope", [Scoped(Grant(Rule("salary", ColumnRuleOrigin.Snapshot), Rule("region", ColumnRuleOrigin.Snapshot)))] },
        { "two signatures", [Grant(ConsentGrantSource.ConsentRequest, [Region("EU")]), Grant(ConsentGrantSource.ConsentRequest, [Region("US")], Rule("salary", null), Rule("region", null))] },
        { "baseline only", [] }
    };

    /// <summary>An unmask grant lifts a column that only a mask override protects, whatever the data grant looks like, and no other column.</summary>
    [Theory]
    [MemberData(nameof(GrantShapes))]
    public async Task An_unmask_grant_releases_a_column_that_only_an_override_masks_under_every_grant_shape(string shape, Consent[] grants)
    {
        foreach (var unmasked in new[] { false, true })
        {
            var f = new Fixture { Unmasked = unmasked ? ["salary"] : [], TableClass = grants.Length == 0 ? ProtectionClass.Public : ProtectionClass.Confidential };
            foreach (var grant in grants)
            {
                f.Add(grant);
            }

            f.AddOverride("salary");
            f.AddOverride("region");

            var decision = await f.DecideAsync();

            decision.IsAllowed.ShouldBeTrue(shape + string.Join(' ', decision.DeniedReasons));
            decision.GetEffectiveColumnAccess("salary", f.Table).ShouldBe(unmasked ? ColumnAccessLevel.Clear : ColumnAccessLevel.Mask, shape);
            decision.GetEffectiveColumnAccess("region", f.Table).ShouldBe(ColumnAccessLevel.Mask, shape);
            (decision.PerCellColumns?.Signatures.All(s => s.ColumnAccess["region"] == ColumnAccessLevel.Mask) ?? true).ShouldBeTrue(shape);
        }
    }

    [Theory]
    [InlineData("masked by a consent")]
    [InlineData("credentials")]
    public async Task An_unmask_grant_never_lifts_another_restriction_of_the_column(string restriction)
    {
        var f = new Fixture { Unmasked = ["salary"], SalaryCategory = restriction == "credentials" ? ClassificationScopes.CredentialsCode : null };
        f.Add(Grant());
        if (restriction == "masked by a consent")
        {
            f.Add(new Consent
            {
                TableIdentifier = f.Table.Identifier,
                Effect = ConsentEffect.Deny,
                GranteeSid = User,
                ValidFrom = Now.AddDays(-1),
                ValidTo = Now.AddDays(30),
                ColumnRules = [new ConsentColumnRule { ColumnName = "salary", AccessLevel = ColumnAccessLevel.Mask }]
            });
        }

        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldNotBe(ColumnAccessLevel.Clear, restriction);
    }

    [Fact]
    public async Task One_releasing_grant_is_enough_among_grants_for_all_rows()
    {
        var f = new Fixture();
        f.Add(Grant(Rule("salary", ColumnRuleOrigin.Snapshot)));
        f.Add(Grant(Rule("salary", ColumnRuleOrigin.Release)));
        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task A_release_for_some_rows_never_clears_the_column_for_the_rows_of_another_grant()
    {
        var f = new Fixture();
        f.Add(Grant(ConsentGrantSource.ConsentRequest, [Region("EU")], Rule("salary", ColumnRuleOrigin.Snapshot), Rule("region", ColumnRuleOrigin.Snapshot)));
        f.Add(Grant(ConsentGrantSource.ConsentRequest, [Region("US")], Rule("salary", ColumnRuleOrigin.Release), Rule("region", ColumnRuleOrigin.Snapshot)));
        f.AddOverride("salary");

        var decision = await f.DecideAsync();

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("salary").ShouldBe(ColumnAccessLevel.RowDependent);
        var policy = decision.PerCellColumns.ShouldBeOfType<PerCellColumnPolicy>();
        policy.Signatures.Select(s => s.ColumnAccess["salary"]).ShouldBe([ColumnAccessLevel.Mask, ColumnAccessLevel.Clear], ignoreOrder: true);
    }

    [Fact]
    public async Task A_scope_rule_and_a_snapshot_on_one_column_do_not_release_it()
    {
        var f = new Fixture();
        f.Add(Grant(Rule("salary", ColumnRuleOrigin.Snapshot), Rule("salary", ColumnRuleOrigin.Release)));
        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Mask);
    }

    [Theory]
    [InlineData(ColumnRuleOrigin.Snapshot, ColumnAccessLevel.Mask)]
    [InlineData(ColumnRuleOrigin.Release, ColumnAccessLevel.Clear)]
    public async Task A_write_decision_reads_the_column_at_the_same_level(ColumnRuleOrigin origin, ColumnAccessLevel expected)
    {
        var f = new Fixture();
        f.Add(new Consent
        {
            TableIdentifier = f.Table.Identifier,
            GranteeSid = User,
            ValidFrom = Now.AddDays(-1),
            ValidTo = Now.AddDays(30),
            ColumnRules = [Rule("salary", origin), Rule("region", origin)],
            WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["region"], WriteRowScope.AllRows, null, null)]
        });
        f.AddOverride("salary");

        var decision = await f.DecideAsync(AccessOperation.Update);

        decision.IsAllowed.ShouldBeTrue(string.Join(' ', decision.DeniedReasons));
        decision.ColumnAccess["salary"].ShouldBe(expected);
    }

    /// <summary>An effective unmasked profile reads a recorded column in clear, so a write may address it as well.</summary>
    [Theory]
    [InlineData(MaskingPolicyMode.Unmasked, ProtectionClass.Confidential, ColumnAccessLevel.Clear)]
    [InlineData(MaskingPolicyMode.Unmasked, ProtectionClass.Secret, ColumnAccessLevel.Mask)]
    [InlineData(MaskingPolicyMode.Default, ProtectionClass.Confidential, ColumnAccessLevel.Mask)]
    public async Task A_profile_releases_a_recorded_column_for_a_read_and_for_a_write_alike(MaskingPolicyMode mode, ProtectionClass tableClass, ColumnAccessLevel expected)
    {
        foreach (var scope in new[] { WriteRowScope.OwnRows, WriteRowScope.AllRows })
        {
            var f = new Fixture { TableClass = tableClass, Profile = mode };
            var grant = Grant(Rule("salary", ColumnRuleOrigin.Snapshot), Rule("region", ColumnRuleOrigin.Snapshot));
            grant.WriteRules = [new WriteRule(Guid.NewGuid(), WriteOperation.Update, ["region"], scope, null, null)];
            f.Add(grant);
            f.AddOverride("salary");

            (await f.LevelAsync("salary")).ShouldBe(expected);
            var write = await f.DecideAsync(AccessOperation.Update);

            write.IsAllowed.ShouldBeTrue(string.Join(' ', write.DeniedReasons));
            write.GetEffectiveColumnAccess("salary", f.Table).ShouldBe(expected, scope.ToString());
        }
    }

    /// <summary>The cached decision keeps which columns are unreleased, so a mask that is added later applies to a cache hit as well.</summary>
    [Fact]
    public async Task A_cached_decision_is_masked_as_soon_as_the_override_exists()
    {
        var f = new Fixture { Cache = new InMemoryConsentCacheService() };
        f.Add(Grant(Rule("salary", ColumnRuleOrigin.Snapshot)));
        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Clear);
        f.Cache.Count.ShouldBe(1);

        f.AddOverride("salary");

        (await f.LevelAsync("salary")).ShouldBe(ColumnAccessLevel.Mask);
        f.Cache.Count.ShouldBe(1);
    }

    [Fact]
    public void The_shared_cache_entry_keeps_the_unreleased_columns_and_an_entry_of_the_previous_layout_is_a_miss()
    {
        var decision = TableAccessDecision.Allowed(new TableIdentifier("prod", "dbo", "t"), new Dictionary<string, ColumnAccessLevel> { ["salary"] = ColumnAccessLevel.Clear })
            with { UnreleasedClearColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "salary" } };
        var fingerprint = RestrictedScopePolicy.Default.Fingerprint;
        var entry = MemoryPack.MemoryPackSerializer.Deserialize<CachedConsentEnvelope>(
            MemoryPack.MemoryPackSerializer.Serialize(CachedConsentEnvelope.FromDecision(decision, epoch: 1)))!;

        entry.ToDecision(fingerprint)!.HasExplicitClear("SALARY").ShouldBeFalse();

        entry.RestrictionLayout = 3;
        entry.ToDecision(fingerprint).ShouldBeNull();
    }

    [Theory]
    [InlineData(ColumnRuleOrigin.Snapshot)]
    [InlineData(ColumnRuleOrigin.Release)]
    public async Task Rows_that_are_masked_in_the_gateway_and_raw_exports_follow_the_decision(ColumnRuleOrigin origin)
    {
        var f = new Fixture();
        f.Add(Grant(Rule("id", origin), Rule("salary", origin), Rule("region", origin)));
        f.AddOverride("salary");
        var decision = await f.DecideAsync();

        var row = InMemoryDecisionApplier.ApplyColumnPolicy(
            new Dictionary<string, object?> { ["salary"] = "90210", ["region"] = "EU" }, decision, f.Table, maskingProvider: null);

        row["region"].ShouldBe("EU");
        (row["salary"] as string == "90210").ShouldBe(origin == ColumnRuleOrigin.Release);
        decision.GetEffectiveColumnAccess("salary", f.Table).ShouldBe(origin == ColumnRuleOrigin.Release ? ColumnAccessLevel.Clear : ColumnAccessLevel.Mask);
    }

    private static ConsentColumnRule Rule(string column, ColumnRuleOrigin? origin) =>
        new() { ColumnName = column, AccessLevel = ColumnAccessLevel.Clear, Origin = origin };

    private static ConsentRowFilter Region(string value) =>
        new() { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = $"\"{value}\"" };

    private static Consent Scoped(Consent consent)
    {
        consent.RowScope = [new GrantRowScopeEntry("region_acl", new Dictionary<string, System.Text.Json.JsonElement>())];
        return consent;
    }

    private static Consent Grant(params ConsentColumnRule[] rules) => Grant(ConsentGrantSource.ConsentRequest, [], rules);

    private static Consent Grant(ConsentGrantSource source, IReadOnlyList<ConsentRowFilter> filters, params ConsentColumnRule[] rules) => new()
    {
        TableIdentifier = new TableIdentifier("prod", "dbo", "staff"),
        GrantSource = source,
        GranteeSid = User,
        ValidFrom = Now.AddDays(-1),
        ValidTo = Now.AddDays(30),
        ColumnRules = rules,
        RowFilters = filters
    };

    private sealed class Fixture
    {
        private readonly FakeConsentRepository _consents = new();
        private AccessDecisionPoint? _pdp;

        public CountingClassificationRepository Store { get; } = new();
        public InMemoryConsentCacheService? Cache { get; init; }
        public string[] Unmasked { get; init; } = [];
        public ProtectionClass? TableClass { get; init; }
        public string? SalaryCategory { get; init; }
        public MaskingPolicyMode? Profile { get; init; }

        public TableMetadata Table { get; } = new()
        {
            Identifier = new TableIdentifier("prod", "dbo", "staff"),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "prod", SchemaName = "dbo", TableName = "staff", SourceType = "PostgreSQL", IsActive = true },
            Columns = new[] { "id", "region", "salary" }.Select(n => new TableColumn { Id = Guid.NewGuid(), ColumnName = n, DataType = "TEXT" }).ToList()
        };

        public void Add(Consent consent) => _consents.CreateConsentAsync(consent).GetAwaiter().GetResult();

        public void AddOverride(string column, MaskFunction function = MaskFunction.Nullify)
        {
            Store.Store.ColumnMaskOverrides.RemoveAll(o => o.TableColumnId == ColumnId(column));
            Store.Store.ColumnMaskOverrides.Add(new ColumnMaskOverride
            {
                Scope = ClassificationScopes.Local, TableColumnId = ColumnId(column), Code = null, MaskFunction = function
            });
        }

        public void Classify(string column) => Store.Store.ColumnClassifications.Add(new ColumnClassification
        {
            Scope = ClassificationScopes.Local, TableColumnId = ColumnId(column), Code = ClassificationScopes.PiiCode, Source = "test", AssignedBy = "test", AssignedAt = Now
        });

        public ValueTask<TableAccessDecision> DecideAsync(AccessOperation operation = AccessOperation.Read) =>
            (_pdp ??= Create()).DecideAsync(new AccessRequest(
                new SecurityPrincipalContext
                {
                    IsAuthenticated = true,
                    AuthenticationScheme = "Test",
                    UserSid = User,
                    GroupResolutionStatus = GroupResolutionStatus.Complete,
                    GroupSids = new HashSet<Sid>(),
                    Roles = new HashSet<string>(),
                    Claims = []
                },
                Table, operation, AccessTransport.WebSql,
                Write: operation == AccessOperation.Read ? null : new WriteGrantQuery(WrittenColumns: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "region" })));

        public async Task<ColumnAccessLevel> LevelAsync(string column) => (await DecideAsync()).GetEffectiveColumnAccess(column, Table);

        private string ColumnId(string column) => Table.GetColumn(column)!.Id.ToString();

        private AccessDecisionPoint Create()
        {
            var time = new Autheris.Tests.Unit.Governance.Classification.AdjustableClassificationTimeProvider(Now);
            var options = Options.Create(new GatewayOptions { DataMasking = new DataMaskingOptions() });
            var masking = new SqlDataMaskingProvider(options, timeProvider: time);
            var rows = new RowPolicyFactory(new PolicyPredicateRenderer());
            var resolver = new ClassificationAccessResolver(masking, Store, time);
            var regions = new VirtualFilter
            {
                Name = "region_acl",
                Source = "prod",
                EvaluationMode = RowPolicyEvaluationMode.Live,
                KeyColumns = ["acl.region"],
                Structured = new StructuredFilterDefinition { From = new TableIdentifier("prod", "dbo", "acl"), FromAlias = "acl" }
            };
            return new AccessDecisionPoint(
                options,
                resolutionService: new ConsentResolutionService(timeProvider: time),
                consentRepository: _consents,
                cacheService: Cache,
                mandatoryFilters: NullMandatoryRowFilterResolver.Instance,
                policyDependencyIndex: NoRowPolicyDependencyIndex.Instance,
                accessProfileCache: Profile is { } mode
                    ? new StubAccessProfileCache { Profiles = [new AccessProfile { ProfileId = "p", Name = "p", MaskingMode = mode, TargetTables = ["*.*"] }] }
                    : null,
                typedPolicies: new TypedPolicySources(rows, new ColumnMaskPolicyFactory(masking), ClassificationResolver: resolver),
                timeProvider: time,
                rowScopeCompiler: new RowScopeCompiler(
                    new FixedSnapshot(new VirtualFilterSnapshot(1, [regions], [])), new StructuredFilterSqlBuilder(), rowPolicyFactory: rows, classificationResolver: resolver, timeProvider: time),
                protectionProvider: TableClass is null && SalaryCategory is null ? null : new FixedProtection(TableClass ?? ProtectionClass.Confidential, SalaryCategory),
                unmaskResolver: new FixedUnmask(Unmasked));
        }
    }

    private sealed class FixedUnmask(string[] columns) : IUnmaskGrantResolver
    {
        public ValueTask<UnmaskCoverage> ResolveAsync(IReadOnlySet<Sid> userSids, IReadOnlySet<Sid> groupSids, bool groupsComplete, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new UnmaskCoverage(wholeTable: false, columns.ToHashSet(StringComparer.OrdinalIgnoreCase)));
    }

    private sealed class FixedSnapshot(VirtualFilterSnapshot snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(snapshot);

        public void Invalidate()
        {
        }
    }

    private sealed class FixedProtection(ProtectionClass tableClass, string? salaryCategory) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) => ValueTask.FromResult(new EffectiveProtection(
            Container: new ContainerRef(ContainerKind.Domain, Guid.Empty),
            OwnerGroupSid: null,
            TableClass: tableClass,
            DeclaredTableClass: tableClass,
            TableMaskCategory: null,
            Columns: new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase) { ["salary"] = new(tableClass, salaryCategory) },
            Visibility: CatalogVisibilityMode.Open));
    }
}

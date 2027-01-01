namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Persistence;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// A column a sync registered stays masked until somebody decides about it: whatever grant, unmask grant or profile the reader holds, the
/// decision point answers Mask; the owner of the data reads as always.
/// </summary>
[Trait("Category", "Security")]
public sealed class UndecidedColumnPolicyTests
{
    private const string Reader = "S-1-READER";
    private static readonly TableIdentifier Orders = new("demo", "main", "orders");

    public static TheoryData<string> Readers => new()
    {
        "grant_without_rules", "pattern_grant", "clear_rule", "release_rule", "several_row_scoped_grants", "profile_unmasked", "public_class", "public_classification"
    };

    [Theory]
    [MemberData(nameof(Readers))]
    public async Task Undecided_column_is_masked_for_every_reader_and_an_ordinary_mask_follows_the_usual_rules(string reader)
    {
        var undecided = await DecideAsync(reader, MaskingRule.ForUndecidedColumn());

        undecided.IsAllowed.ShouldBeTrue(string.Join("; ", undecided.DeniedReasons));
        undecided.GetEffectiveColumnAccess("note", Table(MaskingRule.ForUndecidedColumn(), reader)).ShouldBe(ColumnAccessLevel.Mask);
        undecided.GetColumnAccess("note").ShouldNotBe(ColumnAccessLevel.Clear);
        undecided.PerCellColumns?.Signatures.ShouldAllBe(s => s.ColumnAccess.GetValueOrDefault("note", ColumnAccessLevel.Deny) != ColumnAccessLevel.Clear);
        undecided.ColumnMasks.ShouldNotBeNull().HasMask("note").ShouldBeTrue();
        undecided.GetEffectiveColumnAccess("id", Table(MaskingRule.ForUndecidedColumn(), reader)).ShouldBe(ColumnAccessLevel.Clear);

        if (reader == "pattern_grant")
        {
            return; // a pattern grant gives a protected column masked only, whoever unmasks it
        }

        // The unmask grant over the whole table is what every one of these readers holds: once the mask is an ordinary one, it lifts it.
        var decided = MaskingRule.ForUndecidedColumn() with { AwaitingDecision = false };
        (await DecideAsync(reader, decided)).GetEffectiveColumnAccess("note", Table(decided, reader)).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task Owner_grant_reads_an_undecided_column_as_always()
    {
        var decision = await DecideAsync("owner", MaskingRule.ForUndecidedColumn());

        decision.GetEffectiveColumnAccess("note", Table(MaskingRule.ForUndecidedColumn(), "owner")).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public void Decision_outside_the_decision_point_masks_an_undecided_column_too()
    {
        var decision = TableAccessDecision.Allowed(Orders, new Dictionary<string, ColumnAccessLevel> { ["note"] = ColumnAccessLevel.Clear }, rowFilterSql: null, hasUnconstrainedColumnAllow: true);

        decision.GetEffectiveColumnAccess("NOTE", Table(MaskingRule.ForUndecidedColumn(), "clear_rule")).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("note", Table(new MaskingRule { RuleType = "REDACT" }, "clear_rule")).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public void Mask_of_an_undecided_column_survives_its_stored_form_and_differs_from_an_ordinary_one()
    {
        var rule = MaskingRule.ForUndecidedColumn();
        var (function, parameters, keyRef) = MaskingRuleOverrideMapper.FromRule(rule);

        var read = MaskingRuleOverrideMapper.ToRule(function, parameters, keyRef, Guid.NewGuid());
        read.AwaitingDecision.ShouldBeTrue();
        read.RuleType.ShouldBe("REDACT");
        MaskingRuleOverrideMapper.PersistsToSameMask(read, rule).ShouldBeTrue();
        MaskingRuleOverrideMapper.PersistsToSameMask(read, rule with { AwaitingDecision = false }).ShouldBeFalse();
        MaskingRuleOverrideMapper.ToRule("REDACT", """{"constant":"***"}""", null, Guid.Empty).AwaitingDecision.ShouldBeFalse();
    }

    [Theory]
    [InlineData("MASK_EMAIL")]
    [InlineData("HMAC_SHA256")]
    [InlineData("REDACT")]
    [InlineData("DENY")]
    public void Every_declared_rule_replaces_the_mask_of_an_undecided_column_and_never_the_other_way_round(string declared)
    {
        var rule = new MaskingRule { RuleType = declared };
        CatalogGovernanceRatchet.IsMaskingRelaxation(MaskingRule.ForUndecidedColumn(), rule).ShouldBeFalse();
        CatalogGovernanceRatchet.IsMaskingRelaxation(rule, MaskingRule.ForUndecidedColumn()).ShouldBeTrue();

        CatalogGovernanceRatchet.Merge(Table(rule, ""), Table(MaskingRule.ForUndecidedColumn(), "")).ColumnMaskingRules["note"].RuleType.ShouldBe(declared);
        CatalogGovernanceRatchet.Merge(Table(MaskingRule.ForUndecidedColumn(), ""), Table(rule, "")).ColumnMaskingRules["note"].AwaitingDecision.ShouldBeFalse();
    }

    [Fact]
    public void Write_releases_only_the_mask_of_an_undecided_column()
    {
        var incoming = Table(null, "") with { WriteIntent = new CatalogWriteIntent { ReleasedColumns = ["NOTE"] } };

        CatalogGovernanceRatchet.Merge(incoming, Table(MaskingRule.ForUndecidedColumn(), "")).ColumnMaskingRules.ShouldBeEmpty();
        CatalogGovernanceRatchet.Merge(incoming, Table(new MaskingRule { RuleType = "REDACT" }, "")).ColumnMaskingRules.ShouldContainKey("note");
        CatalogGovernanceRatchet.Merge(Table(null, ""), Table(MaskingRule.ForUndecidedColumn(), "")).ColumnMaskingRules["note"].AwaitingDecision.ShouldBeTrue();
    }

    private static async Task<TableAccessDecision> DecideAsync(string reader, MaskingRule rule)
    {
        var options = Options.Create(new GatewayOptions());
        var profiles = new InMemoryAccessProfileRepository();
        if (reader == "profile_unmasked")
        {
            var now = DateTimeOffset.UtcNow;
            var profile = new AccessProfile { ProfileId = "p", Name = "p", MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["main.*", "demo.*"], CreatedAt = now.AddDays(-1) };
            profile.Assignments.Add(new AccessProfileAssignment
            {
                Subject = Reader, SubjectType = AccessProfileSubjectType.User, Status = AccessProfileAssignmentStatus.Approved, CreatedBy = "adm1", ApprovedBy = "adm2",
                ApprovedAt = now.AddMinutes(-5), AssignedAt = now.AddMinutes(-10), ExpiresAt = now.AddDays(5), Justification = "needed"
            });
            await profiles.UpsertProfileAsync(profile);
        }

        var decisionPoint = new AccessDecisionPoint(
            options,
            new ConsentResolutionService(),
            new InMemoryConsentRepository(Grants(reader)),
            accessProfileRepository: profiles,
            typedPolicies: GovernedTestSupport.TypedPolicies() with { ClassificationResolver = new ClassificationAccessResolver(new SqlDataMaskingProvider(options)) },
            rowScopeCompiler: new Autheris.Application.Policy.RowScopes.RowScopeCompiler(rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer())),
            protectionProvider: new FixedProtection(reader == "public_class" ? ProtectionClass.Public : ProtectionClass.Confidential),
            unmaskResolver: new WholeTableUnmask());
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, Reader), GroupResolutionClaims.CreateMarker(), GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete)], "TestAuth"));
        return await decisionPoint.DecideAsync(new AccessRequest(SecurityPrincipalContext.FromPrincipal(principal), Table(rule, reader), AccessOperation.Read, AccessTransport.WebSql));
    }

    private static Consent[] Grants(string reader) => reader switch
    {
        "public_class" => [],
        "pattern_grant" => [Grant(pattern: true)],
        "clear_rule" => [Grant(rules: [Clear("id"), Clear("note")])],
        "release_rule" => [Grant(rules: [Clear("id"), Clear("note", ColumnRuleOrigin.Release)])],
        "several_row_scoped_grants" =>
        [
            Grant(rules: [Clear("id"), Clear("note", ColumnRuleOrigin.Release)], rowValue: 1),
            Grant(rules: [Clear("id"), Clear("note", ColumnRuleOrigin.Release), Clear("amount")], rowValue: 2)
        ],
        "owner" => [Grant(source: ConsentGrantSource.Owner)],
        _ => [Grant()]
    };

    private static ConsentColumnRule Clear(string column, ColumnRuleOrigin? origin = null) => new() { ColumnName = column, AccessLevel = ColumnAccessLevel.Clear, Origin = origin };

    private static Consent Grant(
        ConsentColumnRule[]? rules = null, bool pattern = false, int? rowValue = null, ConsentGrantSource source = ConsentGrantSource.ConsentRequest) => new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = pattern ? default : Orders,
            DataSource = pattern ? "demo" : null,
            ObjectPattern = pattern ? "demo.main.*" : null,
            WorkflowMode = pattern ? ConsentWorkflowMode.External : default,
            ColumnSetMode = pattern ? ColumnSetMode.AllNonHidden : ColumnSetMode.Explicit,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(Reader),
            GrantSource = source,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            ColumnRules = rules ?? [],
            RowFilters = rowValue is { } value ? [new ConsentRowFilter { ColumnName = "id", Operator = "EQ", ValueType = "int", ValueJson = value.ToString(System.Globalization.CultureInfo.InvariantCulture) }] : []
        };

    private static TableMetadata Table(MaskingRule? rule, string reader) => new()
    {
        Identifier = Orders,
        Table = new Table { Id = Guid.NewGuid(), SourceName = "demo", SchemaName = "main", TableName = "orders", SourceType = "PostgreSQL", DataSourceType = DataSourceType.Sql, IsActive = true },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "amount", DataType = "integer" },
            new TableColumn { ColumnName = "note", DataType = "text" }
        ],
        ColumnMaskingRules = rule is null
            ? new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["note"] = rule },
        ColumnClassifications = reader == "public_classification"
            ? new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["note"] = [new ColumnClassification { TableColumnId = "note", Code = ClassificationScopes.PublicCode, Source = ClassificationSource.Ingestion }]
            }
            : new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
    };

    private sealed class WholeTableUnmask : IUnmaskGrantResolver
    {
        public ValueTask<UnmaskCoverage> ResolveAsync(
            IReadOnlySet<Sid> userSids, IReadOnlySet<Sid> groupSids, bool groupsComplete, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new UnmaskCoverage(wholeTable: true, new HashSet<string>()));
    }

    private sealed class FixedProtection(ProtectionClass tableClass) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new EffectiveProtection(
                new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), OwnerGroupSid: null, tableClass, tableClass, TableMaskCategory: null,
                new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase), CatalogVisibilityMode.OnRequest));
    }
}

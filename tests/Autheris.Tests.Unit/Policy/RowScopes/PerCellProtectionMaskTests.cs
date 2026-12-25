namespace Autheris.Tests.Unit.Policy.RowScopes;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Protection;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Catalog;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.Governance.Classification;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

[Trait("Category", "Security")]
public sealed class PerCellProtectionMaskTests
{
    private static readonly Sid CallerSid = new("S-1-5-21-CALLER-PC");
    private static readonly TableIdentifier OrdersId = new("sales", "dbo", "orders");
    private static readonly TableIdentity OrdersIdentity = new("dbo", "orders");
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    private static TableMetadata OrdersMetadata(bool withSsnClassification = false)
    {
        var classifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        if (withSsnClassification)
        {
            classifications["ssn"] =
            [
                new ColumnClassification
                {
                    TableColumnId = "col-ssn",
                    Scope = ClassificationScopes.Global,
                    Code = ClassificationScopes.PiiCode,
                    Source = "manual",
                    AssignedBy = "owner",
                    AssignedAt = FixedNow.AddDays(-1)
                }
            ];
        }

        return new TableMetadata
        {
            Identifier = OrdersId,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = "sales",
                SchemaName = "dbo",
                TableName = "orders",
                SourceType = "PostgreSql",
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "INTEGER" },
                new TableColumn { ColumnName = "region", DataType = "VARCHAR(32)" },
                new TableColumn { ColumnName = "tier", DataType = "VARCHAR(32)" },
                new TableColumn { ColumnName = "email", DataType = "VARCHAR(128)" },
                new TableColumn { ColumnName = "notes", DataType = "VARCHAR(256)" },
                new TableColumn { ColumnName = "ssn", DataType = "VARCHAR(64)" }
            ],
            ColumnClassifications = classifications
        };
    }

    private static EffectiveProtection Protection(
        IReadOnlyDictionary<string, ColumnProtection>? columns = null,
        string? tableMask = null,
        ProtectionClass tableClass = ProtectionClass.Confidential) =>
        new(
            Container: new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
            OwnerGroupSid: null,
            TableClass: tableClass,
            DeclaredTableClass: tableClass,
            TableMaskCategory: tableMask,
            Columns: columns ?? new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
            Visibility: CatalogVisibilityMode.Open);

    private static IReadOnlyDictionary<string, ColumnProtection> ColumnCategories(
        params (string Name, string? Category)[] items) =>
        items.ToDictionary(
            static i => i.Name,
            static i => new ColumnProtection(ProtectionClass.Confidential, i.Category),
            StringComparer.OrdinalIgnoreCase);

    private static Consent ScopedGrant(
        string filterColumn,
        string filterValue,
        params (string Column, ColumnAccessLevel Level)[] rules) =>
        new()
        {
            Id = Guid.NewGuid(),
            TableIdentifier = OrdersId,
            GranteeType = GranteeType.User,
            GranteeSid = CallerSid,
            Effect = ConsentEffect.Allow,
            ValidFrom = FixedNow.AddDays(-1),
            ValidTo = FixedNow.AddDays(30),
            RowFilters =
            [
                new ConsentRowFilter
                {
                    FilterGroup = 0,
                    ColumnName = filterColumn,
                    Operator = "EQ",
                    ValueType = "string",
                    ValueJson = JsonSerializer.Serialize(filterValue)
                }
            ],
            ColumnRules = rules.Select(static r => new ConsentColumnRule
            {
                ColumnName = r.Column,
                AccessLevel = r.Level
            }).ToList()
        };

    private static TableAccessPolicy CreatePolicy(
        IReadOnlyList<Consent> consents,
        EffectiveProtection protection,
        IUnmaskGrantResolver? unmask = null,
        IClassificationRepository? classificationRepo = null,
        IReadOnlyList<AccessProfile>? profiles = null)
    {
        var opts = new GatewayOptions { DataMasking = new DataMaskingOptions() };
        var time = new AdjustableClassificationTimeProvider(FixedNow);
        var maskProvider = new SqlDataMaskingProvider(Options.Create(opts), timeProvider: time);
        var maskFactory = new ColumnMaskPolicyFactory(maskProvider);
        var rowFactory = new RowPolicyFactory(new PolicyPredicateRenderer());
        var classificationResolver = classificationRepo is null
            ? null
            : new ClassificationAccessResolver(maskProvider, classificationRepo, time);
        var compiler = new RowScopeCompiler(
            rowPolicyFactory: rowFactory,
            classificationResolver: classificationResolver,
            timeProvider: time);

        var consentRepo = new FakeConsentRepository();
        foreach (var c in consents)
        {
            consentRepo.CreateConsentAsync(c).GetAwaiter().GetResult();
        }

        return new TableAccessPolicy(
            consentRepo,
            new ConsentResolutionService(timeProvider: time),
            NullConsentCacheService.Instance,
            opts,
            NullMandatoryRowFilterResolver.Instance,
            rowPolicyFactory: rowFactory,
            maskPolicyFactory: maskFactory,
            accessProfileRepository: profiles is null ? null : new StubAccessProfileRepository(profiles),
            rowScopeCompiler: compiler,
            timeProvider: time,
            protectionProvider: new StubProtectionProvider(protection),
            accessPolicySettings: new StubSettings(AccessPolicy.FromDeploymentDefaults(new AccessPolicyOptions())),
            classificationResolver: classificationResolver,
            unmaskResolver: unmask);
    }

    private static async Task<CompiledSql> CompileSelectAsync(TableAccessDecision decision, TableMetadata meta, string sql)
    {
        var catalogEntry = new TableCatalogEntry(
            OrdersIdentity,
            meta.Columns.Select(static c => new CatalogColumn(c.ColumnName, c.DataType)).ToImmutableArray(),
            1L);
        var catalog = new InMemoryTableCatalog([catalogEntry], "dbo");
        var factory = new GovernancePolicyFactory(
            new FixedCatalogProvider(catalog),
            new FixedMetaRepo([meta]),
            Options.Create(new GatewayOptions()));

        var policy = await factory.CreateAsync(
            new GovernedPolicyInput(
                "sales",
                new Dictionary<TableIdentity, TableAccessDecision> { [OrdersIdentity] = decision },
                new HashSet<TableIdentity>(),
                GovernedSubqueryStrategy.Correlated)
            {
                Metadata = new Dictionary<TableIdentity, TableMetadata>
                {
                    [OrdersIdentity] = meta
                }
            },
            CancellationToken.None);

        var request = CompileRequestFactory.Create(
            policy,
            TargetSqlDialect.PostgreSql,
            new WebSqlOptions(),
            isDml: false,
            enforcedMaxRows: 100,
            allowedFunctions: new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        return new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None);
    }

    [Fact]
    public async Task RowDependent_column_with_protection_mask_category_masks_every_signature_without_unmask()
    {
        var euClear = ScopedGrant(
            "region", "EU",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Clear),
            ("ssn", ColumnAccessLevel.Deny));
        var vipMask = ScopedGrant(
            "tier", "VIP",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Mask),
            ("notes", ColumnAccessLevel.Mask),
            ("ssn", ColumnAccessLevel.Deny));

        var meta = OrdersMetadata();
        var protection = Protection(ColumnCategories(("email", "PII")));

        // No unmask grant: email must be masked in every signature and in top-level ColumnAccess.
        var deniedUnmask = await CreatePolicy([euClear, vipMask], protection)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        deniedUnmask.IsAllowed.ShouldBeTrue();
        deniedUnmask.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        deniedUnmask.GetEffectiveColumnAccess("email", meta).ShouldBe(ColumnAccessLevel.Mask);
        deniedUnmask.PerCellColumns.ShouldNotBeNull(); // notes still differs across signatures
        foreach (var sig in deniedUnmask.PerCellColumns!.Signatures)
        {
            sig.ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
        }

        var compiledDenied = await CompileSelectAsync(deniedUnmask, meta, "SELECT id, email, notes FROM dbo.orders");
        // notes has CASE WHEN (RowDependent), whereas email is uniformly masked without a Clear CASE branch.
        compiledDenied.Sql.ShouldContain("CASE WHEN", Case.Insensitive);
        compiledDenied.Parameters.Select(p => p.Value).ShouldContain("***");

        // With a covering unmask grant on email: Grant 1's Clear signature stays Clear; Grant 2 stays Mask.
        var unmask = new StubUnmaskResolver(new UnmaskCoverage(false, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "email" }));
        var withUnmask = await CreatePolicy([euClear, vipMask], protection, unmask: unmask)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        withUnmask.IsAllowed.ShouldBeTrue();
        withUnmask.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.RowDependent);
        withUnmask.PerCellColumns.ShouldNotBeNull();
        withUnmask.PerCellColumns!.Signatures[0].ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Clear);
        withUnmask.PerCellColumns!.Signatures[1].ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task RowDependent_only_column_with_protection_mask_category_collapses_to_uniform_mask_without_unmask()
    {
        var euClear = ScopedGrant(
            "region", "EU",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Clear),
            ("ssn", ColumnAccessLevel.Deny));
        var vipMask = ScopedGrant(
            "tier", "VIP",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Mask),
            ("notes", ColumnAccessLevel.Clear),
            ("ssn", ColumnAccessLevel.Deny));

        var meta = OrdersMetadata();
        var protection = Protection(ColumnCategories(("email", "PII")));

        var withoutUnmask = await CreatePolicy([euClear, vipMask], protection)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        withoutUnmask.IsAllowed.ShouldBeTrue();
        withoutUnmask.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        withoutUnmask.GetEffectiveColumnAccess("email", meta).ShouldBe(ColumnAccessLevel.Mask);
        withoutUnmask.PerCellColumns.ShouldBeNull();

        var compiled = await CompileSelectAsync(withoutUnmask, meta, "SELECT id, email FROM dbo.orders");
        compiled.Sql.ShouldNotContain("CASE WHEN", Case.Insensitive);
        compiled.Parameters.Select(p => p.Value).ShouldContain("***");

        // With covering unmask grant: Clear in Grant 1 signature, Mask in Grant 2 signature.
        var unmask = new StubUnmaskResolver(new UnmaskCoverage(wholeTable: true, new HashSet<string>()));
        var withUnmask = await CreatePolicy([euClear, vipMask], protection, unmask: unmask)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        withUnmask.IsAllowed.ShouldBeTrue();
        withUnmask.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.RowDependent);
        withUnmask.PerCellColumns.ShouldNotBeNull();
        withUnmask.PerCellColumns!.Signatures[0].ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Clear);
        withUnmask.PerCellColumns!.Signatures[1].ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task RowDependent_clear_and_deny_column_narrows_clear_to_mask_while_keeping_deny()
    {
        var euClear = ScopedGrant(
            "region", "EU",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Clear),
            ("ssn", ColumnAccessLevel.Deny));
        var vipDeny = ScopedGrant(
            "tier", "VIP",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Deny),
            ("notes", ColumnAccessLevel.Clear),
            ("ssn", ColumnAccessLevel.Deny));

        var meta = OrdersMetadata();
        var protection = Protection(ColumnCategories(("email", "PII")));

        var decision = await CreatePolicy([euClear, vipDeny], protection)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.RowDependent);
        decision.GetEffectiveColumnAccess("email", meta).ShouldBe(ColumnAccessLevel.Mask);
        decision.PerCellColumns.ShouldNotBeNull();
        decision.PerCellColumns!.Signatures[0].ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
        decision.PerCellColumns!.Signatures[1].ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Deny);
        ((ColumnMaskPolicy)decision.ColumnMasks!).HasMask("email").ShouldBeTrue();

        var compiled = await CompileSelectAsync(decision, meta, "SELECT id, email FROM dbo.orders");
        compiled.Sql.ShouldContain("CASE WHEN", Case.Insensitive);
        compiled.Sql.ShouldContain("ELSE NULL END", Case.Insensitive);
        compiled.Parameters.Select(p => p.Value).ShouldContain("***");
    }

    [Fact]
    public async Task RowDependent_credentials_category_stays_masked_even_with_covering_unmask_grant()
    {
        var euClear = ScopedGrant(
            "region", "EU",
            ("id", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Clear));
        var vipMask = ScopedGrant(
            "tier", "VIP",
            ("id", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Mask),
            ("notes", ColumnAccessLevel.Mask));

        var meta = OrdersMetadata();
        var protection = Protection(ColumnCategories(("email", ClassificationScopes.CredentialsCode)));
        var unmask = new StubUnmaskResolver(new UnmaskCoverage(wholeTable: true, new HashSet<string>()));

        var decision = await CreatePolicy([euClear, vipMask], protection, unmask: unmask)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        decision.PerCellColumns.ShouldNotBeNull();
        foreach (var sig in decision.PerCellColumns!.Signatures)
        {
            sig.ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
        }
    }

    [Fact]
    public async Task RowDependent_table_mask_category_with_classification_resolver_masks_without_unmask_and_clears_with_unmask()
    {
        var euClear = ScopedGrant(
            "region", "EU",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Clear),
            ("ssn", ColumnAccessLevel.Deny));
        var vipClearEmailMaskNotes = ScopedGrant(
            "tier", "VIP",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Mask),
            ("ssn", ColumnAccessLevel.Deny));
        // Also verify distinct rule where email itself differs (Clear vs Mask) alongside ClassificationAccessResolver.
        var vipMaskEmail = ScopedGrant(
            "tier", "VIP",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Mask),
            ("notes", ColumnAccessLevel.Mask),
            ("ssn", ColumnAccessLevel.Deny));

        var meta = OrdersMetadata(withSsnClassification: true);
        var protection = Protection(ColumnCategories(("notes", null)), tableMask: "PII");
        var classRepo = new TestInMemoryClassificationStore();

        var withoutUnmask = await CreatePolicy([euClear, vipMaskEmail], protection, classificationRepo: classRepo)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        withoutUnmask.IsAllowed.ShouldBeTrue();
        withoutUnmask.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        withoutUnmask.PerCellColumns.ShouldNotBeNull();
        foreach (var sig in withoutUnmask.PerCellColumns!.Signatures)
        {
            sig.ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
        }

        // With covering unmask grant on email when both signatures grant Clear on email (while notes differs):
        var unmask = new StubUnmaskResolver(new UnmaskCoverage(false, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "email" }));
        var withUnmask = await CreatePolicy([euClear, vipClearEmailMaskNotes], protection, unmask: unmask, classificationRepo: classRepo)
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        withUnmask.IsAllowed.ShouldBeTrue();
        withUnmask.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Clear);
        withUnmask.PerCellColumns.ShouldNotBeNull();
        foreach (var sig in withUnmask.PerCellColumns!.Signatures)
        {
            sig.ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Clear);
        }
    }

    [Fact]
    public async Task Unmasked_access_profile_cannot_lift_protection_mask_on_row_dependent_column_without_unmask()
    {
        var euClear = ScopedGrant(
            "region", "EU",
            ("id", ColumnAccessLevel.Clear),
            ("region", ColumnAccessLevel.Clear),
            ("tier", ColumnAccessLevel.Clear),
            ("email", ColumnAccessLevel.Clear),
            ("notes", ColumnAccessLevel.Clear));
        var vipImplicit = ScopedGrant("tier", "VIP");

        euClear.ColumnRules = euClear.ColumnRules
            .Select(static r => new ConsentColumnRule { ColumnName = r.ColumnName, AccessLevel = r.AccessLevel, Origin = ColumnRuleOrigin.Release }).ToList();

        var meta = OrdersMetadata();
        meta = meta with
        {
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] =
                [
                    new ColumnClassification
                    {
                        TableColumnId = "col-email",
                        Scope = ClassificationScopes.Global,
                        Code = ClassificationScopes.PiiCode,
                        Source = "manual",
                        AssignedBy = "owner",
                        AssignedAt = FixedNow.AddDays(-1)
                    }
                ],
                ["notes"] =
                [
                    new ColumnClassification
                    {
                        TableColumnId = "col-notes",
                        Scope = ClassificationScopes.Global,
                        Code = ClassificationScopes.PiiCode,
                        Source = "manual",
                        AssignedBy = "owner",
                        AssignedAt = FixedNow.AddDays(-1)
                    }
                ]
            }
        };
        var protection = Protection(ColumnCategories(("email", "PII")));
        var unmaskedProfile = new AccessProfile
        {
            ProfileId = "prof-unmasked",
            Name = "Unmasked",
            MaskingMode = MaskingPolicyMode.Unmasked,
            TargetTables = ["*.*"]
        };

        var decision = await CreatePolicy([euClear, vipImplicit], protection, profiles: [unmaskedProfile])
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("email").ShouldBe(ColumnAccessLevel.Mask);
        decision.GetColumnAccess("notes").ShouldBe(ColumnAccessLevel.Clear);
        decision.PerCellColumns.ShouldNotBeNull();
        foreach (var sig in decision.PerCellColumns!.Signatures)
        {
            sig.ColumnAccess["email"].ShouldBe(ColumnAccessLevel.Mask);
            sig.ColumnAccess["notes"].ShouldBe(ColumnAccessLevel.Clear);
        }
    }

    /// <summary>Issue #2042: a recorded clear column that every signature masks is still a protected column, which no profile unmasks.</summary>
    [Fact]
    public async Task Unmasked_access_profile_cannot_lift_protection_mask_on_a_recorded_clear_column_of_every_signature()
    {
        var eu = ScopedGrant("region", "EU", ("id", ColumnAccessLevel.Clear), ("region", ColumnAccessLevel.Clear), ("tier", ColumnAccessLevel.Clear), ("email", ColumnAccessLevel.Clear));
        var vip = ScopedGrant("tier", "VIP", ("id", ColumnAccessLevel.Mask), ("region", ColumnAccessLevel.Clear), ("tier", ColumnAccessLevel.Clear), ("email", ColumnAccessLevel.Clear));
        var meta = OrdersMetadata() with
        {
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] = [new ColumnClassification { TableColumnId = "col-email", Code = ClassificationScopes.PiiCode, Source = "manual" }]
            }
        };
        var profile = new AccessProfile { ProfileId = "prof-unmasked", Name = "Unmasked", MaskingMode = MaskingPolicyMode.Unmasked, TargetTables = ["*.*"] };

        var decision = await CreatePolicy([eu, vip], Protection(ColumnCategories(("email", "PII"))), profiles: [profile])
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        decision.IsAllowed.ShouldBeTrue();
        decision.PerCellColumns.ShouldNotBeNull();
        decision.GetEffectiveColumnAccess("email", meta).ShouldBe(ColumnAccessLevel.Mask);
        decision.PerCellColumns!.Signatures.ShouldAllBe(s => s.ColumnAccess["email"] == ColumnAccessLevel.Mask);
    }

    /// <summary>Without a protection category the unmasked profile lifts the mask, also when all rows share one signature.</summary>
    [Theory]
    [InlineData(true, ColumnAccessLevel.Clear)]
    [InlineData(false, ColumnAccessLevel.Mask)]
    public async Task Unmasked_access_profile_lifts_the_mask_of_a_recorded_clear_column(bool unmasked, ColumnAccessLevel expected)
    {
        var eu = ScopedGrant("region", "EU", ("region", ColumnAccessLevel.Clear), ("tier", ColumnAccessLevel.Clear), ("notes", ColumnAccessLevel.Clear));
        var meta = OrdersMetadata() with
        {
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["notes"] = [new ColumnClassification { TableColumnId = "col-notes", Code = ClassificationScopes.PiiCode, Source = "manual" }]
            }
        };
        var profile = new AccessProfile { ProfileId = "p", Name = "p", MaskingMode = unmasked ? MaskingPolicyMode.Unmasked : MaskingPolicyMode.Default, TargetTables = ["*.*"] };

        var decision = await CreatePolicy([eu, ScopedGrant("tier", "VIP", ("region", ColumnAccessLevel.Clear), ("tier", ColumnAccessLevel.Clear), ("notes", ColumnAccessLevel.Clear))],
                Protection(ColumnCategories()), profiles: [profile])
            .DecideAsync(new TableAccessQuery(CallerSid, new HashSet<Sid>(), new HashSet<string>(), meta, Claims: []), CancellationToken.None);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("notes", meta).ShouldBe(expected);
    }

    private sealed class StubUnmaskResolver(UnmaskCoverage coverage) : IUnmaskGrantResolver
    {
        public ValueTask<UnmaskCoverage> ResolveAsync(
IReadOnlySet<Sid> userSids, IReadOnlySet<Sid> groupSids, bool groupsComplete, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(coverage);
    }

    private sealed class StubProtectionProvider(EffectiveProtection protection) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(protection);
    }

    private sealed class StubSettings(AccessPolicy policy) : IAccessPolicySettingsProvider
    {
        public Task<AccessPolicy> GetEffectiveAsync(CancellationToken ct = default) => Task.FromResult(policy);
        public Task<AccessPolicyUpdateResult> UpdateAsync(AccessPolicyUpdate update, int expectedVersion, Sid actor, bool dryRun = false, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class FixedMetaRepo(IReadOnlyList<TableMetadata> tables) : ITableMetadataRepository
    {
        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(tables.FirstOrDefault(t => t.Identifier.Equals(table)));
        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) => Task.FromResult(tables);
        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) => Task.FromResult(metadata);
        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes, IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
        public Task FlushPendingVersionChangesAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class FixedCatalogProvider(ITableCatalog catalog) : IGovernedCatalogProvider
    {
        public ValueTask<ITableCatalog> GetCatalogAsync(GovernedDataSource dataSource, IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct) =>
            ValueTask.FromResult(catalog);
    }

    private sealed class StubAccessProfileRepository(IReadOnlyList<AccessProfile> profiles) : IAccessProfileRepository
    {
        public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectAsync(string subject, CancellationToken ct = default) => Task.FromResult(profiles);
        public Task<IReadOnlyList<AccessProfile>> GetAllProfilesAsync(CancellationToken ct = default) => Task.FromResult(profiles);
        public Task<AccessProfile?> GetProfileAsync(string profileId, CancellationToken ct = default) => Task.FromResult(profiles.FirstOrDefault(p => p.ProfileId == profileId));
        public Task UpsertProfileAsync(AccessProfile profile, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> DeleteProfileAsync(string profileId, CancellationToken ct = default) => Task.FromResult(false);
        public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(IReadOnlyCollection<string> users, IReadOnlyCollection<string> groups, IReadOnlyCollection<string> roles, CancellationToken ct = default) => Task.FromResult(profiles);
        public Task<AccessProfileAssignment> AssignProfileAsync(string profileId, AccessProfileAssignment assignment, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<AccessProfileAssignment> DecideAssignmentAsync(string profileId, Guid assignmentId, bool approve, string actor, string? reason, AuditLogEntry decisionAudit, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<PendingAccessProfileAssignmentPage> ListPendingAssignmentsAsync(int max, PendingAssignmentKey? after, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<AccessProfileAssignment> RenewAssignmentAsync(string profileId, AccessProfileSubjectType subjectType, string subject, DateTimeOffset newExpiresAt, string approvedBy, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RemoveAssignmentAsync(string profileId, AccessProfileSubjectType subjectType, string subject, CancellationToken ct = default) => Task.FromResult(false);
        public Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DeactivatedProfileAssignment>>([]);
    }
}

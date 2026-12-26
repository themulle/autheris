namespace Autheris.Tests.Unit.Policy.Pdp;

using System.Security.Claims;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Policy;
using Autheris.Application.Plugins.Auth;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Policy.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Application.Sql.Policy;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Plugins;
using Autheris.Domain.Plugins.Auth;
using Autheris.Domain.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance;
using Autheris.Tests.Unit.Governance.Classification;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using System.Text.Json;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// The effective column classifications and mask overrides (global plus local scope) are resolved once at the start of a decision and every
/// later stage and consumer sees the same facts: the restricted-scope clearance, the typed masks and the explicit denies of a write.
/// </summary>
[Trait("Category", "Security")]
public sealed class EffectiveColumnPolicyDecisionTests
{
    private static readonly Sid User = new("S-1-5-21-2023-1");
    private static readonly Sid Group = new("S-1-5-21-2023-2");
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task Restricted_scope_clearance_also_applies_on_a_baseline_table()
    {
        var f = new Fixture { TableClass = ProtectionClass.Internal, EmployeeGroup = true };
        var table = f.AddTable(globalPii: ["ssn"]);
        f.AddConsent(OwnerGrant(table));

        var decision = await f.DecideAsync(table, claims: [new Claim("scp", "Agent.Read")]);

        decision.IsAllowed.ShouldBeTrue();
        decision.ScopeClearance.ShouldNotBeNull();
        decision.GetEffectiveColumnAccess("ssn", table).ShouldBe(ColumnAccessLevel.Mask);
        decision.GetEffectiveColumnAccess("region", table).ShouldBe(ColumnAccessLevel.Clear);
    }

    /// <summary>A failed dbt test closes the rows on every channel that asks the decision point, but only a caller who may read the table learns of it.</summary>
    [Fact]
    public async Task A_quarantined_table_refuses_reads_after_the_grants_and_allows_what_is_no_read()
    {
        var f = new Fixture();
        var table = f.AddTable();
        var quarantined = table with { Table = table.Table with { Quarantined = true } };

        TableQuarantine.Denies(await f.DecideAsync(quarantined)).ShouldBeFalse("a caller without a grant gets the usual refusal");

        f.AddConsent(OwnerGrant(table));
        (await f.DecideAsync(table)).IsAllowed.ShouldBeTrue();
        foreach (var operation in new[] { AccessOperation.Read, AccessOperation.Execute })
        {
            var refused = await f.DecideAsync(quarantined, operation);
            refused.IsAllowed.ShouldBeFalse();
            TableQuarantine.Denies(refused).ShouldBeTrue();
        }

        (await f.DecideAsync(quarantined, AccessOperation.Discover)).IsAllowed.ShouldBeTrue("the table stays in the catalog");
    }

    [Fact]
    public async Task Restricted_scope_masks_a_locally_classified_column_on_a_confidential_table()
    {
        var f = new Fixture();
        var table = f.AddTable(localPii: ["ssn"]);
        f.AddConsent(OwnerGrant(table));

        var decision = await f.DecideAsync(table, claims: [new Claim("scp", "Agent.Read")]);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("ssn", table).ShouldBe(ColumnAccessLevel.Mask);
    }

    [Fact]
    public async Task Unrestricted_owner_reads_a_locally_classified_column_in_clear()
    {
        var f = new Fixture();
        var table = f.AddTable(localPii: ["ssn"]);
        f.AddConsent(OwnerGrant(table));

        var decision = await f.DecideAsync(table, claims: []);

        decision.GetEffectiveColumnAccess("ssn", table).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task Local_all_code_override_masks_an_unclassified_column_like_the_global_one()
    {
        var f = new Fixture();
        var table = f.AddTable(localAllOverride: ("salary", MaskFunction.Nullify));
        f.AddConsent(Grant(table));

        var decision = await f.DecideAsync(table, claims: []);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("salary", table).ShouldBe(ColumnAccessLevel.Mask);
        decision.ColumnMasks.ShouldNotBeNull();
        decision.ColumnMasks!.HasMask("salary").ShouldBeTrue();
        ((ColumnMaskPolicy)decision.ColumnMasks).TryGetSpec("salary", out var spec).ShouldBeTrue();
        spec.Kind.ShouldBe(MaskKind.Nullify);
        decision.GetEffectiveColumnAccess("region", table).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task One_decision_reads_the_column_rows_once_and_a_batch_prefetch_spares_every_read()
    {
        var f = new Fixture();
        var first = f.AddTable(localPii: ["ssn"]);
        var second = f.AddTable(localPii: ["ssn"]);
        f.AddConsent(Grant(first));
        f.AddConsent(Grant(second));

        await f.DecideAsync(first, claims: []);
        f.Store.ClassificationBatchReads.ShouldBe(1);
        f.Store.OverrideBatchReads.ShouldBe(1);

        f.Store.Reset();
        var many = await f.Pdp.DecideManyAsync(f.Subject([]), [first, second], AccessOperation.Read, AccessTransport.Rest);

        many.ShouldAllBe(static d => d.IsAllowed);
        f.Store.ClassificationBatchReads.ShouldBe(1);
        f.Store.OverrideBatchReads.ShouldBe(1);
    }

    [Fact]
    public async Task A_prefetch_of_a_page_spares_the_column_row_reads_of_its_single_decisions()
    {
        var f = new Fixture();
        var tables = new[] { f.AddTable(localPii: ["ssn"]), f.AddTable(localPii: ["ssn"]), f.AddTable(localPii: ["ssn"]) };
        f.Store.Reset();

        var prefetch = await ((IAccessDecisionPoint)f.Pdp).PrefetchColumnRowsAsync(tables);
        prefetch.ShouldNotBeNull();
        foreach (var table in tables)
        {
            await f.Pdp.DecideAsync(new AccessRequest(f.Subject([]), table, AccessOperation.Read, AccessTransport.Rest) { ColumnRowPrefetch = prefetch });
        }

        f.Store.ClassificationBatchReads.ShouldBe(1);
        f.Store.OverrideBatchReads.ShouldBe(1);
    }

    [Fact]
    public async Task A_failing_column_row_read_denies_the_decision()
    {
        var f = new Fixture();
        var table = f.AddTable(localPii: ["ssn"]);
        f.AddConsent(Grant(table));
        f.Store.FailReads = true;

        var decision = await f.DecideAsync(table, claims: []);

        decision.IsAllowed.ShouldBeFalse();
        decision.IsTransientFailure.ShouldBeTrue();
    }

    [Fact]
    public async Task Write_to_a_column_with_an_explicit_deny_is_denied()
    {
        var f = new Fixture();
        var table = f.AddTable();
        var write = Grant(table, columnRules: [], writeRules: [new WriteRule(Guid.NewGuid(), WriteOperation.Insert, ["salary", "region"], WriteRowScope.AllRows)]);
        f.AddConsent(write);
        f.AddConsent(Deny(table, "salary"));

        var denied = await f.DecideAsync(table, AccessOperation.Insert, AccessTransport.WebSql, written: ["salary"]);
        var allowed = await f.DecideAsync(table, AccessOperation.Insert, AccessTransport.WebSql, written: ["region"]);

        denied.IsAllowed.ShouldBeFalse();
        allowed.IsAllowed.ShouldBeTrue();
    }

    [Fact]
    public async Task Metric_view_measure_stays_closed_without_a_measure_rule_when_the_baseline_applies()
    {
        var f = new Fixture { TableClass = ProtectionClass.Internal, EmployeeGroup = true };
        var view = f.AddMetricView(measureClassifiedPublic: true);

        var decision = await f.DecideAsync(view, claims: []);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("region", view).ShouldBe(ColumnAccessLevel.Clear);
        decision.GetEffectiveColumnAccess("revenue", view).ShouldBe(ColumnAccessLevel.Deny);
    }

    [Trait("Category", "Security")]
    [Theory]
    [InlineData(ColumnAccessLevel.Clear)]
    [InlineData(ColumnAccessLevel.Mask)]
    public async Task Metric_view_measure_with_an_explicit_grant_opens_when_the_baseline_applies(ColumnAccessLevel level)
    {
        var f = new Fixture { TableClass = ProtectionClass.Internal, EmployeeGroup = true };
        var view = f.AddMetricView();
        f.AddConsent(Grant(view, columnRules:
        [
            new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "revenue", AccessLevel = level }
        ]));

        var decision = await f.DecideAsync(view, claims: []);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("revenue", view).ShouldBe(level);
    }

    [Fact]
    public async Task Metric_view_measure_stays_closed_for_a_row_scoped_grant_without_a_measure_rule()
    {
        var f = new Fixture();
        var view = f.AddMetricView();
        var rowScoped = Grant(view, columnRules: [], rowFilters: [RowFilter("region", "EU")]);
        var other = Grant(view, columnRules: [], rowFilters: [RowFilter("region", "US")]);
        f.AddConsent(rowScoped);
        f.AddConsent(other);

        var decision = await f.DecideAsync(view, claims: []);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("revenue", view).ShouldBe(ColumnAccessLevel.Deny);
    }

    [Fact]
    public async Task Hook_denied_column_is_denied_in_every_per_cell_signature()
    {
        var hook = new RestrictingHookHost("region");
        var f = new Fixture { Hooks = hook };
        var table = f.AddTable(globalPii: ["ssn"]);
        f.AddConsent(Grant(table, columnRules: Rules("id", "region", "email"), rowFilters: [RowFilter("region", "EU")]));
        f.AddConsent(Grant(table, columnRules: Rules("id", "region", "salary"), rowFilters: [RowFilter("id", "7")]));

        var decision = await f.DecideAsync(table, claims: []);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("region", table).ShouldBe(ColumnAccessLevel.Deny);
        if (decision.PerCellColumns is { } perCell)
        {
            perCell.Signatures.ShouldAllBe(static s => s.ColumnAccess["region"] == ColumnAccessLevel.Deny);
        }
    }

    [Fact]
    public async Task Strict_profile_denies_a_locally_classified_column()
    {
        var profile = new AccessProfile { ProfileId = "strict", Name = "strict", MaskingMode = MaskingPolicyMode.Strict, TargetTables = ["*.*.*"] };
        profile.Assignments.Add(new AccessProfileAssignment
        {
            Subject = Group.Value,
            SubjectType = AccessProfileSubjectType.Group,
            Status = AccessProfileAssignmentStatus.Approved,
            ApprovedBy = "adm",
            ApprovedAt = Now.AddDays(-1),
            AssignedAt = Now.AddDays(-1),
            CreatedBy = "adm"
        });
        var f = new Fixture { Profiles = [profile] };
        var table = f.AddTable(localPii: ["ssn"]);
        f.AddConsent(Grant(table));

        var decision = await f.DecideAsync(table, claims: []);

        decision.IsAllowed.ShouldBeTrue();
        decision.GetEffectiveColumnAccess("ssn", table).ShouldBe(ColumnAccessLevel.Deny);
        decision.GetEffectiveColumnAccess("region", table).ShouldBe(ColumnAccessLevel.Clear);
    }

    [Fact]
    public async Task Allow_only_decision_answers_every_column_level_with_deny()
    {
        var f = new Fixture();
        var table = f.AddTable();
        f.AddConsent(Grant(table));

        var decision = await f.Pdp.DecideAsync(new AccessRequest(f.Subject([]), table, AccessOperation.Discover, AccessTransport.Discovery) { AllowOnly = true });

        decision.IsAllowed.ShouldBeTrue();
        decision.GetColumnAccess("region").ShouldBe(ColumnAccessLevel.Deny);
        decision.GetEffectiveColumnAccess("region", table).ShouldBe(ColumnAccessLevel.Deny);
    }

    private static List<ConsentColumnRule> Rules(params string[] columns) =>
        columns.Select(static c => new ConsentColumnRule { ColumnName = c, AccessLevel = ColumnAccessLevel.Clear }).ToList();

    private static ConsentRowFilter RowFilter(string column, string value) =>
        new() { ColumnName = column, Operator = "EQ", ValueType = "string", ValueJson = JsonSerializer.Serialize(value) };

    private static Consent Grant(
        TableMetadata table,
        List<ConsentColumnRule>? columnRules = null,
        List<WriteRule>? writeRules = null,
        List<ConsentRowFilter>? rowFilters = null,
        ConsentGrantSource grantSource = ConsentGrantSource.ConsentRequest) => new()
    {
        GrantSource = grantSource,
        Id = Guid.NewGuid(),
        TableIdentifier = table.Identifier,
        GranteeType = GranteeType.Group,
        GranteeSid = Group,
        Effect = ConsentEffect.Allow,
        ValidFrom = Now.AddDays(-1),
        ValidTo = Now.AddDays(30),
        ColumnRules = columnRules ?? [],
        WriteRules = writeRules ?? [],
        RowFilters = rowFilters ?? []
    };

    private static Consent OwnerGrant(TableMetadata table) => Grant(table, grantSource: ConsentGrantSource.Owner);

    private static Consent Deny(TableMetadata table, string column) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = table.Identifier,
        GranteeType = GranteeType.Group,
        GranteeSid = Group,
        Effect = ConsentEffect.Deny,
        ValidFrom = Now.AddDays(-1),
        ValidTo = Now.AddDays(30),
        ColumnRules = [new ConsentColumnRule { ColumnName = column, AccessLevel = ColumnAccessLevel.Deny }]
    };

    private sealed class Fixture
    {
        private readonly List<TableMetadata> _tables = [];
        private readonly FakeConsentRepository _consents = new();
        private int _index;

        public CountingClassificationRepository Store { get; } = new();
        public ProtectionClass? TableClass { get; init; }
        public bool EmployeeGroup { get; init; }
        public IAuthPluginHost? Hooks { get; init; }
        public IReadOnlyList<AccessProfile> Profiles { get; init; } = [];

        private AccessDecisionPoint? _pdp;
        public AccessDecisionPoint Pdp => _pdp ??= CreatePdp();

        public void AddConsent(Consent consent) => _consents.CreateConsentAsync(consent).GetAwaiter().GetResult();

        public TableMetadata AddTable(string[]? globalPii = null, string[]? localPii = null, (string Column, MaskFunction Function)? localAllOverride = null) =>
            Build(["id", "region", "ssn", "email", "salary"], globalPii, localPii, localAllOverride, metricView: false, measureClassifiedPublic: false);

        public TableMetadata AddMetricView(bool measureClassifiedPublic = false) =>
            Build(["region", "revenue"], null, null, null, metricView: true, measureClassifiedPublic);

        private TableMetadata Build(
            string[] names,
            string[]? globalPii,
            string[]? localPii,
            (string Column, MaskFunction Function)? localAllOverride,
            bool metricView,
            bool measureClassifiedPublic)
        {
            var name = "t" + _index++;
            var columns = names
                .Select(n => new TableColumn
                {
                    Id = Guid.NewGuid(),
                    ColumnName = n,
                    DataType = "TEXT",
                    Role = metricView ? (n == "revenue" ? MetricViewColumnRole.Measure : MetricViewColumnRole.Dimension) : null
                })
                .ToList();
            var global = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
            foreach (var column in globalPii ?? [])
            {
                global[column] = [Classification(columns, column, ClassificationScopes.Global, ClassificationScopes.PiiCode)];
            }

            if (measureClassifiedPublic)
            {
                global["revenue"] = [Classification(columns, "revenue", ClassificationScopes.Global, ClassificationScopes.PublicCode)];
            }

            foreach (var column in localPii ?? [])
            {
                Store.Store.ColumnClassifications.Add(Classification(columns, column, ClassificationScopes.Local, ClassificationScopes.PiiCode));
            }

            if (localAllOverride is { } over)
            {
                Store.Store.ColumnMaskOverrides.Add(new ColumnMaskOverride
                {
                    Scope = ClassificationScopes.Local,
                    TableColumnId = columns.Single(c => c.ColumnName == over.Column).Id.ToString(),
                    Code = null,
                    MaskFunction = over.Function
                });
            }

            var table = new TableMetadata
            {
                Identifier = new TableIdentifier("prod", "dbo", name),
                Table = new Table
                {
                    Id = Guid.NewGuid(),
                    SourceName = "prod",
                    SchemaName = "dbo",
                    TableName = name,
                    SourceType = "PostgreSQL",
                    IsActive = true,
                    ObjectKind = metricView ? DiscoveryObjectKind.MetricView : DiscoveryObjectKind.Table
                },
                Columns = columns,
                ColumnClassifications = global
            };
            _tables.Add(table);
            return table;
        }

        private static ColumnClassification Classification(List<TableColumn> columns, string column, string scope, string code) => new()
        {
            TableColumnId = columns.Single(c => c.ColumnName == column).Id.ToString(),
            Scope = scope,
            Code = code,
            Source = "test",
            AssignedBy = "test",
            AssignedAt = Now
        };

        public SecurityPrincipalContext Subject(IReadOnlyList<Claim> claims) => new()
        {
            IsAuthenticated = true,
            AuthenticationScheme = "Test",
            UserSid = User,
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            GroupSids = new HashSet<Sid> { Group },
            Roles = new HashSet<string>(),
            Claims = claims
        };

        public ValueTask<TableAccessDecision> DecideAsync(
            TableMetadata table,
            AccessOperation operation = AccessOperation.Read,
            AccessTransport transport = AccessTransport.Rest,
            IReadOnlyList<Claim>? claims = null,
            string[]? written = null)
        {
            var request = new AccessRequest(Subject(claims ?? []), table, operation, transport,
                Write: written is null ? null : new WriteGrantQuery(WrittenColumns: written.ToHashSet(StringComparer.OrdinalIgnoreCase)));
            return Pdp.DecideAsync(request);
        }

        private AccessDecisionPoint CreatePdp()
        {
            var time = new AdjustableClassificationTimeProvider(Now);
            var deployment = new AccessPolicyOptions();
            if (EmployeeGroup)
            {
                deployment.Internal.EmployeeGroupSids.Add(Group.Value);
            }

            var options = new GatewayOptions
            {
                DataMasking = new DataMaskingOptions(),
                Plugins = Hooks is null ? new PluginsOptions() : new PluginsOptions { Auth = new AuthPluginOptions { Enabled = true, AllowAuthorizationHooks = true } }
            };
            var masking = new SqlDataMaskingProvider(Options.Create(options), timeProvider: time);
            var typed = new TypedPolicySources(
                new RowPolicyFactory(new PolicyPredicateRenderer()),
                new ColumnMaskPolicyFactory(masking),
                ClassificationResolver: new ClassificationAccessResolver(masking, Store, time));
            return new AccessDecisionPoint(
                Options.Create(options),
                resolutionService: new ConsentResolutionService(logger: NullLogger<ConsentResolutionService>.Instance, timeProvider: time),
                consentRepository: _consents,
                cacheService: NullConsentCacheService.Instance,
                mandatoryFilters: NullMandatoryRowFilterResolver.Instance, policyDependencyIndex: Autheris.Tests.Common.Fakes.NoRowPolicyDependencyIndex.Instance,
                typedPolicies: typed,
                authPluginHost: Hooks,
                timeProvider: time,
                rowScopeCompiler: new RowScopeCompiler(
                    new EmptySnapshot(),
                    new StructuredFilterSqlBuilder(),
                    rowPolicyFactory: new RowPolicyFactory(new PolicyPredicateRenderer(), new PolicyExpressionParser(TrinoSqlEngine.FastSqlEngine.Default))),
                accessProfileCache: Profiles.Count == 0 ? null : new FixedProfileCache(Profiles),
                protectionProvider: TableClass is { } tableClass ? new FixedProtectionProvider(tableClass) : null,
                accessPolicySettings: new AccessPolicySettingsProvider(new EmptyPolicyRepo(), Options.Create(deployment), new InMemoryAuditWriter()));
        }
    }

    private sealed class FixedProfileCache(IReadOnlyList<AccessProfile> profiles) : Autheris.Application.Policy.Interfaces.IAccessProfileCache
    {
        public ValueTask<IReadOnlyList<AccessProfile>> GetProfilesAsync(string subject, CancellationToken ct = default) => ValueTask.FromResult(profiles);

        public ValueTask<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
            IReadOnlyCollection<string> users, IReadOnlyCollection<string> groups, IReadOnlyCollection<string> roles, CancellationToken ct = default) =>
            ValueTask.FromResult(profiles);

        public Task InvalidateAllAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class EmptySnapshot : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) => ValueTask.FromResult(VirtualFilterSnapshot.Empty);

        public void Invalidate()
        {
        }
    }

    private sealed class EmptyPolicyRepo : IAccessPolicySettingsRepository
    {
        public Task<StoredAccessPolicy?> GetAsync(CancellationToken ct = default) => Task.FromResult<StoredAccessPolicy?>(null);

        public Task<AccessPolicyWriteResult> UpsertAsync(AccessPolicyUpdate settings, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> DeleteIfVersionAsync(int expectedVersion, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class FixedProtectionProvider(ProtectionClass tableClass) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(new EffectiveProtection(
                Container: new ContainerRef(ContainerKind.Domain, Guid.NewGuid()),
                OwnerGroupSid: null,
                TableClass: tableClass,
                DeclaredTableClass: tableClass,
                TableMaskCategory: null,
                Columns: new Dictionary<string, ColumnProtection>(StringComparer.OrdinalIgnoreCase),
                Visibility: CatalogVisibilityMode.Open));
    }

    private sealed class RestrictingHookHost(params string[] deniedColumns) : IAuthPluginHost
    {
        public bool HasRoleProviders => false;
        public bool HasCallerAttributeProviders => false;
        public bool HasAuthorizationHooks => true;

        public int LoadPluginsFromDirectory(string directoryPath) => 0;

        public ValueTask<PluginRoleEnrichmentExecutionResult> EnrichRolesAsync(PluginSecurityContext context, CancellationToken ct) => throw new NotSupportedException();

        public bool TryGetCallerAttributeProvider(string kind, out IPluginCallerAttributeProvider? provider)
        {
            provider = null;
            return false;
        }

        public ValueTask<PluginAuthorizationResult> EvaluateAuthorizationHooksAsync(PluginAuthorizationContext context, CancellationToken ct) =>
            ValueTask.FromResult(new PluginAuthorizationResult { Outcome = PluginAuthorizationOutcome.Restrict, DeniedColumns = deniedColumns });
    }
}

/// <summary>A classification repository over the in-memory store that counts the batch reads of the column rows and can fail them.</summary>
internal sealed class CountingClassificationRepository : IClassificationRepository
{
    public TestInMemoryClassificationStore Store { get; } = new();
    public int ClassificationBatchReads { get; private set; }
    public int OverrideBatchReads { get; private set; }
    public bool FailReads { get; set; }

    public void Reset()
    {
        ClassificationBatchReads = 0;
        OverrideBatchReads = 0;
    }

    public Task<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>> GetColumnClassificationsBatchAsync(
        IReadOnlyCollection<string> tableColumnIds, string? tenantScope = null, CancellationToken ct = default)
    {
        ClassificationBatchReads++;
        if (FailReads)
        {
            throw new InvalidOperationException("store down");
        }

        var result = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in tableColumnIds)
        {
            var rows = Store.ColumnClassifications.Where(c => c.TableColumnId == id && ClassificationScopes.IsLocal(c.Scope)).ToList();
            if (rows.Count > 0)
            {
                result[id] = rows;
            }
        }

        return Task.FromResult<IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>>(result);
    }

    public Task<IReadOnlyDictionary<string, IReadOnlyList<ColumnMaskOverride>>> GetColumnMaskOverridesBatchAsync(
        IReadOnlyCollection<string> tableColumnIds, string? tenantScope = null, CancellationToken ct = default)
    {
        OverrideBatchReads++;
        if (FailReads)
        {
            throw new InvalidOperationException("store down");
        }

        var result = new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in tableColumnIds)
        {
            var rows = Store.ColumnMaskOverrides.Where(c => c.TableColumnId == id && ClassificationScopes.IsLocal(c.Scope)).ToList();
            if (rows.Count > 0)
            {
                result[id] = rows;
            }
        }

        return Task.FromResult<IReadOnlyDictionary<string, IReadOnlyList<ColumnMaskOverride>>>(result);
    }

    public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).GetClassificationsAsync(tenantScope, includeInactive, ct);

    public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).GetClassificationAsync(scope, code, ct);

    public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, int? expectedVersion, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).UpsertClassificationAsync(classification, expectedVersion, ct);

    public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).GetClassificationMaskRulesAsync(tenantScope, ct);

    public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).GetClassificationMaskRuleAsync(scope, code, ct);

    public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, int? expectedVersion, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).UpsertClassificationMaskRuleAsync(rule, expectedVersion, ct);

    public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) =>
        throw new NotSupportedException("The decision reads the column rows in batches.");

    public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default) =>
        throw new NotSupportedException("The decision reads the column rows in batches.");

    public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).UpsertColumnMaskOverrideAsync(maskOverride, ct);

    public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).DeleteColumnMaskOverrideAsync(scope, tableColumnId, code, ct);

    public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default) =>
        ((IClassificationRepository)Store).IsClassificationReferencedAsync(scope, code, ct);
}

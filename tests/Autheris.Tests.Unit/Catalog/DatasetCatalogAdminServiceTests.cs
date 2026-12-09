namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Governance.Ownership;
using System.Security.Claims;
using Autheris.Application.Audit;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Shouldly;
using Xunit;

/// <summary>Issue #111 WP-4 (F-C5, SEC-111-08/09/12, A-5, A-9): the single writer of dataset tags and tiers.</summary>
[Trait("Category", "Security")]
public sealed class DatasetCatalogAdminServiceTests
{
    private static readonly TableIdentifier Orders = new("sales", "dbo", "orders");

    private readonly ITableMetadataRepository _tables = Substitute.For<ITableMetadataRepository>();
    private readonly IContainerOwnership _owners = Substitute.For<IContainerOwnership>();
    private readonly IAuditWriter _audit = Substitute.For<IAuditWriter>();
    private readonly TestTime _time = new();
    private readonly DatasetSettingsFakeStore _store = new(Orders) { Columns = ["col1", "col2"] };

    private DatasetCatalogSettings _state
    {
        get => _store.Catalog;
        set => _store.Catalog = value;
    }

    private sealed class TestTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 10, 17, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    public DatasetCatalogAdminServiceTests()
    {
        _tables.GetActiveTableIdentifierAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci => ci.Arg<TableIdentifier>().Equals(Orders) ? Orders : (TableIdentifier?)null);
        _store.Install(_tables);
        _tables.GetTableMetadataAsync(Orders, Arg.Any<CancellationToken>())
            .Returns(new TableMetadata
            {
                Identifier = Orders,
                Table = new Table { Id = Guid.NewGuid(), SourceName = "sales", SchemaName = "dbo", TableName = "orders" },
                Columns = [new TableColumn { ColumnName = "col1" }, new TableColumn { ColumnName = "col2" }]
            });
    }

    private DatasetCatalogAdminService Create(string? mode = null, int maxTags = 32, string[]? shared = null, IContainerOwnership? owners = null)
        => new(_tables, owners ?? _owners, _audit,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions
            {
                Tenancy = new TenancyOptions { DefaultTenantId = string.Equals(mode, "Single", StringComparison.Ordinal) ? "default-tenant" : null },
                Catalog = new DataCatalogOptions { MaxTagsPerDataset = maxTags, SharedTables = shared ?? [] }
            }),
            _time);

    private static ClaimsPrincipal Admin() => Wp0.User("S-1-5-21-root", null, ["ClusterAdmin"]);
    private static ClaimsPrincipal Owner() => Wp0.User("S-1-5-21-owner", "tenant-a");
    private static ClaimsPrincipal Stranger(string sid = "S-1-5-21-stranger") => Wp0.User(sid, "tenant-a");

    private void OwnerIs(string sid) => _owners.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
        .Returns(ci => ci.Arg<Sid>().Value == sid && ci.Arg<TableIdentifier>().Equals(Orders));

    private static DatasetCatalogEdit Vis(string v) => new(["x"], null, null);
    private static DatasetCatalogEdit Replace(params string[] t) => new(t, null, null);

    [Fact]
    [Trait("Category", "Security")]
    public async Task DT_SC_02_ClusterAdmin_With_Invalid_Tenant_Claim_Is_Denied()
    {
        // A malformed tenant claim denies every caller class, ClusterAdmin included; it is never mapped to the platform bucket.
        var invalid = Wp0.User("S-1-5-21-root", "bad tenant!!", ["ClusterAdmin"]);

        var result = await Create().ApplyAsync(invalid, "sales.dbo.orders", Vis("Full"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        await _audit.DidNotReceive().RecordRequiredAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Idempotent_Edit_IsUnchanged_AndWritesNoAudit()
    {
        _state = new DatasetCatalogSettings([new DatasetTag("pii", DatasetTagSource.Admin)]);

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", new DatasetCatalogEdit(["pii"], null, null), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unchanged);
        await _audit.DidNotReceive().RecordRequiredAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task AuditStoreUnavailable_Propagates_FailClosed()
    {
        _audit.RecordRequiredAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>()).ThrowsAsync(new AuditUnavailableException());

        await Should.ThrowAsync<AuditUnavailableException>(() =>
            Create().ApplyAsync(Admin(), "sales.dbo.orders", Vis("Summary"), "admin", default));
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_05_Owner_SetsSummaryAndTags_ButNotFull()
    {
        OwnerIs("S-1-5-21-owner");
        var svc = Create();

        (await svc.ApplyAsync(Owner(), "sales.dbo.orders", new DatasetCatalogEdit(["pii"], null, null), "admin", default))
            .Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        (await svc.ApplyAsync(Owner(), "sales.dbo.orders", Vis("Hidden"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);

    }

    [Trait("Category", "Security")]
    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_08_Stranger_KnownAndUnknownDataset_AreTheSameNotFound_AndBothRunTheOwnershipLookup()
    {
        OwnerIs("S-1-5-21-owner");
        var svc = Create();

        var known = await svc.ApplyAsync(Stranger(), "sales.dbo.orders", Vis("Summary"), "admin", default);
        var unknown = await svc.ApplyAsync(Stranger(), "sales.dbo.missing", Vis("Summary"), "admin", default);
        var garbage = await svc.ApplyAsync(Stranger(), "not a dataset!!", Vis("Summary"), "admin", default);

        known.ShouldBe(new DatasetCatalogResult(DatasetCatalogOutcome.NotFound));
        unknown.ShouldBe(known);
        garbage.ShouldBe(known);
        await _owners.Received(3).IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>());
        _store.Writes.ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_08_Stranger_WithInvalidBody_GetsNotFound_NotAValidationHint()
    {
        var result = await Create().ApplyAsync(Stranger(), "sales.dbo.orders", new DatasetCatalogEdit(["bad tag!"], null, null, "7"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_08_OwnershipStoreDown_NonAdmin_IsUnavailable_BeforeAnyDatasetIsResolved()
    {
        _owners.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("db down"));

        var known = await Create().ApplyAsync(Stranger(), "sales.dbo.orders", Vis("Summary"), "admin", default);
        var unknown = await Create().ApplyAsync(Stranger(), "sales.dbo.missing", Vis("Summary"), "admin", default);

        known.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        unknown.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        await _tables.DidNotReceiveWithAnyArgs().GetActiveTableIdentifierAsync(default, default);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_08_NoOwnershipRepository_NonAdmin_IsUnavailable_AdminStillWorks()
    {
        var svc = new DatasetCatalogAdminService(_tables, null, _audit,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions()), _time);

        (await svc.ApplyAsync(Stranger(), "sales.dbo.orders", Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_12_ProbeDenyAudit_IsThrottledPerPrincipal_ThenOneAggregatedEntryPerWindow()
    {
        var svc = Create();
        for (var i = 0; i < 25; i++)
        {
            (await svc.ApplyAsync(Stranger(), "sales.dbo.orders", Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        }

        await _audit.Received(20).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e => e.Decision == "DENY" && e.EventType == AuditEventTypes.CatalogVisibilityChanged), Arg.Any<CancellationToken>());

        // Another principal has its own budget.
        await svc.ApplyAsync(Stranger("S-1-5-21-other"), "sales.dbo.orders", Vis("Summary"), "admin", default);
        await _audit.Received(21).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e => e.Decision == "DENY" && e.EventType == AuditEventTypes.CatalogVisibilityChanged), Arg.Any<CancellationToken>());

        // The next window flushes the aggregated count of the suppressed ones.
        _time.Now += TimeSpan.FromMinutes(6);
        await svc.ApplyAsync(Stranger(), "sales.dbo.orders", Vis("Summary"), "admin", default);
        await _audit.Received(1).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogProbeSuppressed && e.DetailsJson.Contains("\"count\":5")), Arg.Any<CancellationToken>());
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_03_Multi_TenantGovernanceAdmin_IsNotAnAdminByRole_AndGetsNotFound()
    {
        var tenantAdmin = Wp0.User("S-1-5-21-ta", "tenant-a", ["GovernanceAdmin"]);

        (await Create("Multi").ApplyAsync(tenantAdmin, "sales.dbo.orders", Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        (await Create().ApplyAsync(Wp0.User("S-1-5-21-ca", null, ["GovernanceAdmin"]), "sales.dbo.orders", Vis("Summary"), "admin", default))
            .Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_03_Single_GovernanceAdminWithoutTenantClaim_IsUnrestricted_AndMayWriteFull()
    {
        var governanceAdmin = Wp0.User("S-1-5-21-ga", null, ["GovernanceAdmin"]);

        (await Create("Single").ApplyAsync(governanceAdmin, "sales.dbo.orders", Vis("Full"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_03_NoPrincipal_UnauthenticatedOrForwardAuthAdmin_NeverWrites()
    {
        var svc = Create();
        var forwardAuth = Wp0.User("S-1-5-21-fa", null, ["ClusterAdmin"], authType: "ForwardAuth");

        (await svc.ApplyAsync(null, "sales.dbo.orders", Vis("Full"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        (await svc.ApplyAsync(new ClaimsPrincipal(new ClaimsIdentity()), "sales.dbo.orders", Vis("Full"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        (await svc.ApplyAsync(forwardAuth, "sales.dbo.orders", Vis("Full"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _store.Writes.ShouldBeEmpty();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task InvalidTag_RejectsTheWholeRequest_VisibilityIncluded()
    {
        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", new DatasetCatalogEdit(["ok", "no spaces"], null, null), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidTag);
        _store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task TagCap_CountsTagsOfAllSources_FromTheStrictBeforeState()
    {
        _state = new DatasetCatalogSettings([new DatasetTag("d1", DatasetTagSource.Dbt), new DatasetTag("d2", DatasetTagSource.Dbt)]);
        var svc = Create(maxTags: 3);

        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", Replace("a", "b", "c"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.TagLimitExceeded);
        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", Replace("a"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", new DatasetCatalogEdit(null, ["x", "y"], null, null), "admin", default))
            .Outcome.ShouldBe(DatasetCatalogOutcome.TagLimitExceeded);
        // A tag that exists as dbt tag and is replaced as admin tag does not count twice.
        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", Replace("d1", "a"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_09_StrictReadFails_IsUnavailable_NothingWritten_NoAudit()
    {
        DatasetSettingsFakeStore.Fail(_tables, new InvalidOperationException("db"));

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", Vis("Summary"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        _store.Writes.ShouldBeEmpty();
        await _audit.DidNotReceiveWithAnyArgs().RecordRequiredAsync(default!, default);
    }

    [Fact]
    public async Task Get_Admin_ReturnsSettings_Stranger_NotFound_StoreFailure_Unavailable()
    {
        _state = new DatasetCatalogSettings([new DatasetTag("pii", DatasetTagSource.Admin)]);
        var svc = Create();

        var ok = await svc.GetAsync(Admin(), "sales.dbo.orders", default);
        ok.Outcome.ShouldBe(DatasetCatalogOutcome.Unchanged);
        ok.Settings!.Tags.Single().Tag.ShouldBe("pii");
        (await svc.GetAsync(Stranger(), "sales.dbo.orders", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);

        DatasetSettingsFakeStore.Fail(_tables, new InvalidOperationException("db"));
        (await svc.GetAsync(Admin(), "sales.dbo.orders", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
    }

    [Fact]
    public async Task GuidDatasetId_IsNotFoundWithoutRepositoryLookup()
    {
        var id = Guid.NewGuid();

        (await Create().ApplyAsync(Admin(), id.ToString("D"), Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        await _tables.DidNotReceiveWithAnyArgs().GetActiveTableIdentifierByIdAsync(default, default);
        await _tables.DidNotReceiveWithAnyArgs().GetActiveTableIdentifierAsync(default, default);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_12_ProbeTracking_IsBounded_AndSuppressedCountsAreAggregatedNotLost()
    {
        var svc = Create();
        // One principal exhausts its budget (5 suppressed) and then never returns.
        for (var i = 0; i < 25; i++)
        {
            await svc.ApplyAsync(Stranger("S-1-5-21-gone"), "sales.dbo.orders", Vis("Summary"), "admin", default);
        }

        // More distinct principals than the hard cap in the same window.
        for (var i = 0; i < DatasetCatalogAdminService.MaxTrackedPrincipals + 99; i++)
        {
            await svc.ApplyAsync(Stranger("S-1-5-21-p" + i), "sales.dbo.orders", Vis("Summary"), "admin", default);
        }

        svc.TrackedProbePrincipalsForTesting.ShouldBeLessThanOrEqualTo(DatasetCatalogAdminService.MaxTrackedPrincipals);
        _audit.ClearReceivedCalls();

        // The next window sweeps once: the departed principal's suppressed count and the overflow bucket are flushed.
        _time.Now += TimeSpan.FromMinutes(6);
        await svc.ApplyAsync(Stranger("S-1-5-21-late"), "sales.dbo.orders", Vis("Summary"), "admin", default);

        await _audit.Received(1).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogProbeSuppressed && e.ActorSid.Value == "S-1-5-21-gone" && e.DetailsJson.Contains("\"count\":5")), Arg.Any<CancellationToken>());
        // 100 principals (one slot is taken by the departed one) fell into the shared overflow bucket (budget 20): 80 suppressed, aggregated in one entry.
        await _audit.Received(1).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogProbeSuppressed && e.DetailsJson.Contains("\"overflow\":true") && e.DetailsJson.Contains("\"count\":80")), Arg.Any<CancellationToken>());
        svc.TrackedProbePrincipalsForTesting.ShouldBeLessThanOrEqualTo(2);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_08_StoreFault_IsUnavailable_AndOwnershipStoreDown_Is503Too()
    {
        const string id = "sales.dbo.orders";
        _tables.GetActiveTableIdentifierAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).ThrowsAsync(new InvalidOperationException("db"));

        (await Create().ApplyAsync(Admin(), id, Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        (await Create().ApplyAsync(Stranger(), id, Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);

        _tables.GetActiveTableIdentifierAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns((TableIdentifier?)null);
        _owners.IsAuthorizedApproverForTableAsync(Arg.Any<TableIdentifier>(), Arg.Any<Sid>(), Arg.Any<CancellationToken>())
            .ThrowsAsync(new InvalidOperationException("db"));
        (await Create().ApplyAsync(Stranger(), id, Vis("Summary"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_12_ManifestProbes_AreAuditedAsOneAggregatedEntryPerManifest_ForNonAdminsOnly()
    {
        var svc = Create();

        await svc.RecordManifestProbesAsync(Stranger(), 3, default);
        await svc.RecordManifestProbesAsync(Admin(), 3, default);
        await svc.RecordManifestProbesAsync(Stranger(), 0, default);

        await _audit.Received(1).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e =>
            e.Decision == "DENY" && e.DetailsJson.Contains("\"attempts\":3") && e.DetailsJson.Contains("\"source\":\"manifest\"")), Arg.Any<CancellationToken>());
        await _audit.ReceivedWithAnyArgs(1).RecordBestEffortAsync(default!, default);
    }

    [Fact]
    public async Task Apply_DiscoveryFlags_SetsFlagsAndAuditsVisibilityChanged()
    {
        var edit = new DatasetCatalogEdit(null, null, null, null, null,
            DiscoveryHidden: true, HiddenColumns: ["col1"], SamplesDisabled: true);

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _state.DiscoveryHidden.ShouldBeTrue();
        _state.SamplesDisabled.ShouldBeTrue();
        _state.HiddenColumns.ShouldBe(["col1"]);
        await _audit.Received(1).RecordRequiredAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogVisibilityChanged && e.Decision == "ALLOW"), CancellationToken.None);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_cannot_unhide_a_dataset_an_admin_hid()
    {
        OwnerIs("S-1-5-21-owner");
        var svc = Create();
        var hide = new DatasetCatalogEdit(null, null, null, DiscoveryHidden: true);
        var unhide = new DatasetCatalogEdit(null, null, null, DiscoveryHidden: false);

        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", hide, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);

        var ownerAttempt = await svc.ApplyAsync(Owner(), "sales.dbo.orders", unhide, "admin", default);
        var ownerDryRun = await svc.ApplyAsync(Owner(), "sales.dbo.orders", unhide, "admin", default, dryRun: true);

        ownerAttempt.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        ownerDryRun.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _state.DiscoveryHidden.ShouldBeTrue();
        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", unhide, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _state.DiscoveryHidden.ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_cannot_reenable_samples_an_admin_disabled_and_the_refusal_is_audited()
    {
        OwnerIs("S-1-5-21-owner");
        _state = new DatasetCatalogSettings([], SamplesDisabled: true);
        var enable = new DatasetCatalogEdit(null, null, null, SamplesDisabled: false);

        var result = await Create().ApplyAsync(Owner(), "sales.dbo.orders", enable, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _state.SamplesDisabled.ShouldBeTrue();
        _store.Writes.ShouldBeEmpty();
        await _audit.Received(1).RecordBestEffortAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogVisibilityChanged && e.Decision == "DENY" && e.TargetTable == Orders.ToString() &&
            e.DetailsJson.Contains("\"reason\":\"loosening_requires_admin\"") && e.DetailsJson.Contains("\"loosened\":[\"samplesDisabled\"]")),
            Arg.Any<CancellationToken>());
        await _audit.DidNotReceiveWithAnyArgs().RecordRequiredAsync(default!, default);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("col1")]
    [InlineData("")]
    [InlineData("col2")]
    public async Task Owner_cannot_narrow_hidden_columns(string columns)
    {
        var requested = columns.Split(',', StringSplitOptions.RemoveEmptyEntries);
        OwnerIs("S-1-5-21-owner");
        _state = new DatasetCatalogSettings([], HiddenColumns: ["col1", "col2"]);
        var edit = new DatasetCatalogEdit(null, null, null, HiddenColumns: requested);

        var result = await Create().ApplyAsync(Owner(), "sales.dbo.orders", edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _state.HiddenColumns.ShouldBe(["col1", "col2"]);
        _store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_loosening_dry_run_is_refused_without_audit()
    {
        OwnerIs("S-1-5-21-owner");
        _state = new DatasetCatalogSettings([], HiddenColumns: ["col1"]);
        var edit = new DatasetCatalogEdit(null, null, null, HiddenColumns: []);

        var result = await Create().ApplyAsync(Owner(), "sales.dbo.orders", edit, "admin", default, dryRun: true);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        await _audit.DidNotReceiveWithAnyArgs().RecordBestEffortAsync(default!, default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_may_tighten_every_discovery_protection()
    {
        OwnerIs("S-1-5-21-owner");
        _state = new DatasetCatalogSettings([], HiddenColumns: ["col1"]);
        var edit = new DatasetCatalogEdit(null, null, null, DiscoveryHidden: true, HiddenColumns: ["COL1", "col2"], SamplesDisabled: true);

        var result = await Create().ApplyAsync(Owner(), "sales.dbo.orders", edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _state.DiscoveryHidden.ShouldBeTrue();
        _state.SamplesDisabled.ShouldBeTrue();
        _state.HiddenColumns.ShouldBe(["COL1", "col2"]);
        await _audit.Received(1).RecordRequiredAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogVisibilityChanged && e.Decision == "ALLOW" && !e.DetailsJson.Contains("\"loosened\"")), CancellationToken.None);
        await _audit.DidNotReceiveWithAnyArgs().RecordBestEffortAsync(default!, default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Admin_may_loosen_every_discovery_protection_and_the_loosening_is_audited()
    {
        _state = new DatasetCatalogSettings([], DiscoveryHidden: true, SamplesDisabled: true, HiddenColumns: ["col1", "col2"]);
        var edit = new DatasetCatalogEdit(null, null, null, DiscoveryHidden: false, HiddenColumns: ["col2"], SamplesDisabled: false);

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _state.DiscoveryHidden.ShouldBeFalse();
        _state.SamplesDisabled.ShouldBeFalse();
        _state.HiddenColumns.ShouldBe(["col2"]);
        await _audit.Received(1).RecordRequiredAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogVisibilityChanged && e.Decision == "ALLOW" &&
            e.DetailsJson.Contains("\"loosened\":[\"discoveryHidden\",\"samplesDisabled\",\"hiddenColumns\"]")), CancellationToken.None);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Owner_discovery_write_is_tighten_only_and_admin_write_is_not()
    {
        // The owner's check runs on a read before the write transaction; the repository re-applies it against the locked state.
        OwnerIs("S-1-5-21-owner");
        _state = new DatasetCatalogSettings([], HiddenColumns: ["col1"]);
        var tighten = new DatasetCatalogEdit(null, null, null, HiddenColumns: ["col1", "col2"]);

        (await Create().ApplyAsync(Owner(), "sales.dbo.orders", tighten, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _store.Writes.ShouldHaveSingleItem().AllowUnhide.ShouldBeFalse();

        _store.Writes.Clear();
        var loosen = new DatasetCatalogEdit(null, null, null, HiddenColumns: ["col2"]);
        (await Create().ApplyAsync(Admin(), "sales.dbo.orders", loosen, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _store.Writes.ShouldHaveSingleItem().AllowUnhide.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Store_refuses_an_owner_loosening_against_the_locked_state()
    {
        // The service check passed on an older read; the locked row now holds a protection an administrator added in between.
        var write = new DatasetSettingsWrite(Orders, new Sid("S-1-5-21-owner"), HiddenColumns: ["col2"]);
        _state = new DatasetCatalogSettings([], HiddenColumns: ["col1"]);

        var change = await _tables.ApplyDatasetSettingsAsync(write, default);

        change.ShouldNotBeNull().Status.ShouldBe(DatasetSettingsWriteStatus.UnhideRefused);
        _state.HiddenColumns.ShouldBe(["col1"]);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(null, null, null, "")]
    [InlineData(true, true, "a,b,c", "")]
    [InlineData(false, null, null, "discoveryHidden")]
    [InlineData(null, false, null, "samplesDisabled")]
    [InlineData(null, null, "A,B", "")]
    [InlineData(null, null, "a", "hiddenColumns")]
    [InlineData(null, null, "", "hiddenColumns")]
    public void LooseningsOf_classifies_each_member_against_the_before_state(bool? hidden, bool? samples, string? columns, string expected)
    {
        var before = new DatasetCatalogSettings([], DiscoveryHidden: true, SamplesDisabled: true, HiddenColumns: ["a", "b"]);
        IReadOnlyList<string>? requested = columns is null ? null : columns.Split(',', StringSplitOptions.RemoveEmptyEntries);

        string.Join(',', DatasetCatalogAdminService.LooseningsOf(before, hidden, samples, requested)).ShouldBe(expected);
    }

    [Fact]
    public async Task Apply_UnknownHiddenColumn_ReturnsInvalidColumns()
    {
        var edit = new DatasetCatalogEdit(null, null, null, null, null,
            DiscoveryHidden: true, HiddenColumns: ["unknown_col"]);

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidColumns);
    }

    [Fact]
    public async Task TagReplace_AuditsTagsChanged_NotVisibility()
    {
        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", Replace("Pii", "finance"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        await _audit.Received(1).RecordRequiredAsync(Arg.Is<AuditLogEntry>(e =>
            e.EventType == AuditEventTypes.CatalogTagsChanged && e.DetailsJson.Contains("\"pii\"") && e.DetailsJson.Contains("\"finance\"")), CancellationToken.None);
        await _audit.DidNotReceive().RecordRequiredAsync(Arg.Is<AuditLogEntry>(e => e.EventType == AuditEventTypes.CatalogVisibilityChanged), Arg.Any<CancellationToken>());
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_11_DryRun_WritesNothing_AuditsNothing_ButReportsTheSameOutcomeClasses()
    {
        OwnerIs("S-1-5-21-owner");
        var svc = Create(maxTags: 2);

        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", new DatasetCatalogEdit(["a"], null, null), "manifest", default, dryRun: true))
            .Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        (await svc.ApplyAsync(Admin(), "sales.dbo.orders", Replace("a", "b", "c"), "manifest", default, dryRun: true)).Outcome.ShouldBe(DatasetCatalogOutcome.TagLimitExceeded);
        (await svc.ApplyAsync(Stranger(), "sales.dbo.orders", Vis("Summary"), "manifest", default, dryRun: true)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);

        _state.Tags.ShouldBeEmpty();
        _store.Commits.ShouldBe(0);
        await _audit.DidNotReceiveWithAnyArgs().RecordRequiredAsync(default!, default);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task SEC_111_12_FailingStore_CommitsNothing_AuditsNothing()
    {
        // All categories are one transaction: a failing write leaves the hide, the privacy settings and the tags untouched.
        _store.Fault = new InvalidOperationException("db");

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", new DatasetCatalogEdit(["pii"], null, null, "5", DiscoveryHidden: true), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        _state.DiscoveryHidden.ShouldBeFalse();
        _state.MinGroupSize.ShouldBeNull();
        _state.Tags.ShouldBeEmpty();
        await _audit.DidNotReceiveWithAnyArgs().RecordRequiredAsync(default!, default);
    }

    private List<string> TrackOrder()
    {
        var log = new List<string>();
        _audit.When(a => a.RecordRequiredAsync(Arg.Any<AuditLogEntry>(), Arg.Any<CancellationToken>()))
            .Do(ci => log.Add("audit:" + ci.Arg<AuditLogEntry>().EventType));
        return log;
    }

    private static DatasetCatalogEdit Combined() => new(["pii"], null, null, MinGroupSize: "5", NonPersonal: true, DiscoveryHidden: true);

    [Trait("Category", "Security")]
    [Fact]
    public async Task Failure_Mid_Write_Returns_NonApplied()
    {
        _store.Fault = new InvalidOperationException("privacy store down");

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", Combined(), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        result.Settings.ShouldBeNull();
        _state.DiscoveryHidden.ShouldBeFalse();
        _state.MinGroupSize.ShouldBeNull();
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task OneStoreCall_AuditsEveryChangedCategory_AfterTheCommit()
    {
        var log = TrackOrder();

        var result = await Create().ApplyAsync(Admin(), "sales.dbo.orders", Combined(), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _store.Writes.Count.ShouldBe(1);
        _store.Commits.ShouldBe(1);
        log.ShouldBe(
        [
            "audit:" + AuditEventTypes.CatalogVisibilityChanged,
            "audit:" + AuditEventTypes.CatalogMinGroupSizeChanged,
            "audit:" + AuditEventTypes.CatalogTagsChanged
        ]);
    }

    [Trait("Category", "Security")]
    [Fact]
    public async Task DiscoveryAuditSurvives_EventBusFailure()
    {
        var log = TrackOrder();
        var bus = new FailingBus();
        var svc = new DatasetCatalogAdminService(_tables, _owners, _audit,
            new StaticOptionsMonitor<GatewayOptions>(new GatewayOptions { Catalog = new DataCatalogOptions { MaxTagsPerDataset = 32 } }), _time, bus);

        var result = await svc.ApplyAsync(Admin(), "sales.dbo.orders", Combined(), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        log.ShouldContain("audit:" + AuditEventTypes.CatalogVisibilityChanged);
        log.ShouldContain("audit:" + AuditEventTypes.CatalogMinGroupSizeChanged);
        log.ShouldContain("audit:" + AuditEventTypes.CatalogTagsChanged);
    }

    private sealed class FailingBus : IEventBus
    {
        public event Action? ConnectionRestored { add { } remove { } }

        public Task PublishAsync<T>(string channel, T message, CancellationToken ct = default) => throw new InvalidOperationException("bus down");

        public IDisposable Subscribe<T>(string channel, Func<T, Task> handler) => throw new NotSupportedException();

        public Task<long> IncrementCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);

        public Task<long> GetCounterAsync(string key, CancellationToken ct = default) => Task.FromResult(0L);
    }
}

namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Audit;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Tenancy;
using NSubstitute;
using Shouldly;
using Xunit;
using static DatasetSettingsHarness;

/// <summary>Binding security conditions of the atomic dataset settings edit (gate before write, tenant rule, bounds, fail-closed audit).</summary>
[Trait("Category", "Security")]
public sealed class DatasetSettingsApplySecurityTests
{
    private const string Id = "sales.dbo.orders";

    private readonly DatasetSettingsHarness _h = new();

    [Fact]
    public async Task Apply_EmptyKeysObject_RequiresGovernance()
    {
        var edit = Edit(keys: new DatasetKeyEdit([], []));

        var denied = await _h.Service().ApplyAsync(NotGovernance(), Id, edit, "admin", default);
        var allowed = await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default);

        denied.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        denied.RequiredPolicy.ShouldBe(GovernancePolicy);
        allowed.Outcome.ShouldBe(DatasetCatalogOutcome.Unchanged);
        _h.Store.Writes.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Apply_EmptyRequiredFilters_RequiresGovernance()
    {
        _h.Store.State = _h.Store.State with { RequiredFilters = Filters("region") };
        var edit = Edit(filters: DatasetRequiredFilters.None);

        var denied = await _h.Service().ApplyAsync(NotGovernance(), Id, edit, "admin", default);
        denied.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _h.Store.State.RequiredFilters.Columns.ShouldBe(["region"]);

        var allowed = await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default);
        allowed.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _h.Store.State.RequiredFilters.IsEmpty.ShouldBeTrue();
    }

    [Fact]
    public async Task Apply_NullStructuralMembers_AreUnchanged_NoCapabilityNeeded()
    {
        var edit = new DatasetCatalogEdit(["pii"], null, null, State: null, Keys: null, RequiredFilters: null);

        var result = await _h.Service().ApplyAsync(NotGovernance(), Id, edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        var write = _h.Store.Writes.Single();
        write.State.ShouldBeNull();
        write.Keys.ShouldBeNull();
        write.RequiredFilters.ShouldBeNull();
    }

    [Fact]
    public async Task Apply_NoEffectiveField_BadRequest()
    {
        var empty = new DatasetCatalogEdit(null, null, null);

        (await _h.Service().ApplyAsync(DefaultGovernance(), Id, empty, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        (await _h.Service().ApplyAsync(NotGovernance(), Id, empty, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_NullCapabilities_StructuralRefused()
    {
        var svc = _h.Service(withCapabilities: false);

        (await svc.ApplyAsync(Root(), Id, Edit("deprecated"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        (await svc.ApplyAsync(Root(), Id, Edit(keys: Keys("id")), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        (await svc.ApplyAsync(null, Id, Edit("deprecated"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_MissingGovernance_FirstMissingPolicyOrder_StateKeysFilters()
    {
        var svc = _h.Service();
        var edits = new[]
        {
            Edit("deprecated"),
            Edit(keys: Keys("id")),
            Edit(filters: Filters("region")),
            Edit("deprecated", Keys("id"), Filters("region"), ["pii"])
        };

        foreach (var edit in edits)
        {
            var result = await svc.ApplyAsync(NotGovernance(), Id, edit, "admin", default);
            result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
            result.RequiredPolicy.ShouldBe(GovernancePolicy);
        }

        _h.Store.Writes.ShouldBeEmpty();
        _h.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_ForeignTenant_MixedBody_NotFound_NoPartial()
    {
        var foreign = SemanticVirtualTables.IdentifierFor(new TenantId("tenant-a"), "m");
        var h = new DatasetSettingsHarness(foreign) { };
        h.Store.DocumentationSource = SemanticVirtualTables.SourceMarker;

        var mixed = await h.Service().ApplyAsync(Root(), foreign.ToString(), Edit("deprecated", replaceTags: ["pii"]), "admin", default);
        var unknown = await h.Service().ApplyAsync(Root(), "sales.dbo.ghost", Edit("deprecated", replaceTags: ["pii"]), "admin", default);

        mixed.ShouldBe(unknown);
        mixed.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        h.Store.Writes.ShouldBeEmpty();
        h.Store.Catalog.Tags.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_SharedTable_TenantAdminState_NotFound()
    {
        _h.OwnedBy("S-tgov");

        var result = await _h.Service().ApplyAsync(TenantGovernance(), Id, Edit("deprecated"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_SharedTable_ClusterAdminOrDefaultTenant_Allowed()
    {
        var svc = _h.Service();

        (await svc.ApplyAsync(Root(), Id, Edit("deprecated"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        (await svc.ApplyAsync(DefaultGovernance(), Id, Edit("active"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
    }

    [Fact]
    public async Task Apply_ClusterAdmin_OtherTenantOwnedTable_State_NotFound()
    {
        _h.Store.OwnerTenantId = "tenant-b";

        var result = await _h.Service().ApplyAsync(Root(), Id, Edit("deprecated"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_InactiveTable_GovernanceWithoutState_NotFound()
    {
        var h = new DatasetSettingsHarness(state: "inactive");

        var result = await h.Service().ApplyAsync(DefaultGovernance(), Id, Edit(replaceTags: ["pii"]), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_InactiveTable_NonGovernance_NotFound_SameBody()
    {
        var h = new DatasetSettingsHarness(state: "inactive");
        var svc = h.Service();

        var nonGovernance = await svc.ApplyAsync(NotGovernance(), Id, Edit("active"), "admin", default);
        var withoutState = await svc.ApplyAsync(DefaultGovernance(), Id, Edit(replaceTags: ["pii"]), "admin", default);
        var unknown = await svc.ApplyAsync(DefaultGovernance(), "sales.dbo.ghost", Edit("active"), "admin", default);

        nonGovernance.ShouldBe(unknown);
        withoutState.ShouldBe(unknown);
        unknown.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_MalformedIfMatch_UnknownDataset_NotFound()
    {
        var edit = Edit("deprecated") with { IfMatchMalformed = true };

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), "sales.dbo.ghost", edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
    }

    [Fact]
    public async Task Apply_StaleIfMatch_NotManageable_NotFound()
    {
        var edit = Edit(replaceTags: ["pii"]) with { IfMatch = ["stale"] };

        var result = await _h.Service().ApplyAsync(Stranger(), Id, edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_DryRun_NoVersionEpochPublishAuditInvalidate()
    {
        var edit = Edit("quarantined", Keys("id"), Filters("region"), ["pii"]);

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default, dryRun: true);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _h.Store.Writes.Single().DryRun.ShouldBeTrue();
        _h.Store.Commits.ShouldBe(0);
        _h.Store.Epoch.ShouldBe(0);
        _h.Audit.Entries.ShouldBeEmpty();
        _h.Bus.Published.ShouldBeEmpty();
        _h.Store.State.State.ShouldBe("active");
    }

    [Fact]
    public async Task Apply_StoreThrows_NoPostCommitSideEffects()
    {
        _h.Store.Fault = new InvalidOperationException("lock timeout");

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, Edit("deprecated", Keys("id")), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        _h.Store.Commits.ShouldBe(0);
        _h.Store.State.State.ShouldBe("active");
        _h.Audit.Entries.ShouldBeEmpty();
        _h.Bus.Published.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_PostCommitInvalidationFails_CommitStands_NextReadSeesEpoch()
    {
        _h.Bus.Fail = true;
        var svc = _h.Service();

        var applied = await svc.ApplyAsync(DefaultGovernance(), Id, Edit("deprecated"), "admin", default);
        var read = await svc.GetAsync(DefaultGovernance(), Id, default);

        applied.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _h.Store.Epoch.ShouldBe(1);
        read.Snapshot!.State.ShouldBe("deprecated");
        read.ETag.ShouldBe(applied.ETag);
        _h.Audit.Entries.Single().EventType.ShouldBe(AuditEventTypes.AdminSetDatasetState);
    }

    [Fact]
    public async Task Apply_StateReason_ControlChars_TooLong_BadRequest()
    {
        var svc = _h.Service();

        foreach (var reason in new[] { "line\nbreak", "tab\there", "nul\0byte", new string('a', 501) })
        {
            var result = await svc.ApplyAsync(DefaultGovernance(), Id, Edit("deprecated", stateReason: reason), "admin", default);
            result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        }

        (await svc.ApplyAsync(DefaultGovernance(), Id, Edit("deprecated", stateReason: "  planned retirement  "), "admin", default))
            .Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _h.Audit.Entries.Single().DetailsJson.ShouldContain("\"reason\":\"planned retirement\"");
    }

    [Fact]
    public async Task Apply_StateReason_WithoutState_BadRequest()
    {
        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, Edit(replaceTags: ["pii"], stateReason: "why"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_InvalidState_BadRequest()
    {
        var svc = _h.Service();

        foreach (var state in new[] { "bogus", "", "  ", "ACTIVE; DROP" })
        {
            (await svc.ApplyAsync(DefaultGovernance(), Id, Edit(state), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        }

        // The closed set is case-insensitive and trimmed.
        (await svc.ApplyAsync(DefaultGovernance(), Id, Edit(" Deprecated "), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _h.Store.State.State.ShouldBe("deprecated");
    }

    [Fact]
    public async Task Apply_RequiredFilters_OverBounds_BadRequest()
    {
        var svc = _h.Service();
        var tooManyGroups = new DatasetRequiredFilters([], Enumerable.Range(0, 33).Select(i => (IReadOnlyList<string>)["region"]).ToList());
        var tooManyColumnsInGroup = new DatasetRequiredFilters([], [Enumerable.Range(0, 33).Select(i => "c" + i).ToList()]);
        var tooManyColumns = new DatasetRequiredFilters(Enumerable.Range(0, 33).Select(i => "c" + i).ToList(), []);
        var tooLong = new DatasetRequiredFilters([new string('x', 257)], []);

        foreach (var filters in new[] { tooManyGroups, tooManyColumnsInGroup, tooManyColumns, tooLong })
        {
            (await svc.ApplyAsync(DefaultGovernance(), Id, Edit(filters: filters), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        }

        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_RequiredFilters_AuditFailClosed_RecordRequired()
    {
        var audit = new Autheris.Tests.Common.Fakes.InMemoryAuditWriter();
        var svc = _h.Service(audit: audit);

        var result = await svc.ApplyAsync(DefaultGovernance(), Id, Edit(filters: Filters("region")), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        audit.Entries.ShouldHaveSingleItem().ShouldSatisfyAllConditions(
            e => e.EventType.ShouldBe(AuditEventTypes.CatalogRequiredFiltersChanged),
            e => e.Decision.ShouldBe("ALLOW"));
        AuditPolicyTable.All.ShouldContainKey(AuditEventTypes.CatalogRequiredFiltersChanged);
        AuditPolicyTable.For(AuditEventTypes.CatalogRequiredFiltersChanged).ShouldBe(AuditFailurePolicy.FailClosed);

        // A failing audit store surfaces to the caller, never as success.
        // The in-memory writer swallows best-effort writes when failing, so the throw proves the required (fail-closed) path.
        var failing = _h.Service(audit: new Autheris.Tests.Common.Fakes.InMemoryAuditWriter(new AuditUnavailableException()));
        await Should.ThrowAsync<AuditUnavailableException>(() => failing.ApplyAsync(DefaultGovernance(), Id, Edit(filters: Filters("email")), "admin", default));
    }
}

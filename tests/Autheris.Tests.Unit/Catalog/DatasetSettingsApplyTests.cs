namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Events;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using NSubstitute;
using Shouldly;
using Xunit;
using static DatasetSettingsHarness;

/// <summary>The atomic dataset settings edit: one store call, whole-request authorization, entity tag, audit per changed category.</summary>
public sealed class DatasetSettingsApplyTests
{
    private const string Id = "sales.dbo.orders";

    private readonly DatasetSettingsHarness _h = new();

    [Fact]
    public async Task Apply_StateKeysFilters_IssuesOneStoreCall()
    {
        var edit = Edit("deprecated", new DatasetKeyEdit(["id"], [new TableIndexDefinition("ix_region", ["region"], false)]), Filters("region"));

        var result = await _h.Service().ApplyAsync(Root(), Id, edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        _h.Store.Writes.Count.ShouldBe(1);
        var write = _h.Store.Writes.Single();
        write.State.ShouldBe("deprecated");
        write.Keys!.PrimaryKey.ShouldBe(["id"]);
        write.RequiredFilters!.Columns.ShouldBe(["region"]);
        result.Snapshot!.State.ShouldBe("deprecated");
        result.ETag.ShouldBe(_h.Store.ETag);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_MissingGovernance_ForStructuralField_Forbidden_WithRequiredPolicy_NoStoreCall()
    {
        var result = await _h.Service().ApplyAsync(NotGovernance(), Id, Edit("quarantined"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        result.RequiredPolicy.ShouldBe(GovernancePolicy);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_OwnerWithCatalogAndStateFields_Forbidden_NothingWritten()
    {
        _h.OwnedBy("S-owner");

        var result = await _h.Service().ApplyAsync(OwnerOnly(), Id, Edit("deprecated", replaceTags: ["pii"]), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _h.Store.Writes.ShouldBeEmpty();
        _h.Store.Catalog.Tags.ShouldBeEmpty();
        _h.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_StaleIfMatch_PreconditionFailed_NoAudit()
    {
        var edit = Edit("deprecated") with { IfMatch = ["stale"] };

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.PreconditionFailed);
        _h.Store.State.State.ShouldBe("active");
        _h.Store.Commits.ShouldBe(0);
        _h.Audit.Entries.ShouldBeEmpty();
        _h.Bus.Published.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_MatchingIfMatch_Applies()
    {
        var edit = Edit("deprecated") with { IfMatch = [_h.Store.ETag] };

        (await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_UnauthorizedWithStaleIfMatch_Forbidden_Not412()
    {
        var edit = Edit("deprecated") with { IfMatch = ["stale"] };

        var result = await _h.Service().ApplyAsync(NotGovernance(), Id, edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_MalformedIfMatch_AfterAuthorization_PreconditionFailed()
    {
        var edit = Edit("deprecated") with { IfMatchMalformed = true };

        (await _h.Service().ApplyAsync(NotGovernance(), Id, edit, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Forbidden);
        (await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.PreconditionFailed);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_InvalidState_WithMalformedIfMatch_InvalidRequest_ValidationBeforePrecondition()
    {
        var edit = Edit("bogus") with { IfMatchMalformed = true };

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, edit, "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidRequest);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_InactiveDataset_StateByGovernance_Resolves()
    {
        var h = new DatasetSettingsHarness(state: "inactive");

        var result = await h.Service().ApplyAsync(DefaultGovernance(), Id, Edit("active"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        h.Store.State.State.ShouldBe("active");
        h.Store.Writes.Single().IncludeInactive.ShouldBeTrue();
        h.Bus.Published.OfType<DatasetStateChangedEvent>().Single().NewState.ShouldBeTrue();
    }

    [Fact]
    public async Task Apply_InactiveDataset_CatalogOnly_NotFound()
    {
        var h = new DatasetSettingsHarness(state: "inactive");

        var result = await h.Service().ApplyAsync(DefaultGovernance(), Id, Edit(replaceTags: ["pii"]), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_ForeignTenantTable_Structural_NotFound_IdenticalBody()
    {
        _h.Store.OwnerTenantId = "tenant-b";
        var svc = _h.Service();

        var foreign = await svc.ApplyAsync(Root(), Id, Edit("deprecated"), "admin", default);
        var unknown = await svc.ApplyAsync(Root(), "sales.dbo.ghost", Edit("deprecated"), "admin", default);

        foreign.ShouldBe(unknown);
        foreign.Outcome.ShouldBe(DatasetCatalogOutcome.NotFound);
        _h.Store.Writes.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Apply_DryRun_ReturnsAfterAndETag_NoAudit_NoEvents()
    {
        var before = _h.Store.ETag;

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, Edit("quarantined", filters: Filters("region")), "admin", default, dryRun: true);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Applied);
        result.Snapshot!.State.ShouldBe("quarantined");
        result.Snapshot.RequiredFilters.Columns.ShouldBe(["region"]);
        result.ETag.ShouldNotBe(before);
        _h.Store.ETag.ShouldBe(before);
        _h.Store.Commits.ShouldBe(0);
        _h.Audit.Entries.ShouldBeEmpty();
        _h.Bus.Published.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_AuditsOnlyChangedCategories_CorrectEventTypes()
    {
        var svc = _h.Service();
        var admin = DefaultGovernance();

        await svc.ApplyAsync(admin, Id, Edit("deprecated"), "admin", default);
        _h.Audit.Entries.Select(e => e.EventType).ShouldBe([AuditEventTypes.AdminSetDatasetState]);

        // The same edit again changes nothing and audits nothing.
        (await svc.ApplyAsync(admin, Id, Edit("deprecated"), "admin", default)).Outcome.ShouldBe(DatasetCatalogOutcome.Unchanged);
        _h.Audit.Entries.Count.ShouldBe(1);

        await svc.ApplyAsync(admin, Id, Edit(keys: Keys("id")), "admin", default);
        await svc.ApplyAsync(admin, Id, Edit(filters: Filters("region")), "admin", default);
        await svc.ApplyAsync(admin, Id, Edit(replaceTags: ["pii"]), "admin", default);

        _h.Audit.Entries.Select(e => e.EventType).ShouldBe(
        [
            AuditEventTypes.AdminSetDatasetState,
            AuditEventTypes.CatalogKeyDefinitionChanged,
            AuditEventTypes.CatalogRequiredFiltersChanged,
            AuditEventTypes.CatalogTagsChanged
        ]);
        _h.Audit.Entries.ShouldAllBe(e => e.Decision == "ALLOW");
    }

    [Fact]
    public async Task Apply_StoreNotSupported_Unavailable()
    {
        DatasetSettingsFakeStore.Fail(_h.Tables, new NotSupportedException());

        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, Edit("deprecated"), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.Unavailable);
        _h.Audit.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task Apply_UnknownRequiredFilterColumn_InvalidColumns()
    {
        var result = await _h.Service().ApplyAsync(DefaultGovernance(), Id, Edit(filters: Filters("region", "nope")), "admin", default);

        result.Outcome.ShouldBe(DatasetCatalogOutcome.InvalidColumns);
        _h.Store.Writes.ShouldBeEmpty();
    }
}

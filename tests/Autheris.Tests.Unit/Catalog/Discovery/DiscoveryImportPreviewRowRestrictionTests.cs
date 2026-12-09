namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Security;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1675 (review of PR #1678): the import-sample preview holds real, unfiltered rows of the whole table. A denied decision carries
/// no row state, so a caller denied by a mandatory Virtual Filter used to receive every imported row while a caller who passed it got none.
/// A caller without access now receives the preview only when the table's configuration restricts no reader's rows; otherwise, or when
/// that cannot be determined, the answer is the same as for a table without samples.
/// </summary>
[Trait("Category", "Security")]
public sealed class DiscoveryImportPreviewRowRestrictionTests
{
    private const string Canary = "CANARY_IMPORT_1675";
    private static readonly TenantId TenantA = new("tenant-a");

    [Fact]
    public async Task Caller_denied_by_mandatory_virtual_filter_gets_no_import_preview()
    {
        var snapshot = Snapshot(new VirtualFilterAccessProfile
        {
            Name = "region-profile",
            TenantId = TenantA,
            Scope = "sales.dbo.*",
            GranteeType = GranteeType.Group,
            GranteeSid = new Sid("S-GROUP-EU"),
            Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = "region", ObjectKinds = FilterObjectKinds.Relation }]
        });
        var probe = new TableRowRestrictionProbe(new FixedSnapshotProvider(snapshot), new FakeDiscoveryConsentRepository());

        await AssertNoPreviewAsync(probe, id => TableAccessDecision.Denied(id, "Denied by virtual filters."));
    }

    [Fact]
    public async Task Denied_caller_on_table_with_hard_row_policy_gets_no_import_preview()
    {
        var snapshot = Snapshot(new VirtualFilterAccessProfile
        {
            Name = "hard-tenant",
            TenantId = TenantA,
            Scope = "finance.*.*",
            GranteeType = GranteeType.Group,
            GranteeSid = new Sid("S-GROUP-ALL"),
            Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = "tenant_match", TargetPattern = "sales.dbo.orders", ObjectKinds = FilterObjectKinds.Relation }]
        });
        var probe = new TableRowRestrictionProbe(new FixedSnapshotProvider(snapshot), new FakeDiscoveryConsentRepository());

        await AssertNoPreviewAsync(probe, id => TableAccessDecision.Denied(id, "Denied by hard row policy.") with { DenialKind = TableAccessDenialKind.Policy });
    }

    [Theory]
    [InlineData("row-filter")]
    [InlineData("row-scope")]
    [InlineData("pattern-row-filter")]
    [InlineData("access-profile-row-scope")]
    public async Task Denied_caller_on_table_with_row_filtered_grants_gets_no_import_preview(string kind)
    {
        var consents = new FakeDiscoveryConsentRepository();
        FakeAccessProfiles? profiles = null;
        var rowFilter = new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = "\"EU\"" };
        var rowScope = new GrantRowScopeEntry("sales_region", new Dictionary<string, JsonElement> { ["region"] = JsonSerializer.SerializeToElement("EU") });
        switch (kind)
        {
            case "row-filter":
                consents.TablePages.Add([Grant(c => c.RowFilters = [rowFilter])]);
                break;
            case "row-scope":
                consents.TablePages.Add([Grant(c => c.RowScope = [rowScope])]);
                break;
            case "pattern-row-filter":
                consents.PatternConsents.Add(new Consent
                {
                    TenantId = TenantA,
                    ObjectPattern = "sales.dbo.*",
                    GranteeSid = new Sid("S-OTHER"),
                    ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
                    ValidTo = DateTimeOffset.UtcNow.AddDays(30),
                    RowFilters = [rowFilter]
                });
                break;
            default:
                profiles = new FakeAccessProfiles(new AccessProfile
                {
                    ProfileId = "p1",
                    Name = "eu-readers",
                    TenantId = TenantA,
                    TargetTables = ["sales.dbo.orders"],
                    RowScope = [rowScope]
                });
                break;
        }

        var probe = new TableRowRestrictionProbe(new FixedSnapshotProvider(VirtualFilterSnapshot.Empty), consents, profiles);

        await AssertNoPreviewAsync(probe, id => TableAccessDecision.Denied(id, "No consent."));
    }

    [Theory]
    [InlineData("no-probe")]
    [InlineData("no-snapshot-provider")]
    [InlineData("snapshot-failure")]
    [InlineData("grant-scan-budget")]
    public async Task Undeterminable_row_restriction_withholds_import_preview(string kind)
    {
        ITableRowRestrictionProbe? probe = kind switch
        {
            "no-probe" => null,
            "no-snapshot-provider" => new TableRowRestrictionProbe(null, new FakeDiscoveryConsentRepository()),
            "snapshot-failure" => new TableRowRestrictionProbe(new FixedSnapshotProvider(null), new FakeDiscoveryConsentRepository()),
            _ => new TableRowRestrictionProbe(new FixedSnapshotProvider(VirtualFilterSnapshot.Empty), UnfilteredPages(TableRowRestrictionProbe.MaxConsentPages + 1))
        };

        await AssertNoPreviewAsync(probe, id => TableAccessDecision.Denied(id, "No consent."));
    }

    [Fact]
    public async Task Unrestricted_table_keeps_import_preview_for_denied_caller()
    {
        var unrelated = Snapshot(new VirtualFilterAccessProfile
        {
            Name = "finance-only",
            TenantId = TenantA,
            Scope = "finance.*.*",
            GranteeType = GranteeType.Group,
            GranteeSid = new Sid("S-GROUP-FIN"),
            Status = FilterApprovalStatus.Active,
            Bindings = [new FilterBinding { FilterName = "region", ObjectKinds = FilterObjectKinds.Relation }]
        });
        var probe = new TableRowRestrictionProbe(new FixedSnapshotProvider(unrelated), UnfilteredPages(2));
        var (service, discovery, audit, table) = Create(probe, id => TableAccessDecision.Denied(id, "No consent."));
        var user = DiscoveryTestBuilder.User("S-USER", "tenant-a");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());
        res.Payload!.Available.ShouldBeTrue();
        res.Payload.Samples.Count.ShouldBe(2);
        res.Payload.Samples[0]["note"].ShouldBe(Canary);
        audit.Entries.ShouldContain(e => e.EventType == AuditEventTypes.MetadataSampleRead);

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        obj!.SamplesAvailable.ShouldBeTrue();
    }

    private static async Task AssertNoPreviewAsync(ITableRowRestrictionProbe? probe, Func<TableIdentifier, TableAccessDecision> decide)
    {
        var (service, discovery, audit, table) = Create(probe, decide);
        var user = DiscoveryTestBuilder.User("S-USER", "tenant-a");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());
        res.Outcome.ShouldBe(DiscoveryArtifactOutcome.Ok);
        res.ErrorCode.ShouldBeNull();
        res.Payload!.Available.ShouldBeFalse();
        res.Payload.Samples.ShouldBeEmpty();
        JsonSerializer.Serialize(res.Payload).ShouldNotContain(Canary, Case.Sensitive);
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.MetadataSampleRead);

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user));
        obj!.SamplesAvailable.ShouldBeFalse();
    }

    private static (DiscoveryArtifactService Service, DiscoveryService Discovery, FakeAuditWriter Audit, TableMetadata Table) Create(
        ITableRowRestrictionProbe? probe,
        Func<TableIdentifier, TableAccessDecision> decide)
    {
        var tables = new FakeDiscoveryTableRepository();
        var table = DiscoveryTestBuilder.MakeTable(
            "sales", "orders", ownerTenantId: "tenant-a", columns: [("id", false, false), ("note", false, false)]);
        tables.Tables.Add(table);

        var store = new FakeDiscoveryArtifactStore();
        store.ScopedArtifacts[(table.Table.Id, ArtifactProvenance.Import)] = new DiscoveryArtifacts(
            table.Table.Id,
            "tenant-a",
            SamplesJson: $$"""[{"id":1,"note":"{{Canary}}"},{"id":2,"note":"{{Canary}}_2"}]""",
            StatisticsJson: null,
            ContentSha256: "sha",
            UploadedBy: "importer",
            UploadedAt: DateTimeOffset.UtcNow,
            Provenance: ArtifactProvenance.Import);

        var pdp = new FakeAccessDecisionPoint(req => decide(req.Object.Identifier));
        var audit = new FakeAuditWriter();
        var service = new DiscoveryArtifactService(
            tables,
            store,
            new FakeDiscoveryOwnershipRepository(),
            audit,
            new GatewayRoleEvaluator(),
            Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() }),
            Options.Create(new CatalogDiscoveryOptions { Discovery = new CatalogDiscoverySettings { MaxSampleRows = 5 } }),
            decisionPoint: pdp,
            rowRestrictionProbe: probe);
        var discovery = DiscoveryTestBuilder.CreateService(tables: tables, pdp: pdp, artifacts: store, rowRestrictionProbe: probe);
        return (service, discovery, audit, table);
    }

    private static Consent Grant(Action<Consent> configure)
    {
        var consent = new Consent
        {
            TenantId = TenantA,
            TableIdentifier = new TableIdentifier("sales", "dbo", "orders"),
            GranteeSid = new Sid("S-OTHER"),
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
            ValidTo = DateTimeOffset.UtcNow.AddDays(30)
        };
        configure(consent);
        return consent;
    }

    private static FakeDiscoveryConsentRepository UnfilteredPages(int pages)
    {
        var consents = new FakeDiscoveryConsentRepository();
        for (int i = 0; i < pages; i++)
        {
            consents.TablePages.Add([Grant(static _ => { })]);
        }

        return consents;
    }

    private static VirtualFilterSnapshot Snapshot(VirtualFilterAccessProfile profile) => new(1, [], [profile]);

    /// <summary>Serves a fixed snapshot; <c>null</c> simulates a store failure.</summary>
    private sealed class FixedSnapshotProvider(VirtualFilterSnapshot? snapshot) : IVirtualFilterSnapshotProvider
    {
        public ValueTask<VirtualFilterSnapshot> GetAsync(CancellationToken ct = default) =>
            snapshot is null ? throw new InvalidOperationException("store down") : ValueTask.FromResult(snapshot);

        public void Invalidate()
        {
        }
    }

    private sealed class FakeAccessProfiles(params AccessProfile[] profiles) : IAccessProfileRepository
    {
        public Task<IReadOnlyList<AccessProfile>> GetAllProfilesAsync(TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<AccessProfile>>(profiles);

        public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectAsync(TenantId tenantId, string subject, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<AccessProfile?> GetProfileAsync(TenantId tenantId, string profileId, CancellationToken ct = default) => throw new NotSupportedException();

        public Task UpsertProfileAsync(AccessProfile profile, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<bool> DeleteProfileAsync(TenantId tenantId, string profileId, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<AccessProfile>> GetProfilesForSubjectsAsync(
            TenantId tenantId,
            IReadOnlyCollection<string> users,
            IReadOnlyCollection<string> groups,
            IReadOnlyCollection<string> roles,
            CancellationToken ct = default) => throw new NotSupportedException();

        public Task<AccessProfileAssignment> AssignProfileAsync(TenantId tenantId, string profileId, AccessProfileAssignment assignment, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<AccessProfileAssignment> DecideAssignmentAsync(TenantId tenantId, string profileId, Guid assignmentId, bool approve, string actor, string? reason, AuditLogEntry decisionAudit, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<PendingAccessProfileAssignmentPage> ListPendingAssignmentsAsync(TenantId tenantId, int max, PendingAssignmentKey? after, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<AccessProfileAssignment> RenewAssignmentAsync(TenantId tenantId, string profileId, AccessProfileSubjectType subjectType, string subject, DateTimeOffset newExpiresAt, string approvedBy, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> RemoveAssignmentAsync(TenantId tenantId, string profileId, AccessProfileSubjectType subjectType, string subject, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<DeactivatedProfileAssignment>> GetDeactivatedAssignmentsAsync(CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

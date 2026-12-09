namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Security;
using Autheris.Domain.Audit;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1778: governed reads of a table with a tenant column return only the caller's tenant rows (the SQL rewriter adds the tenant
/// predicate; the access decision carries none). Stored samples, the uploaded row count and the value statistics describe every row of the
/// table, so on a table shared by several tenants they would hand tenant A's rows and figures to a caller of tenant B. Such a table counts as
/// row-restricted for every caller: no stored samples (upload or import preview), no row count or size, no value-bearing statistics.
/// </summary>
[Trait("Category", "Security")]
public sealed class DiscoveryTenantColumnSamplesTests
{
    private const string CanaryTenantA = "CANARY_TENANT_A_1778";
    private const long RowCount = 424_242;
    private const long SizeBytes = 31_337_000;
    private const string TopValue = "TOP_VALUE_TENANT_A_1778";

    [Fact]
    public async Task Allowed_caller_of_other_tenant_gets_no_samples_of_shared_tenant_table()
    {
        var (service, discovery, audit, table) = Create(Allowed, ArtifactProvenance.Upload, withTenantColumn: true);
        var user = DiscoveryTestBuilder.User("S-USER-B", "tenant-b");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());

        res.Outcome.ShouldBe(DiscoveryArtifactOutcome.Ok);
        res.ErrorCode.ShouldBeNull();
        res.Payload!.Available.ShouldBeFalse();
        res.Payload.Samples.ShouldBeEmpty();
        JsonSerializer.Serialize(res.Payload).ShouldNotContain(CanaryTenantA, Case.Sensitive);
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.MetadataSampleRead);

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user, new TenantId("tenant-b")));
        obj.ShouldNotBeNull();
        obj!.SamplesAvailable.ShouldBeFalse();
    }

    [Fact]
    public async Task Allowed_caller_of_other_tenant_gets_no_row_count_or_value_statistics()
    {
        var (_, discovery, _, table) = Create(Allowed, ArtifactProvenance.Upload, withTenantColumn: true);
        var user = DiscoveryTestBuilder.User("S-USER-B", "tenant-b");

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user, new TenantId("tenant-b")));

        obj.ShouldNotBeNull();
        obj!.Statistics?.ApproxRowCount.ShouldBeNull();
        obj.Statistics?.SizeBytes.ShouldBeNull();
        var note = obj.Columns.Single(c => c.Name == "note").Statistics;
        if (note is not null)
        {
            note.MinValue.ShouldBeNull();
            note.MaxValue.ShouldBeNull();
            note.TopValues.ShouldBeNull();
            note.ApproxDistinctCount.ShouldBeNull();
        }

        var json = JsonSerializer.Serialize(obj);
        json.ShouldNotContain(TopValue, Case.Sensitive);
        json.ShouldNotContain(RowCount.ToString(System.Globalization.CultureInfo.InvariantCulture), Case.Sensitive);
        json.ShouldNotContain(SizeBytes.ToString(System.Globalization.CultureInfo.InvariantCulture), Case.Sensitive);
    }

    [Fact]
    public async Task Denied_caller_gets_no_import_preview_of_shared_tenant_table()
    {
        // The configuration probe sees no row restriction; the tenant column alone withholds the preview.
        var (service, discovery, audit, table) = Create(
            id => TableAccessDecision.Denied(id, "No consent."), ArtifactProvenance.Import, withTenantColumn: true, probe: new StaticRowRestrictionProbe(false));
        var user = DiscoveryTestBuilder.User("S-USER-B", "tenant-b");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());

        res.Payload!.Available.ShouldBeFalse();
        res.Payload.Samples.ShouldBeEmpty();
        JsonSerializer.Serialize(res.Payload).ShouldNotContain(CanaryTenantA, Case.Sensitive);
        audit.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.MetadataSampleRead);

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user, new TenantId("tenant-b")));
        obj!.SamplesAvailable.ShouldBeFalse();
    }

    [Fact]
    public async Task Allowed_caller_gets_no_import_samples_of_shared_tenant_table()
    {
        var (service, _, _, table) = Create(Allowed, ArtifactProvenance.Import, withTenantColumn: true, probe: new StaticRowRestrictionProbe(false));

        var res = await service.GetSamplesAsync(DiscoveryTestBuilder.User("S-USER-B", "tenant-b"), table.Identifier.ToString());

        res.Payload!.Available.ShouldBeFalse();
        JsonSerializer.Serialize(res.Payload).ShouldNotContain(CanaryTenantA, Case.Sensitive);
    }

    [Fact]
    public async Task Owning_tenant_gets_no_whole_table_samples_of_tenant_table()
    {
        // Stored artifacts are not tenant filtered, so even a caller of the tenant that uploaded them reads only part of the rows through SQL.
        var (service, _, _, table) = Create(Allowed, ArtifactProvenance.Upload, withTenantColumn: true);

        var res = await service.GetSamplesAsync(DiscoveryTestBuilder.User("S-USER-A", "tenant-a"), table.Identifier.ToString());

        res.Payload!.Available.ShouldBeFalse();
    }

    [Fact]
    public void Mapper_treats_tenant_column_table_as_row_restricted()
    {
        var table = Table(withTenantColumn: true);

        DiscoveryAccessMapper.IsRowRestrictedOrUndetermined(table, Allowed(table.Identifier)).ShouldBeTrue();
        DiscoveryAccessMapper.IsRowRestrictedOrUndetermined(Table(withTenantColumn: false), Allowed(table.Identifier)).ShouldBeFalse();
    }

    [Fact]
    public async Task Table_without_tenant_column_keeps_samples_and_statistics()
    {
        var (service, discovery, _, table) = Create(Allowed, ArtifactProvenance.Upload, withTenantColumn: false);
        var user = DiscoveryTestBuilder.User("S-USER-B", "tenant-b");

        var res = await service.GetSamplesAsync(user, table.Identifier.ToString());
        res.Payload!.Available.ShouldBeTrue();

        var obj = await discovery.GetAsync(table.Identifier, DiscoveryTestBuilder.Caller(user, new TenantId("tenant-b")));
        obj!.SamplesAvailable.ShouldBeTrue();
        obj.Statistics!.ApproxRowCount.ShouldBe(RowCount);
        obj.Columns.Single(c => c.Name == "note").Statistics!.TopValues.ShouldNotBeNull();
    }

    private static TableAccessDecision Allowed(TableIdentifier table) => new(
        table,
        IsAllowed: true,
        ColumnAccess: new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = ColumnAccessLevel.Clear,
            ["note"] = ColumnAccessLevel.Clear,
            ["tenant_id"] = ColumnAccessLevel.Clear
        },
        CombinedRowFilterSql: null,
        DeniedReasons: []);

    /// <summary>A shared table (no owning tenant, listed in <c>Catalog:SharedTables</c>), with or without a tenant column.</summary>
    private static TableMetadata Table(bool withTenantColumn) => withTenantColumn
        ? DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: null, columns: [("id", false, false), ("note", false, false), ("tenant_id", false, false)])
        : DiscoveryTestBuilder.MakeTable("sales", "orders", ownerTenantId: null, columns: [("id", false, false), ("note", false, false)]);

    private static (DiscoveryArtifactService Service, DiscoveryService Discovery, FakeAuditWriter Audit, TableMetadata Table) Create(
        Func<TableIdentifier, TableAccessDecision> decide,
        ArtifactProvenance provenance,
        bool withTenantColumn,
        ITableRowRestrictionProbe? probe = null)
    {
        var tables = new FakeDiscoveryTableRepository();
        var table = Table(withTenantColumn);
        tables.Tables.Add(table);

        var store = new FakeDiscoveryArtifactStore();
        store.ScopedArtifacts[(table.Table.Id, provenance)] = new DiscoveryArtifacts(
            table.Table.Id,
            "tenant-a",
            SamplesJson: $$"""[{"id":1,"note":"{{CanaryTenantA}}","tenant_id":"tenant-a"},{"id":2,"note":"{{CanaryTenantA}}_2","tenant_id":"tenant-a"}]""",
            StatisticsJson: provenance == ArtifactProvenance.Import
                ? null
                : JsonSerializer.Serialize(new
                {
                    table = new { approxRowCount = RowCount, sizeBytes = SizeBytes },
                    columns = new Dictionary<string, object>
                    {
                        ["note"] = new { nullable = false, nullRatio = 0.0, approxDistinctCount = 77, minValue = "a", maxValue = "z", topValues = new[] { TopValue } }
                    }
                }),
            ContentSha256: "sha",
            UploadedBy: "owner-a",
            UploadedAt: DateTimeOffset.UtcNow,
            Provenance: provenance);

        var gateway = new GatewayOptions { Tenancy = TenancyShape.Multi.Options(), Catalog = new DataCatalogOptions { SharedTables = ["sales.dbo.orders"] } };
        var pdp = new FakeAccessDecisionPoint(req => decide(req.Object.Identifier));
        var audit = new FakeAuditWriter();
        var service = new DiscoveryArtifactService(
            tables,
            store,
            new FakeDiscoveryOwnershipRepository(),
            audit,
            new GatewayRoleEvaluator(),
            Options.Create(gateway),
            Options.Create(new CatalogDiscoveryOptions { Discovery = new CatalogDiscoverySettings { MaxSampleRows = 5 } }),
            decisionPoint: pdp,
            rowRestrictionProbe: probe);
        var discovery = DiscoveryTestBuilder.CreateService(tables: tables, pdp: pdp, artifacts: store, gatewayOptions: gateway, rowRestrictionProbe: probe);
        return (service, discovery, audit, table);
    }
}

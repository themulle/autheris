namespace Autheris.Modules.Lakehouse.Tests;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Extensions.Lakehouse.Interfaces;
using Autheris.Extensions.Lakehouse.Services;
using Autheris.Modules.Lakehouse.Models;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class IcebergRestCatalogLoadTableIsolationTests
{
    private static ClaimsPrincipal Analyst(string tenant = "tenant-1") =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001"),
            new Claim(ClaimTypes.Name, "analyst@corp.test"),
            new Claim("tenant_id", tenant),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete)
        ], "Bearer"));

    private static TableMetadata LakehouseTable(
        string tenant = "tenant-1",
        string schema = "raw",
        string name = "orders",
        string location = "s3://prod-raw-bucket/tenant-1/raw/orders",
        string? ownerTenantId = null,
        string? tenantColumnName = null,
        params string[] columns) =>
        new()
        {
            Identifier = new TableIdentifier(tenant, schema, name),
            OwnerTenantId = ownerTenantId ?? tenant,
            TenantColumnName = tenantColumnName,
            Table = new Table
            {
                SourceName = tenant,
                SchemaName = schema,
                TableName = name,
                DataSourceType = DataSourceType.LakehouseIceberg,
                Location = location,
                IsActive = true
            },
            Columns = [.. columns.Select(static c => new TableColumn { ColumnName = c, DataType = "string" })]
        };

    private static IcebergRestCatalogFederationService CreateService(
        IcebergTableMetadata loadedMetadata,
        string resolvedLocation,
        GatewayOptions? options = null,
        RecordingAuditRepo? auditRepo = null,
        params TableMetadata[] catalogTables) =>
        new(
            new FakeMetadataReader(resolvedLocation, loadedMetadata),
            new InMemoryTableRepo(catalogTables),
            Options.Create(options ?? new GatewayOptions { Lakehouse = new LakehouseOptions { Enabled = true } }),
            NullLogger<IcebergRestCatalogFederationService>.Instance,
            auditRepo ?? new RecordingAuditRepo(),
            new AllowingPdp(),
            transportGate: new AllowingTransportGate());

    [Fact]
    public async Task LoadTable_SanitizesPhysicalLocationPartitionSpecAndSnapshots()
    {
        var metadata = new IcebergTableMetadata(
            TableUuid: "uuid-1",
            FormatVersion: 2,
            Location: "s3://prod-raw-bucket/tenant-1/raw/orders",
            LastSequenceNumber: 3,
            LastUpdatedMs: 1700000000000,
            CurrentSnapshotId: 901,
            CurrentSchema: new IcebergSchema(0,
            [
                new IcebergField(1, "id", "string", true),
                new IcebergField(2, "amount", "decimal(10,2)", false),
                new IcebergField(99, "secret_ssn", "string", false)
            ]),
            PartitionSpec: new IcebergPartitionSpec(0,
            [
                new IcebergPartitionField(1, 1000, "id", "identity"),
                new IcebergPartitionField(99, 1001, "secret_ssn", "bucket[16]"),
                new IcebergPartitionField(1, 1002, "undeclared_alias", "identity")
            ]),
            Snapshots:
            [
                new IcebergSnapshot(
                    901,
                    1700000000000,
                    "s3://prod-raw-bucket/tenant-1/raw/orders/metadata/snap-901-manifest.avro",
                    new Dictionary<string, string> { ["added-records"] = "500", ["secret_col_stats"] = "leaked" })
            ]);

        var table = LakehouseTable(columns: ["id", "amount"]);
        var service = CreateService(metadata, "s3://prod-raw-bucket/tenant-1/raw/orders/metadata/v3.metadata.json", catalogTables: table);

        var response = await service.LoadTableAsync("tenant-1", "raw", "orders", Analyst());

        response.MetadataLocation.ShouldBe("lakehouse/tenant-1/raw/orders/metadata/v3.metadata.json");
        response.MetadataLocation.ShouldNotContain("s3://");
        response.MetadataLocation.ShouldNotContain("prod-raw-bucket");

        response.Metadata.ShouldNotBeNull();
        response.Metadata!.Location.ShouldBe("lakehouse/tenant-1/raw/orders");
        response.Metadata.CurrentSchema.Fields.Select(f => f.Name).ShouldBe(["id", "amount"]);
        response.Metadata.PartitionSpec.Fields.Select(pf => pf.Name).ShouldBe(["id"]);
        response.Metadata.PartitionSpec.Fields.Count.ShouldBe(1);
        response.Metadata.Snapshots.Count.ShouldBe(1);
        response.Metadata.Snapshots[0].ManifestListLocation.ShouldBe(string.Empty);
        response.Metadata.Snapshots[0].Summary.ShouldBeNull();
    }

    [Fact]
    public async Task LoadTable_WhenTableHasTenantColumnInCatalogOrMetadata_DeniesAccessAndAudits()
    {
        var metadataNoTenant = new IcebergTableMetadata(
            "uuid-1", 2, "s3://lake/tenant-1/raw/orders", 1, 0, 1,
            new IcebergSchema(0, [new IcebergField(1, "id", "string")]),
            new IcebergPartitionSpec(0, []),
            []);

        var audit = new RecordingAuditRepo();
        var explicitTenantColTable = LakehouseTable(tenantColumnName: "org_id", columns: ["id", "org_id"]);
        var svcExplicit = CreateService(metadataNoTenant, "s3://lake/tenant-1/raw/orders/metadata/v1.metadata.json", auditRepo: audit, catalogTables: explicitTenantColTable);

        await Should.ThrowAsync<SecurityException>(() => svcExplicit.LoadTableAsync("tenant-1", "raw", "orders", Analyst()).AsTask());
        audit.Entries.ShouldContain(e => e.EventType == "Iceberg.LoadTable" && e.Decision == "DENY");

        var metadataWithTenantField = metadataNoTenant with
        {
            CurrentSchema = new IcebergSchema(0, [new IcebergField(1, "id", "string"), new IcebergField(2, "tenant_id", "string")])
        };
        var catalogWithoutTenantCol = LakehouseTable(columns: ["id"]);
        var svcLoadedTenantCol = CreateService(metadataWithTenantField, "s3://lake/tenant-1/raw/orders/metadata/v1.metadata.json", catalogTables: catalogWithoutTenantCol);

        await Should.ThrowAsync<SecurityException>(() => svcLoadedTenantCol.LoadTableAsync("tenant-1", "raw", "orders", Analyst()).AsTask());
    }

    [Fact]
    public async Task LoadTable_WhenSharedPhysicalLocationOrSharedTablesConfigured_DeniesAccess()
    {
        var metadata = new IcebergTableMetadata(
            "uuid-shared", 2, "s3://shared-lake/orders", 1, 0, 1,
            new IcebergSchema(0, [new IcebergField(1, "id", "string")]),
            new IcebergPartitionSpec(0, []),
            []);

        var tableTenant1 = LakehouseTable(tenant: "tenant-1", location: "s3://shared-lake/orders", columns: ["id"]);
        var tableTenant2 = LakehouseTable(tenant: "tenant-2", location: "s3://shared-lake/orders/sub", columns: ["id"]);

        var svcSharedRepo = CreateService(metadata, "s3://shared-lake/orders/metadata/v1.metadata.json", catalogTables: [tableTenant1, tableTenant2]);
        await Should.ThrowAsync<SecurityException>(() => svcSharedRepo.LoadTableAsync("tenant-1", "raw", "orders", Analyst()).AsTask());

        var sharedTableOpts = new GatewayOptions
        {
            Lakehouse = new LakehouseOptions { Enabled = true },
            Catalog = new DataCatalogOptions { SharedTables = ["raw.orders"] }
        };
        var svcSharedList = CreateService(metadata, "s3://shared-lake/orders/metadata/v1.metadata.json", options: sharedTableOpts, catalogTables: tableTenant1);
        await Should.ThrowAsync<SecurityException>(() => svcSharedList.LoadTableAsync("tenant-1", "raw", "orders", Analyst()).AsTask());
    }

    [Fact]
    public async Task LoadTable_WhenForeignOwnerTenant_DeniesAccess()
    {
        var metadata = new IcebergTableMetadata(
            "uuid-foreign", 2, "s3://lake/tenant-1/raw/orders", 1, 0, 1,
            new IcebergSchema(0, [new IcebergField(1, "id", "string")]),
            new IcebergPartitionSpec(0, []),
            []);

        var foreignOwned = LakehouseTable(tenant: "tenant-1", ownerTenantId: "tenant-2", columns: ["id"]);
        var service = CreateService(metadata, "s3://lake/tenant-1/raw/orders/metadata/v1.metadata.json", catalogTables: foreignOwned);

        await Should.ThrowAsync<SecurityException>(() => service.LoadTableAsync("tenant-1", "raw", "orders", Analyst()).AsTask());
    }

    private sealed class FakeMetadataReader(string resolvedLocation, IcebergTableMetadata loadedMetadata) : IIcebergMetadataReader
    {
        public ValueTask<string> ResolveMetadataLocationAsync(string tableOrMetadataLocation, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(resolvedLocation);

        public ValueTask<IcebergTableMetadata> LoadTableMetadataAsync(string metadataLocation, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(loadedMetadata);

        public ValueTask<IReadOnlyList<IcebergDataFile>> LoadDataFilesAsync(IcebergTableMetadata metadata, CancellationToken cancellationToken = default)
            => ValueTask.FromResult<IReadOnlyList<IcebergDataFile>>([]);

        public ValueTask<IReadOnlyList<IcebergDataFile>> LoadDataFilesAsync(IcebergTableMetadata metadata, string configuredTableLocation, CancellationToken cancellationToken = default)
            => ValueTask.FromResult<IReadOnlyList<IcebergDataFile>>([]);
    }

    private sealed class InMemoryTableRepo(params TableMetadata[] tables) : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _tables = BuildMap(tables);

        private static Dictionary<TableIdentifier, TableMetadata> BuildMap(TableMetadata[] tables)
        {
            var map = new Dictionary<TableIdentifier, TableMetadata>();
            foreach (var table in tables)
            {
                map[table.Identifier] = table;
            }

            return map;
        }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default)
            => Task.FromResult(_tables.TryGetValue(table, out var meta) ? meta : null);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<TableMetadata>>([.. _tables.Values]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            _tables[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default)
            => Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class AllowingPdp : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(TableAccessDecision.Allowed(
                request.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase),
                hasUnconstrainedColumnAllow: true));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
            => throw new NotSupportedException();

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    private sealed class AllowingTransportGate : IDataSourceTransportGate
    {
        public DataSourceTransportFlags Ingress => DataSourceTransportFlags.Rest;
        public IReadOnlyList<string> CheckedSources => [];
        public Task EnsureAsync(string? dataSourceName, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureAllAsync(IEnumerable<string?> dataSourceNames, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureCatalogSourcesAsync(IEnumerable<string?> catalogSourceNames, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureCatalogSourceAsync(string? catalogSourceName, CancellationToken ct = default) => Task.CompletedTask;
        public bool IsAllowed(string? dataSourceName) => true;
    }

    private sealed class RecordingAuditRepo : IAuditLogRepository
    {
        public List<AuditLogEntry> Entries { get; } = [];

        public Task RecordAuditEventAsync(AuditLogEntry entry, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task RecordAuditEventAsync(AuditLogEntry entry, DbTransaction existingTx, CancellationToken ct = default)
        {
            Entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<AuditLogEntry>> GetAuditLogEntriesAsync(int limit = 100, TenantId? tenantId = null, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Entries);

        public Task<IReadOnlyList<AuditLogEntry>> QueryAuditLogsAsync(string? targetTable = null, Sid? actorSid = null, DateTimeOffset? since = null, int limit = 1000, TenantId? tenantId = null, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>(Entries);

        public Task<bool> VerifyAuditHashChainAsync(CancellationToken ct = default) => Task.FromResult(true);
    }
}

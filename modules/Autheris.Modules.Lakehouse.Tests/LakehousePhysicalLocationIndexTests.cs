namespace Autheris.Modules.Lakehouse.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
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

public sealed class LakehousePhysicalLocationIndexTests
{
    private static ClaimsPrincipal Caller(string tenant = "tenant-1") =>
        new(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1-2-3-1001"),
            new Claim(ClaimTypes.Name, "analyst@corp.test"),
            new Claim("tenant_id", tenant),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateMarker(),
            Autheris.Domain.Identity.GroupResolutionClaims.CreateStatus(Autheris.Domain.Identity.GroupResolutionStatus.Complete)
        ], "Bearer"));

    private static TableMetadata LakehouseTable(string tenant, string schema, string name, string location) =>
        new()
        {
            Identifier = new TableIdentifier(tenant, schema, name),
            OwnerTenantId = tenant,
            Table = new Table
            {
                SourceName = tenant,
                SchemaName = schema,
                TableName = name,
                DataSourceType = DataSourceType.LakehouseIceberg,
                Location = location,
                IsActive = true
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "string" }]
        };

    [Fact]
    [Trait("Category", "Security")]
    public async Task LoadTable_Exceeding200CatalogPages_SucceedsAndRepeatedLoadsPerformBoundedRepoCalls()
    {
        var tables = new List<TableMetadata>();
        for (var i = 0; i < 210; i++)
        {
            tables.Add(LakehouseTable(
                "tenant-1",
                "raw",
                $"tbl_{i:D3}",
                $"s3://lake/tenant-1/raw/tbl_{i:D3}"));
        }

        var repo = new PagedDeltaTableRepo(tables, pageSize: 1);
        using var locationIndex = new LakehousePhysicalLocationIndex();
        var options = Options.Create(new GatewayOptions { Lakehouse = new LakehouseOptions { Enabled = true } });

        var metadata = new IcebergTableMetadata(
            "uuid-1", 2, "s3://lake/tenant-1/raw/tbl_005", 1, 0, 1,
            new IcebergSchema(0, [new IcebergField(1, "id", "string")]),
            new IcebergPartitionSpec(0, []),
            []);
        var reader = new StaticIcebergReader("s3://lake/tenant-1/raw/tbl_005/metadata/v1.metadata.json", metadata);

        var service1 = new IcebergRestCatalogFederationService(
            reader, repo, options, NullLogger<IcebergRestCatalogFederationService>.Instance,
            NullAuditLogRepository.Instance, new AllowingPdp(), transportGate: new AllowingTransportGate(),
            locationIndex: locationIndex);

        // First call over 210-page catalog must NOT fail at the old 200-page ceiling.
        var res1 = await service1.LoadTableAsync("tenant-1", "raw", "tbl_005", Caller());
        res1.Metadata.ShouldNotBeNull();
        repo.QueryCalls.ShouldBe(210);

        // Second & third LoadTable calls (even on a new scoped service sharing the index) perform 0 extra QueryTablesAsync calls.
        var service2 = new IcebergRestCatalogFederationService(
            reader, repo, options, NullLogger<IcebergRestCatalogFederationService>.Instance,
            NullAuditLogRepository.Instance, new AllowingPdp(), transportGate: new AllowingTransportGate(),
            locationIndex: locationIndex);

        await service2.LoadTableAsync("tenant-1", "raw", "tbl_005", Caller());
        await service2.LoadTableAsync("tenant-1", "raw", "tbl_005", Caller());

        repo.QueryCalls.ShouldBe(210);
        repo.VersionCalls.ShouldBe(3);

        // When catalog version advances due to a newly added overlapping table, delta refresh detects it in O(delta).
        var conflicting = LakehouseTable("tenant-2", "raw", "shadow_orders", "s3://lake/tenant-1/raw/tbl_005/sub");
        repo.UpsertWithDelta(conflicting);

        await Should.ThrowAsync<SecurityException>(() =>
            service2.LoadTableAsync("tenant-1", "raw", "tbl_005", Caller()).AsTask());

        repo.QueryCalls.ShouldBe(210); // updated via delta without rescanning all 210 pages
        repo.DeltaCalls.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task LoadTable_WhenIndexRebuildFailsMidway_NextLoadStillDeniesOverlappingLocation()
    {
        var tables = new List<TableMetadata>
        {
            LakehouseTable("tenant-1", "raw", "a_owner", "s3://lake/tenant-1/raw/a_owner"),
            LakehouseTable("tenant-2", "raw", "b_shadow", "s3://lake/tenant-1/raw/a_owner/sub")
        };
        var repo = new PagedDeltaTableRepo(tables, pageSize: 1) { ThrowOnQueryCall = 2 };
        using var locationIndex = new LakehousePhysicalLocationIndex();
        var options = Options.Create(new GatewayOptions { Lakehouse = new LakehouseOptions { Enabled = true } });
        var metadata = new IcebergTableMetadata(
            "uuid-2", 2, "s3://lake/tenant-1/raw/a_owner", 1, 0, 1,
            new IcebergSchema(0, [new IcebergField(1, "id", "string")]),
            new IcebergPartitionSpec(0, []),
            []);
        var reader = new StaticIcebergReader("s3://lake/tenant-1/raw/a_owner/metadata/v1.metadata.json", metadata);
        var service = new IcebergRestCatalogFederationService(
            reader, repo, options, NullLogger<IcebergRestCatalogFederationService>.Instance,
            NullAuditLogRepository.Instance, new AllowingPdp(), transportGate: new AllowingTransportGate(),
            locationIndex: locationIndex);

        // The first rebuild dies after page one (partial index); the repository is healthy again for the retry.
        await Should.ThrowAsync<InvalidOperationException>(() =>
            service.LoadTableAsync("tenant-1", "raw", "a_owner", Caller()).AsTask());

        await Should.ThrowAsync<SecurityException>(() =>
            service.LoadTableAsync("tenant-1", "raw", "a_owner", Caller()).AsTask());
    }

    private sealed class PagedDeltaTableRepo(IReadOnlyList<TableMetadata> seed, int pageSize) : ITableMetadataRepository
    {
        private readonly Dictionary<TableIdentifier, TableMetadata> _map = seed.ToDictionary(t => t.Identifier);
        private readonly HashSet<TableIdentifier> _dirty = [];
        private long _version = 1;

        public int QueryCalls { get; private set; }
        public int ThrowOnQueryCall { get; set; }
        public int VersionCalls { get; private set; }
        public int DeltaCalls { get; private set; }

        public void UpsertWithDelta(TableMetadata meta)
        {
            _map[meta.Identifier] = meta;
            _dirty.Add(meta.Identifier);
            _version++;
        }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_map.GetValueOrDefault(table));

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_map.Values.ToList());

        public Task<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default)
        {
            VersionCalls++;
            return Task.FromResult(new CatalogVersion(1, _version));
        }

        public Task<IReadOnlyList<TableIdentifier>> GetTablesChangedSinceAsync(long sinceVersion, CancellationToken ct = default)
        {
            DeltaCalls++;
            return Task.FromResult<IReadOnlyList<TableIdentifier>>(_dirty.ToList());
        }

        public Task<IReadOnlyList<TableMetadata>> GetTablesAsync(IReadOnlyCollection<TableIdentifier> identifiers, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(
                identifiers.Select(id => _map.GetValueOrDefault(id)).OfType<TableMetadata>().ToList());

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            QueryCalls++;
            if (ThrowOnQueryCall > 0 && QueryCalls == ThrowOnQueryCall)
            {
                throw new InvalidOperationException("Simulated catalog store failure");
            }

            query.EnsureValid(out _, out _, out _, out var after);
            var ordered = _map.Values
                .Where(t => t.Table.IsActive)
                .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
                .Where(t => after is null || CatalogTableCursor.Compare(t.Identifier, after.Value) > 0)
                .Take(pageSize + 1)
                .ToList();
            var hasMore = ordered.Count > pageSize;
            var items = hasMore ? ordered.Take(pageSize).ToList() : ordered;
            var nextAfter = hasMore ? CatalogTableCursor.Encode(items[^1].Identifier) : null;
            return Task.FromResult(new CatalogTablePage(items, nextAfter));
        }

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default)
        {
            _map[metadata.Identifier] = metadata;
            return Task.FromResult(metadata);
        }

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            Task.FromResult<TableKeyDefinitionChange?>(null);
    }

    private sealed class StaticIcebergReader(string resolvedLocation, IcebergTableMetadata loadedMetadata) : IIcebergMetadataReader
    {
        public ValueTask<string> ResolveMetadataLocationAsync(string tableOrMetadataLocation, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(resolvedLocation);
        public ValueTask<IcebergTableMetadata> LoadTableMetadataAsync(string metadataLocation, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(loadedMetadata);
        public ValueTask<IReadOnlyList<IcebergDataFile>> LoadDataFilesAsync(IcebergTableMetadata metadata, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<IReadOnlyList<IcebergDataFile>>([]);
        public ValueTask<IReadOnlyList<IcebergDataFile>> LoadDataFilesAsync(IcebergTableMetadata metadata, string configuredTableLocation, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult<IReadOnlyList<IcebergDataFile>>([]);
    }

    private sealed class AllowingPdp : IAccessDecisionPoint
    {
        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(TableAccessDecision.Allowed(
                request.Object.Identifier,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase),
                hasUnconstrainedColumnAllow: true));
        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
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
}

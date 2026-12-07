namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Pins the owner decision for protection classes (axis 1) through the full dbt sync path: the manifest may lower a
/// table or column class below Secret and may clear a dropped non-Secret override for any caller, while Secret itself
/// is never lowered or removed. Unknown tokens fail closed to Confidential.
/// </summary>
public sealed class DbtAxis1ProtectionDecisionPinTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 5, 8, 0, 0, TimeSpan.Zero);
    private static readonly TenantId Tenant = new("hr");

    [Fact]
    [Trait("Category", "Security")]
    public async Task D2_DbtAdmin_sync_lowers_table_class_from_confidential_to_internal()
    {
        var h = await CreateAsync(storedColumnMeta: null);
        await h.Domains.SetTableProtectionAsync(Tenant, h.TableId, new ObjectProtection(ProtectionClass.Confidential, null), null, new Sid("seed"));

        var result = await SyncAsync(h, """{ "classification": "internal" }""", "{}", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        h.Domains.TableProtection?.Class.ShouldBe(ProtectionClass.Internal);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task D2_DbtAdmin_sync_lowers_column_class_from_confidential_to_internal()
    {
        var h = await CreateAsync(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "confidential" });
        await h.Domains.SetProtectionAsync(Tenant, h.TableId, "email", new ObjectProtection(ProtectionClass.Confidential, null, "INGESTION"), new Sid("seed"));

        var result = await SyncAsync(h, "{}", """{ "classification": "internal" }""", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        h.Domains.ColumnProtections["email"].Class.ShouldBe(ProtectionClass.Internal);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("internal")]
    [InlineData("confidential")]
    public async Task D2_D6_DbtAdmin_sync_clears_dropped_non_secret_column_override(string storedClass)
    {
        var h = await CreateAsync(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = storedClass });
        var stored = storedClass == "internal" ? ProtectionClass.Internal : ProtectionClass.Confidential;
        await h.Domains.SetProtectionAsync(Tenant, h.TableId, "email", new ObjectProtection(stored, null, "INGESTION"), new Sid("seed"));

        var result = await SyncAsync(h, "{}", "{}", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        (h.Domains.ColumnProtections.TryGetValue("email", out var cleared) ? cleared.Class : null).ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false, "internal")]
    [InlineData(true, "internal")]
    [InlineData(false, null)]
    [InlineData(true, null)]
    public async Task D2_Secret_table_and_column_are_never_lowered_or_removed_for_any_caller(bool clusterAdmin, string? incoming)
    {
        var h = await CreateAsync(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "secret" });
        await h.Domains.SetTableProtectionAsync(Tenant, h.TableId, new ObjectProtection(ProtectionClass.Secret, null), null, new Sid("seed"));
        await h.Domains.SetProtectionAsync(Tenant, h.TableId, "email", new ObjectProtection(ProtectionClass.Secret, null, "INGESTION"), new Sid("seed"));

        var meta = incoming is null ? "{}" : $$"""{ "classification": "{{incoming}}" }""";
        var result = await SyncAsync(h, meta, meta, clusterAdmin);

        result.Success.ShouldBeTrue();
        h.Domains.TableProtection?.Class.ShouldBe(ProtectionClass.Secret);
        h.Domains.ColumnProtections["email"].Class.ShouldBe(ProtectionClass.Secret);
        if (incoming is not null)
        {
            result.Warnings.ShouldContain(w => w.Contains("cannot downgrade protection class from SECRET to INTERNAL", StringComparison.Ordinal));
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("1_public", ProtectionClass.Public)]
    [InlineData("2_internal", ProtectionClass.Internal)]
    [InlineData("3_confidential", ProtectionClass.Confidential)]
    [InlineData("4_secret", ProtectionClass.Secret)]
    public async Task D4_Legacy_numbered_column_prefix_is_always_mapped_with_deprecation_warning(string token, ProtectionClass expected)
    {
        var h = await CreateAsync(storedColumnMeta: null);

        var result = await SyncAsync(h, "{}", $$"""{ "classification": "{{token}}" }""", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        h.Domains.ColumnProtections["email"].Class.ShouldBe(expected);
        result.DeprecationWarnings.ShouldContain(w => w.Contains(token, StringComparison.OrdinalIgnoreCase));
        result.Warnings.ShouldNotContain(w => w.Contains("unknown protection class", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("5_foo")]
    [InlineData("02_internal")]
    [InlineData("2-internal")]
    public async Task D4_Malformed_numbered_column_token_fails_closed_to_confidential_with_warning(string token)
    {
        var h = await CreateAsync(storedColumnMeta: null);

        var result = await SyncAsync(h, "{}", $$"""{ "classification": "{{token}}" }""", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        h.Domains.ColumnProtections["email"].Class.ShouldBe(ProtectionClass.Confidential);
        result.Warnings.ShouldContain(w => w.Contains(token, StringComparison.OrdinalIgnoreCase));
        result.DeprecationWarnings.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Internal")]
    [InlineData(null)]
    public async Task D4_Stored_legacy_secret_is_kept_for_every_caller_when_incoming_is_lower_or_omitted(string? incoming)
    {
        var h = await CreateAsync(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "4_secret" });
        await h.Domains.SetProtectionAsync(Tenant, h.TableId, "email", new ObjectProtection(ProtectionClass.Secret, null, "INGESTION"), new Sid("seed"));

        var result = await SyncAsync(h, "{}", incoming is null ? "{}" : $$"""{ "classification": "{{incoming}}" }""", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        h.Domains.ColumnProtections["email"].Class.ShouldBe(ProtectionClass.Secret);
        result.SuppressedRelaxations.ShouldNotBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task D3_Unknown_column_token_never_widens_to_public_or_internal()
    {
        var h = await CreateAsync(storedColumnMeta: null);

        var result = await SyncAsync(h, "{}", """{ "classification": "foo" }""", clusterAdmin: false);

        result.Success.ShouldBeTrue();
        h.Domains.ColumnProtections["email"].Class.ShouldBe(ProtectionClass.Confidential);
    }

    private static Task<DbtSyncResult> SyncAsync(Harness h, string tableMeta, string columnMeta, bool clusterAdmin)
    {
        var manifest = $$"""
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees", "database": "hr", "schema": "core",
              "config": { "materialized": "table" }, "tags": [],
              "meta": {{tableMeta}},
              "columns": { "email": { "name": "email", "data_type": "varchar", "tags": [], "meta": {{columnMeta}} } }
            }
          }
        }
        """;
        var caller = new DbtGovernanceImportCaller(
            new VirtualFilterActor(new Sid("S-1-5-21-DBT-ADMIN"), IsSync: false, null),
            Tenant,
            IsClusterAdmin: clusterAdmin,
            IsGovernanceAdmin: !clusterAdmin);
        return RunAsync(h, manifest, caller);
    }

    private static async Task<DbtSyncResult> RunAsync(Harness h, string manifest, DbtGovernanceImportCaller caller)
    {
        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        return await h.Service.IngestManifestStreamAsync(stream, caller, dryRun: false, CancellationToken.None);
    }

    private static async Task<Harness> CreateAsync(Dictionary<string, string>? storedColumnMeta)
    {
        var tableId = Guid.NewGuid();
        var metaRepo = new CountingBatchTableMetadataRepository();
        await metaRepo.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = new TableIdentifier("hr", "core", "employees"),
            OwnerTenantId = Tenant.Value,
            Table = new Table { Id = tableId, SourceName = "hr", SchemaName = "core", TableName = "employees", IsActive = true },
            Columns =
            [
                new TableColumn
                {
                    Id = Guid.NewGuid(),
                    TableId = tableId,
                    ColumnName = "email",
                    DataType = "varchar",
                    Meta = storedColumnMeta ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                }
            ]
        });

        var domains = new Domains();
        var columns = new InMemoryColumnClassificationService(
            [],
            InMemoryColumnClassificationService.ResolverOf(() => metaRepo.GetAllTablesAsync().GetAwaiter().GetResult()),
            target => domains.ColumnProtections.GetValueOrDefault(target.Column),
            (target, protection) =>
            {
                if (protection is null)
                {
                    domains.ColumnProtections.Remove(target.Column);
                }
                else
                {
                    domains.ColumnProtections[target.Column] = protection;
                }
            });
        var svc = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            metaRepo,
            new InMemoryLineageGraphStore(),
            epochRepository: null,
            Options.Create(new GatewayOptions { Dbt = new DbtOptions { ActivateNewTables = false } }),
            sqlEndpointLoader: null,
            relationRepository: null,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            new NullAuditLogRepository(),
            classificationRepository: new TestInMemoryClassificationStore(Tenant.Value),
            timeProvider: new AdjustableClassificationTimeProvider(FixedNow),
            governanceDomainRepository: domains,
            governanceCacheInvalidator: new NoopInvalidator(),
            columnClassification: columns);
        return new Harness(svc, domains, tableId);
    }

    private sealed record Harness(DbtMetadataIngestionService Service, Domains Domains, Guid TableId);

    private sealed class NoopInvalidator : IGovernanceCacheInvalidator
    {
        public void InvalidateTenant(string tenantId) { }
        public void InvalidateAll() { }
    }

    private sealed class Domains : IGovernanceDomainRepository
    {
        public ObjectProtection? TableProtection { get; private set; }
        public Dictionary<string, ObjectProtection> ColumnProtections { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Task<(ObjectProtection? Table, IReadOnlyDictionary<string, ObjectProtection> Columns)> GetProtectionAsync(
            TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            Task.FromResult((TableProtection, (IReadOnlyDictionary<string, ObjectProtection>)new Dictionary<string, ObjectProtection>(ColumnProtections, StringComparer.OrdinalIgnoreCase)));

        public Task SetTableProtectionAsync(
            TenantId tenant, Guid tableId, ObjectProtection protection, IReadOnlyList<string>? clearColumns, Sid actor, CancellationToken ct = default)
        {
            TableProtection = protection;
            return Task.CompletedTask;
        }

        public Task SetProtectionAsync(
            TenantId tenant, Guid tableId, string column, ObjectProtection protection, Sid actor, CancellationToken ct = default)
        {
            ColumnProtections[column] = protection;
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<GovernanceDomain>> ListAsync(TenantId tenant, int limit = 100, int offset = 0, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernanceDomain?> GetAsync(TenantId tenant, Guid domainId, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernanceDomainUpsertResult> UpsertAsync(GovernanceDomain domain, int expectedVersion, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<bool> DeleteAsync(TenantId tenant, Guid domainId, int expectedVersion, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernanceDomain> EnsureUnassignedAsync(TenantId tenant, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task AssignTablesAsync(TenantId tenant, Guid domainId, IReadOnlyList<Guid> tableIds, Sid actor, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<ContainerDefaults> GetContainerForTableAsync(TenantId tenant, Guid tableId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

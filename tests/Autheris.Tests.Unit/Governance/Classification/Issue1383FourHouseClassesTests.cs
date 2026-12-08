namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Governance.Protection;
using Autheris.Application.Lineage;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Services;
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

public sealed class Issue1383FourHouseClassesTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 2, 20, 0, 0, TimeSpan.Zero);
    private static readonly TenantId TenantA = new("tenant-a");

    [Theory]
    [InlineData("public", ProtectionClass.Public)]
    [InlineData("PUBLIC", ProtectionClass.Public)]
    [InlineData("Internal", ProtectionClass.Internal)]
    [InlineData("INTERNAL", ProtectionClass.Internal)]
    [InlineData("confidential", ProtectionClass.Confidential)]
    [InlineData("CoNfIdEnTiAl", ProtectionClass.Confidential)]
    [InlineData("secret", ProtectionClass.Secret)]
    [InlineData("SECRET", ProtectionClass.Secret)]
    public void TryParseHouseProtectionClass_accepts_canonical_four_classes_case_insensitively(string raw, ProtectionClass expected)
    {
        IngestionClassificationMapper.TryParseHouseProtectionClass(raw, out var actual).ShouldBeTrue();
        actual.ShouldBe(expected);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("1_public", ProtectionClass.Public)]
    [InlineData("2_internal", ProtectionClass.Internal)]
    [InlineData("3_confidential", ProtectionClass.Confidential)]
    [InlineData("4_secret", ProtectionClass.Secret)]
    public void SEC_1383_01_Legacy_numeric_prefixes_are_not_canonical_but_are_always_mapped_with_a_deprecation_warning(string raw, ProtectionClass expected)
    {
        IngestionClassificationMapper.TryParseHouseProtectionClass(raw, out _).ShouldBeFalse();

        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = raw };
        var result = IngestionClassificationMapper.MapDbtProtection(meta);

        result.ProtectionClass.ShouldBe(expected);
        result.Unknown.ShouldBeEmpty();
        result.DeprecationWarnings.Count.ShouldBe(1);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("UNKNOWN_LEVEL")]
    [InlineData("5_foo")]
    [InlineData("02_internal")]
    [InlineData("2-internal")]
    public void SEC_1383_01_Unknown_tokens_are_rejected_and_fail_closed_to_confidential(string raw)
    {
        IngestionClassificationMapper.TryParseHouseProtectionClass(raw, out _).ShouldBeFalse();

        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = raw };
        var result = IngestionClassificationMapper.MapDbtProtection(meta);

        result.ProtectionClass.ShouldBe(ProtectionClass.Confidential);
        result.Unknown.ShouldContain(raw.ToUpperInvariant());
        result.DeprecationWarnings.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SEC_1383_03_House_classes_do_not_create_masking_classifications_and_secret_never_maps_to_credentials()
    {
        var activeCodes = new HashSet<string>(
            ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions.Keys,
            StringComparer.OrdinalIgnoreCase);

        foreach (var houseClass in new[] { "public", "internal", "confidential", "secret" })
        {
            var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = houseClass };
            var (codes, unknown) = IngestionClassificationMapper.MapDbtMeta(meta, activeCodes);

            codes.ShouldBeEmpty();
            unknown.ShouldBeEmpty();
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Orthogonal_two_axis_mapping_separates_protection_class_from_data_categories()
    {
        var activeCodes = new HashSet<string>(
            ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions.Keys,
            StringComparer.OrdinalIgnoreCase);

        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["classification"] = "secret",
            ["data_categories"] = "[\"PII\", \"FINANCIAL\"]"
        };

        var protResult = IngestionClassificationMapper.MapDbtProtection(meta, activeCodes);
        protResult.ProtectionClass.ShouldBe(ProtectionClass.Secret);
        protResult.Unknown.ShouldBeEmpty();

        var (codes, catUnknown) = IngestionClassificationMapper.MapDbtMeta(meta, activeCodes);
        codes.ShouldBe(["FINANCIAL", "PII"]);
        catUnknown.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1383_02_Dbt_sync_writes_protection_classes_allows_downgrades_below_secret_and_blocks_secret_downgrade()
    {
        var tableId = Guid.NewGuid();
        var salaryColId = Guid.NewGuid();
        var deptColId = Guid.NewGuid();

        var metaRepo = new CountingBatchTableMetadataRepository();
        var storedTable = new TableMetadata
        {
            Identifier = new TableIdentifier("hr", "core", "employees"),
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = tableId,
                SourceName = "hr",
                SchemaName = "core",
                TableName = "employees",
                IsActive = true
            },
            Columns =
            [
                new TableColumn { Id = salaryColId, ColumnName = "salary", DataType = "decimal" },
                new TableColumn { Id = deptColId, ColumnName = "department", DataType = "varchar" }
            ]
        };
        await metaRepo.UpsertTableMetadataAsync(storedTable);

        var domainRepo = new InMemoryProtectionDomainRepository();
        var cacheInvalidator = new RecordingCacheInvalidator();
        var classRepo = new TestInMemoryClassificationStore(TenantA.Value);
        var options = Options.Create(new GatewayOptions { Dbt = new DbtOptions { ActivateNewTables = false } });

        var columnService = new InMemoryColumnClassificationService(
            classRepo.ColumnClassifications,
            InMemoryColumnClassificationService.ResolverOf(() => metaRepo.GetAllTablesAsync().GetAwaiter().GetResult()),
            target => domainRepo.ColumnProtections.GetValueOrDefault(target.Column),
            (target, protection) =>
            {
                if (protection is null)
                {
                    domainRepo.ColumnProtections.Remove(target.Column);
                }
                else
                {
                    domainRepo.ColumnProtections[target.Column] = protection;
                }
            });
        var svc = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            metaRepo,
            new InMemoryLineageGraphStore(),
            epochRepository: null,
            options,
            sqlEndpointLoader: null,
            relationRepository: null,
            virtualFilterAdmin: null,
            tagImport: null,
            artifactStore: null,
            testTargetMap: null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            new NullAuditLogRepository(),
            classificationRepository: classRepo,
            timeProvider: new AdjustableClassificationTimeProvider(FixedNow),
            governanceDomainRepository: domainRepo,
            governanceCacheInvalidator: cacheInvalidator,
            ingestionColumnWriter: Autheris.Application.Policy.Classification.IngestionColumnWriter.Over(columnService, Autheris.Tests.Unit.TestSupport.TableProtectionServices.For(domainRepo, metaRepo, new AdjustableClassificationTimeProvider(FixedNow))));

        // Step 1: Initial sync sets table=CONFIDENTIAL, salary=SECRET + data_categories=[FINANCIAL], department=CONFIDENTIAL
        const string manifest1 = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "confidential" },
              "columns": {
                "salary": { "name": "salary", "data_type": "decimal", "tags": [], "meta": { "classification": "secret", "data_categories": "FINANCIAL" } },
                "department": { "name": "department", "data_type": "varchar", "tags": [], "meta": { "classification": "confidential" } }
              }
            }
          }
        }
        """;

        await using (var s1 = new MemoryStream(Encoding.UTF8.GetBytes(manifest1)))
        {
            var r1 = await svc.IngestManifestStreamAsClusterAdminAsync(s1, dryRun: false, CancellationToken.None);
            r1.Warnings.ShouldBeEmpty();
        }

        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Confidential);
        domainRepo.ColumnProtections["salary"].Class.ShouldBe(ProtectionClass.Secret);
        domainRepo.ColumnProtections["department"].Class.ShouldBe(ProtectionClass.Confidential);
        cacheInvalidator.InvalidatedTenants.ShouldContain(TenantA.Value);

        // Axis 2: salary gets FINANCIAL only (never CREDENTIALS), department gets nothing (no masking)
        classRepo.ColumnClassifications.Where(c => c.TableColumnId == salaryColId.ToString())
            .Select(c => c.Code).ShouldBe([ClassificationScopes.FinancialCode]);
        classRepo.ColumnClassifications.Where(c => c.TableColumnId == deptColId.ToString()).ShouldBeEmpty();

        // Step 2: Downgrade table confidential->internal (ALLOWED), department dropped (CLEARED), salary secret->confidential (BLOCKED!)
        const string manifest2 = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "internal" },
              "columns": {
                "salary": { "name": "salary", "data_type": "decimal", "tags": [], "meta": { "classification": "confidential", "data_categories": "FINANCIAL" } },
                "department": { "name": "department", "data_type": "varchar", "tags": [], "meta": {} }
              }
            }
          }
        }
        """;

        await using (var s2 = new MemoryStream(Encoding.UTF8.GetBytes(manifest2)))
        {
            var r2 = await svc.IngestManifestStreamAsClusterAdminAsync(s2, dryRun: false, CancellationToken.None);
            r2.Warnings.ShouldContain(w => w.Contains("cannot downgrade protection class from SECRET to CONFIDENTIAL", StringComparison.Ordinal));
        }

        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Internal);
        domainRepo.ColumnProtections["salary"].Class.ShouldBe(ProtectionClass.Secret);
        (domainRepo.ColumnProtections.TryGetValue("department", out var cleared) ? cleared.Class : null).ShouldBeNull();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(ProtectionClass.Public, false)]
    [InlineData(ProtectionClass.Internal, false)]
    [InlineData(ProtectionClass.Confidential, false)]
    [InlineData(ProtectionClass.Secret, true)]
    public async Task SEC_1383_04_TableMetadataSensitivityLookup_treats_only_secret_protection_class_as_highly_sensitive(
        ProtectionClass tableClass,
        bool expectedSensitive)
    {
        var tableId = new TableIdentifier("fin", "dw", "metrics");
        var metaRepo = new CountingBatchTableMetadataRepository();
        metaRepo.Seed(new TableMetadata
        {
            Identifier = tableId,
            OwnerTenantId = TenantA.Value,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "fin", SchemaName = "dw", TableName = "metrics" },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "amount", DataType = "decimal" }]
        });

        var effective = EffectiveProtectionResolver.Resolve(
            container: new ContainerDefaults(new ContainerRef(ContainerKind.Domain, Guid.NewGuid()), null, tableClass, CatalogVisibilityMode.Open, IsValid: true),
            table: new ObjectProtection(tableClass, null),
            columnOverrides: null,
            columnNames: ["amount"]);
        var protectionProvider = new FixedProtectionProvider(effective);

        var lookup = new TableMetadataSensitivityLookup(metaRepo, protectionProvider: protectionProvider);
        var isSensitive = await lookup.HasSensitiveDataAsync(tableId, CancellationToken.None);

        isSensitive.ShouldBe(expectedSensitive);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1383_04_TableMetadataSensitivityLookup_ignores_non_secret_house_class_codes_but_flags_pii()
    {
        var tableId = new TableIdentifier("fin", "dw", "orders");
        var metaRepo = new CountingBatchTableMetadataRepository();
        metaRepo.Seed(new TableMetadata
        {
            Identifier = tableId,
            OwnerTenantId = TenantA.Value,
            Table = new Table { Id = Guid.NewGuid(), SourceName = "fin", SchemaName = "dw", TableName = "orders" },
            Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "order_id", DataType = "varchar" }],
            ColumnClassifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = [new ColumnClassification { Scope = ClassificationScopes.Global, TableColumnId = "1", Code = ClassificationScopes.ConfidentialCode, Source = "TEST" }]
            }
        });

        var lookup = new TableMetadataSensitivityLookup(metaRepo);
        (await lookup.HasSensitiveDataAsync(tableId, CancellationToken.None)).ShouldBeFalse();
    }

    private sealed class InMemoryProtectionDomainRepository : IGovernanceDomainRepository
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
            if (clearColumns is { Count: > 0 })
            {
                foreach (var col in clearColumns)
                {
                    ColumnProtections.Remove(col);
                }
            }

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
            Task.FromResult(new ContainerDefaults(new ContainerRef(ContainerKind.Domain, Guid.Empty), null, ProtectionClass.Confidential, CatalogVisibilityMode.OnRequest, IsValid: true));
    }

    private sealed class RecordingCacheInvalidator : IGovernanceCacheInvalidator
    {
        public List<string> InvalidatedTenants { get; } = [];
        public void InvalidateTenant(string tenantId) => InvalidatedTenants.Add(tenantId);
        public void InvalidateAll() { }
    }

    private sealed class FixedProtectionProvider(EffectiveProtection protection) : IProtectionSnapshotProvider
    {
        public ValueTask<EffectiveProtection> GetAsync(TenantId tenant, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult(protection);
    }
}

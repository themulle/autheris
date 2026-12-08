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
using Autheris.Application.Policy.Classification;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class Issue1468DbtLegacyProtectionPrefixTests
{
    private static readonly DateTimeOffset FixedNow = new(2026, 12, 4, 8, 0, 0, TimeSpan.Zero);
    private static readonly TenantId TenantA = new("hr");

    [Theory]
    [InlineData("1_public")]
    [InlineData("2_internal")]
    [InlineData("3_confidential")]
    [InlineData("4_secret")]
    [InlineData("5_topsecret")]
    [InlineData("2_intern")]
    [InlineData("")]
    [InlineData(null)]
    public void TryParseHouseProtectionClass_keeps_rejecting_legacy_numeric_prefixes_and_invalid_tokens(string? raw)
    {
        IngestionClassificationMapper.TryParseHouseProtectionClass(raw, out var parsed).ShouldBeFalse();
        parsed.ShouldBe(ProtectionClass.Confidential);
    }

    [Theory]
    [InlineData("1_public", ProtectionClass.Public)]
    [InlineData("1_PUBLIC", ProtectionClass.Public)]
    [InlineData(" '2_internal' ", ProtectionClass.Internal)]
    [InlineData("2_Internal", ProtectionClass.Internal)]
    [InlineData("3_confidential", ProtectionClass.Confidential)]
    [InlineData("\"3_CONFIDENTIAL\"", ProtectionClass.Confidential)]
    [InlineData("4_secret", ProtectionClass.Secret)]
    [InlineData("4_SECRET", ProtectionClass.Secret)]
    public void TryParseLegacyHouseProtectionClass_accepts_only_four_legacy_numbered_tokens(string raw, ProtectionClass expected)
    {
        IngestionClassificationMapper.TryParseLegacyHouseProtectionClass(raw, out var actual).ShouldBeTrue();
        actual.ShouldBe(expected);
    }

    [Theory]
    [InlineData("public")]
    [InlineData("internal")]
    [InlineData("confidential")]
    [InlineData("secret")]
    [InlineData("5_topsecret")]
    [InlineData("2_intern")]
    [InlineData("0_public")]
    [InlineData("2-internal")]
    [InlineData("")]
    [InlineData(null)]
    public void TryParseLegacyHouseProtectionClass_rejects_canonical_and_arbitrary_tokens(string? raw)
    {
        IngestionClassificationMapper.TryParseLegacyHouseProtectionClass(raw, out var parsed).ShouldBeFalse();
        parsed.ShouldBe(ProtectionClass.Confidential);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("1_public", ProtectionClass.Public)]
    [InlineData("2_internal", ProtectionClass.Internal)]
    [InlineData("3_confidential", ProtectionClass.Confidential)]
    [InlineData("4_secret", ProtectionClass.Secret)]
    public void SEC_1468_01_MapDbtProtection_always_maps_legacy_prefixes_with_deprecation_warning(string legacyToken, ProtectionClass expected)
    {
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = legacyToken };

        var result = IngestionClassificationMapper.MapDbtProtection(meta);

        result.ProtectionClass.ShouldBe(expected);
        result.Unknown.ShouldBeEmpty();
        result.DeprecationWarnings.Count.ShouldBe(1);
        result.LegacyMappings.ShouldBe([new DbtLegacyProtectionMapping(legacyToken, expected)]);
    }

    [Theory]
    [InlineData("1_public", ProtectionClass.Public, "PUBLIC")]
    [InlineData("2_internal", ProtectionClass.Internal, "INTERNAL")]
    [InlineData("3_confidential", ProtectionClass.Confidential, "CONFIDENTIAL")]
    [InlineData("4_secret", ProtectionClass.Secret, "SECRET")]
    public void MapDbtProtection_maps_legacy_tokens_case_insensitively_and_trimmed_and_records_deprecation_warnings(
        string legacyToken,
        ProtectionClass expectedClass,
        string expectedCanonicalName)
    {
        foreach (var key in new[] { "classification", "protection_class" })
        {
            var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [key] = $" {legacyToken.ToUpperInvariant()} " };

            var result = IngestionClassificationMapper.MapDbtProtection(meta);

            result.ProtectionClass.ShouldBe(expectedClass);
            result.Unknown.ShouldBeEmpty();
            result.DeprecationWarnings.Count.ShouldBe(1);
            result.DeprecationWarnings[0].ShouldContain("deprecated", Case.Insensitive);
            result.DeprecationWarnings[0].ShouldContain(legacyToken, Case.Insensitive);
            result.DeprecationWarnings[0].ShouldContain(expectedCanonicalName);
            result.LegacyMappings.ShouldBe([new DbtLegacyProtectionMapping(legacyToken.ToUpperInvariant(), expectedClass)]);
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("5_topsecret", new[] { "5_TOPSECRET" }, 0)]
    [InlineData("2_intern", new[] { "2_INTERN" }, 0)]
    [InlineData("02_internal", new[] { "02_INTERNAL" }, 0)]
    [InlineData("2-internal", new[] { "2-INTERNAL" }, 0)]
    [InlineData("foo", new[] { "FOO" }, 0)]
    [InlineData("2_internal, 5_topsecret", new[] { "5_TOPSECRET" }, 1)]
    public void SEC_1468_02_MapDbtProtection_fails_closed_on_malformed_numbered_and_arbitrary_tokens(
        string raw,
        string[] expectedUnknown,
        int expectedDeprecationCount)
    {
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = raw };

        var result = IngestionClassificationMapper.MapDbtProtection(meta);

        result.ProtectionClass.ShouldBe(ProtectionClass.Confidential);
        result.Unknown.ShouldBe(expectedUnknown);
        result.DeprecationWarnings.Count.ShouldBe(expectedDeprecationCount);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void SEC_1468_03_Orthogonal_axes_keep_data_categories_separate_from_legacy_protection_prefixes()
    {
        var activeCodes = new HashSet<string>(
            ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions.Keys,
            StringComparer.OrdinalIgnoreCase);

        var categoryPollutedMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["data_categories"] = "2_internal"
        };

        var protFromCategories = IngestionClassificationMapper.MapDbtProtection(
            categoryPollutedMeta,
            dataCategoryCodes: activeCodes);
        protFromCategories.ProtectionClass.ShouldBeNull();
        protFromCategories.Unknown.ShouldBeEmpty();
        protFromCategories.DeprecationWarnings.ShouldBeEmpty();

        var (catCodes, catUnknown) = IngestionClassificationMapper.MapDbtMeta(
            categoryPollutedMeta,
            activeCodes);
        catCodes.ShouldBe([ClassificationScopes.ConfidentialCode]);
        catUnknown.ShouldBe(["2_INTERNAL"]);

        var combinedMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["classification"] = "2_internal, PII",
            ["data_categories"] = "FINANCIAL"
        };

        var protResult = IngestionClassificationMapper.MapDbtProtection(
            combinedMeta,
            dataCategoryCodes: activeCodes);
        protResult.ProtectionClass.ShouldBe(ProtectionClass.Internal);
        protResult.Unknown.ShouldBeEmpty();
        protResult.DeprecationWarnings.Count.ShouldBe(1);

        var (combinedCodes, combinedUnknown) = IngestionClassificationMapper.MapDbtMeta(
            combinedMeta,
            activeCodes);
        combinedCodes.ShouldBe([ClassificationScopes.FinancialCode, ClassificationScopes.PiiCode]);
        combinedUnknown.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_1468_01_Dbt_sync_without_any_option_maps_legacy_prefixes_with_deprecation_warnings()
    {
        var (svc, domainRepo, classRepo, _, _, _) = await CreateHarnessAsync(["status", "salary"]);

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "2_internal" },
              "columns": {
                "status": { "name": "status", "data_type": "varchar", "tags": [], "meta": { "classification": "1_public" } },
                "salary": { "name": "salary", "data_type": "decimal", "tags": [], "meta": { "classification": "4_secret" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        result.DeprecationWarningsCount.ShouldBe(3);
        result.DeprecationWarnings.ShouldContain(w => w.Contains("2_internal", StringComparison.Ordinal));
        result.DeprecationWarnings.ShouldContain(w => w.Contains("1_public", StringComparison.Ordinal));
        result.DeprecationWarnings.ShouldContain(w => w.Contains("4_secret", StringComparison.Ordinal));
        result.Warnings.ShouldNotContain(w => w.Contains("unknown protection class", StringComparison.OrdinalIgnoreCase));
        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Internal);
        domainRepo.ColumnProtections["status"].Class.ShouldBe(ProtectionClass.Public);
        domainRepo.ColumnProtections["salary"].Class.ShouldBe(ProtectionClass.Secret);
        classRepo.ColumnClassifications.ShouldBeEmpty();
    }

    [Fact]
    public async Task Dbt_sync_maps_all_four_legacy_tokens_supports_dry_run_and_keeps_axis2_clean()
    {
        var (svc, domainRepo, classRepo, _, cacheInvalidator, _) = await CreateHarnessAsync(
            ["public_col", "internal_col", "confidential_col", "secret_col"]);

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "2_internal" },
              "columns": {
                "public_col": { "name": "public_col", "data_type": "varchar", "tags": [], "meta": { "classification": "1_public" } },
                "internal_col": { "name": "internal_col", "data_type": "varchar", "tags": [], "meta": { "protection_class": "2_Internal", "data_categories": "FINANCIAL" } },
                "confidential_col": { "name": "confidential_col", "data_type": "varchar", "tags": [], "meta": { "classification": "3_confidential" } },
                "secret_col": { "name": "secret_col", "data_type": "varchar", "tags": [], "meta": { "classification": "4_secret" } }
              }
            }
          }
        }
        """;

        var optInCaller = MakeCaller(isClusterAdmin: true);

        await using (var dryStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest)))
        {
            var dryResult = await svc.IngestManifestStreamAsync(dryStream, optInCaller, dryRun: true);
            dryResult.Success.ShouldBeTrue();
            dryResult.DeprecationWarningsCount.ShouldBe(5);
            dryResult.DeprecationWarnings.Count.ShouldBe(5);
            dryResult.DeprecationWarningsTruncated.ShouldBeFalse();
        }

        domainRepo.TableProtection.ShouldBeNull();
        domainRepo.ColumnProtections.ShouldBeEmpty();
        cacheInvalidator.InvalidatedTenants.ShouldBeEmpty();

        await using (var liveStream = new MemoryStream(Encoding.UTF8.GetBytes(manifest)))
        {
            var liveResult = await svc.IngestManifestStreamAsync(liveStream, optInCaller, dryRun: false);
            liveResult.Success.ShouldBeTrue();
            liveResult.DeprecationWarningsCount.ShouldBe(5);
            liveResult.DeprecationWarnings.Count.ShouldBe(5);
            liveResult.DeprecationWarnings.ShouldContain(w => w.Contains("1_public", StringComparison.Ordinal) && w.Contains("PUBLIC", StringComparison.Ordinal));
            liveResult.DeprecationWarnings.ShouldContain(w => w.Contains("2_internal", StringComparison.Ordinal) && w.Contains("INTERNAL", StringComparison.Ordinal));
            liveResult.DeprecationWarnings.ShouldContain(w => w.Contains("3_confidential", StringComparison.Ordinal) && w.Contains("CONFIDENTIAL", StringComparison.Ordinal));
            liveResult.DeprecationWarnings.ShouldContain(w => w.Contains("4_secret", StringComparison.Ordinal) && w.Contains("SECRET", StringComparison.Ordinal));
            liveResult.Warnings.Count(w => w.Contains("deprecated", StringComparison.OrdinalIgnoreCase)).ShouldBe(5);
            liveResult.Warnings.ShouldNotContain(w => w.Contains("unknown classification code", StringComparison.OrdinalIgnoreCase));
        }

        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Internal);
        domainRepo.ColumnProtections["public_col"].Class.ShouldBe(ProtectionClass.Public);
        domainRepo.ColumnProtections["internal_col"].Class.ShouldBe(ProtectionClass.Internal);
        domainRepo.ColumnProtections["confidential_col"].Class.ShouldBe(ProtectionClass.Confidential);
        domainRepo.ColumnProtections["secret_col"].Class.ShouldBe(ProtectionClass.Secret);
        cacheInvalidator.InvalidatedTenants.ShouldContain(TenantA.Value);

        classRepo.ColumnClassifications.Select(c => c.Code).ShouldBe([ClassificationScopes.FinancialCode]);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SEC_1468_04_Legacy_mapping_never_downgrades_existing_secret_table_or_column(bool isClusterAdmin)
    {
        var (svc, domainRepo, _, tableId, _, _) = await CreateHarnessAsync(["salary"]);
        var actor = new Sid("seed-admin");
        await domainRepo.SetTableProtectionAsync(TenantA, tableId, new ObjectProtection(ProtectionClass.Secret, null), null, actor);
        await domainRepo.SetProtectionAsync(TenantA, tableId, "salary", new ObjectProtection(ProtectionClass.Secret, null, "INGESTION"), actor);

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "2_internal" },
              "columns": {
                "salary": { "name": "salary", "data_type": "decimal", "tags": [], "meta": { "classification": "1_public" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(
            stream,
            MakeCaller(isClusterAdmin: isClusterAdmin),
            dryRun: false);

        result.Success.ShouldBeTrue();
        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Secret);
        domainRepo.ColumnProtections["salary"].Class.ShouldBe(ProtectionClass.Secret);
        result.Warnings.ShouldContain(w => w.Contains("cannot downgrade protection class from SECRET to INTERNAL", StringComparison.Ordinal));
        result.Warnings.ShouldContain(w => w.Contains("cannot downgrade protection class from SECRET to PUBLIC", StringComparison.Ordinal));
        result.DeprecationWarningsCount.ShouldBe(2);
    }

    [Fact]
    public async Task Dbt_sync_summarizes_logger_deprecation_warnings_per_token_without_unbounded_spam()
    {
        var colNames = Enumerable.Range(1, 25).Select(i => $"col_{i}").ToArray();
        var (svc, domainRepo, _, _, _, logger) = await CreateHarnessAsync(colNames);

        var colsJson = string.Join(",\n", colNames.Select(c =>
            $"\"{c}\": {{ \"name\": \"{c}\", \"data_type\": \"varchar\", \"tags\": [], \"meta\": {{ \"classification\": \"2_internal\" }} }}"));
        var manifest = $$"""
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": {},
              "columns": {
                {{colsJson}}
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(
            stream,
            MakeCaller(isClusterAdmin: false),
            dryRun: false);

        result.Success.ShouldBeTrue();
        result.DeprecationWarningsCount.ShouldBe(25);
        result.DeprecationWarnings.Count.ShouldBe(25);
        foreach (var col in colNames)
        {
            domainRepo.ColumnProtections[col].Class.ShouldBe(ProtectionClass.Internal);
        }

        var deprecationLogs = logger.WarningMessages
            .Where(m => m.Contains("deprecated legacy protection class", StringComparison.OrdinalIgnoreCase))
            .ToList();
        deprecationLogs.Count.ShouldBe(1);
        deprecationLogs[0].ShouldContain("2_internal");
        deprecationLogs[0].ShouldContain("25 object(s)");
    }

    [Fact]
    public async Task Dbt_sync_migrating_from_stored_legacy_prefix_to_canonical_internal_succeeds_for_dbt_admin()
    {
        var (svc, domainRepo, _, _, _, _, metaRepo) = await CreateHarnessWithRepoAsync(["department"]);
        var existing = (await metaRepo.GetTableMetadataAsync(new TableIdentifier("hr", "core", "employees")))!;
        var updatedCols = existing.Columns.Select(c => new TableColumn
        {
            Id = c.Id,
            TableId = c.TableId,
            ColumnName = c.ColumnName,
            DataType = c.DataType,
            Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "2_internal" }
        }).ToList();
        await metaRepo.UpsertTableMetadataAsync(existing with { Columns = updatedCols });

        const string migratedManifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "Internal" },
              "columns": {
                "department": { "name": "department", "data_type": "varchar", "tags": [], "meta": { "classification": "Internal" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(migratedManifest));
        var result = await svc.IngestManifestStreamAsync(
            stream,
            MakeCaller(isClusterAdmin: false),
            dryRun: false);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldBeEmpty();
        result.DeprecationWarnings.ShouldBeEmpty();
        result.DeprecationWarningsCount.ShouldBe(0);
        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Internal);
        domainRepo.ColumnProtections["department"].Class.ShouldBe(ProtectionClass.Internal);
        var storedColMeta = (await metaRepo.GetTableMetadataAsync(new TableIdentifier("hr", "core", "employees")))!.Columns.Single().Meta;
        storedColMeta["classification"].ShouldBe("Internal");
    }

    [Fact]
    public async Task Dbt_sync_tenant_overload_maps_legacy_prefixes_without_any_option()
    {
        var (svc, domainRepo, _, _, _, _) = await CreateHarnessAsync(["department"]);

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "2_internal" },
              "columns": {
                "department": { "name": "department", "data_type": "varchar", "tags": [], "meta": { "classification": "2_internal" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(stream, dryRun: false, tenant: TenantA);
        result.DeprecationWarningsCount.ShouldBe(2);
        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Internal);
        domainRepo.ColumnProtections["department"].Class.ShouldBe(ProtectionClass.Internal);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("5_foo")]
    [InlineData("02_internal")]
    [InlineData("2-internal")]
    [InlineData("foo")]
    public async Task SEC_1468_05_Dbt_sync_fails_closed_to_confidential_on_malformed_numbered_tokens(string token)
    {
        var (svc, domainRepo, _, _, _, _) = await CreateHarnessAsync(["department"]);

        var manifest = $$"""
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "{{token}}" },
              "columns": {
                "department": { "name": "department", "data_type": "varchar", "tags": [], "meta": { "protection_class": "{{token}}" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        result.DeprecationWarningsCount.ShouldBe(0);
        result.Warnings.ShouldContain(w => w.Contains("unknown protection class", StringComparison.OrdinalIgnoreCase) && w.Contains(token.ToUpperInvariant(), StringComparison.Ordinal));
        domainRepo.TableProtection?.Class.ShouldBe(ProtectionClass.Confidential);
        domainRepo.ColumnProtections["department"].Class.ShouldBe(ProtectionClass.Confidential);
    }

    [Fact]
    public async Task Dbt_sync_without_governance_repository_still_reports_legacy_deprecations()
    {
        var (svc, _, _, _, _, _, _) = await CreateHarnessWithRepoAsync(["department"], withGovernanceRepository: false);

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.hr.employees": {
              "name": "employees",
              "database": "hr",
              "schema": "core",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": { "classification": "4_secret" },
              "columns": {
                "department": { "name": "department", "data_type": "varchar", "tags": [], "meta": { "classification": "2_internal" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        result.DeprecationWarningsCount.ShouldBe(2);
        result.DeprecationWarnings.ShouldContain(w => w.Contains("4_secret", StringComparison.Ordinal));
        result.DeprecationWarnings.ShouldContain(w => w.Contains("2_internal", StringComparison.Ordinal));
    }

    private static DbtGovernanceImportCaller MakeCaller(bool isClusterAdmin = false) =>
        new(
            new VirtualFilterActor(new Sid("S-1-5-21-TEST"), IsSync: false, null),
            TenantA,
            IsClusterAdmin: isClusterAdmin,
            IsGovernanceAdmin: !isClusterAdmin);

    private static async Task<(
        DbtMetadataIngestionService Service,
        InMemoryProtectionDomainRepository DomainRepo,
        TestInMemoryClassificationStore ClassRepo,
        Guid TableId,
        RecordingCacheInvalidator CacheInvalidator,
        CapturingLogger Logger)> CreateHarnessAsync(IReadOnlyList<string> columnNames)
    {
        var tuple = await CreateHarnessWithRepoAsync(columnNames);
        return (tuple.Service, tuple.DomainRepo, tuple.ClassRepo, tuple.TableId, tuple.CacheInvalidator, tuple.Logger);
    }

    private static async Task<(
        DbtMetadataIngestionService Service,
        InMemoryProtectionDomainRepository DomainRepo,
        TestInMemoryClassificationStore ClassRepo,
        Guid TableId,
        RecordingCacheInvalidator CacheInvalidator,
        CapturingLogger Logger,
        CountingBatchTableMetadataRepository MetaRepo)> CreateHarnessWithRepoAsync(IReadOnlyList<string> columnNames, bool withGovernanceRepository = true)
    {
        var tableId = Guid.NewGuid();
        var metaRepo = new CountingBatchTableMetadataRepository();
        var columns = columnNames
            .Select(name => new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = name, DataType = "varchar" })
            .ToList();

        await metaRepo.UpsertTableMetadataAsync(new TableMetadata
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
            Columns = columns
        });

        var domainRepo = new InMemoryProtectionDomainRepository();
        var cacheInvalidator = new RecordingCacheInvalidator();
        var classRepo = new TestInMemoryClassificationStore(TenantA.Value);
        var logger = new CapturingLogger();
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
            logger,
            new NullAuditLogRepository(),
            classificationRepository: classRepo,
            timeProvider: new AdjustableClassificationTimeProvider(FixedNow),
            governanceDomainRepository: withGovernanceRepository ? domainRepo : null,
            governanceCacheInvalidator: cacheInvalidator,
            ingestionColumnWriter: Autheris.Application.Policy.Classification.IngestionColumnWriter.Over(columnService, Autheris.Tests.Unit.TestSupport.TableProtectionServices.For(domainRepo, metaRepo, new AdjustableClassificationTimeProvider(FixedNow))));

        return (svc, domainRepo, classRepo, tableId, cacheInvalidator, logger, metaRepo);
    }

    private sealed class CapturingLogger : ILogger<DbtMetadataIngestionService>
    {
        public List<string> WarningMessages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel == LogLevel.Warning)
            {
                WarningMessages.Add(formatter(state, exception));
            }
        }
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
}

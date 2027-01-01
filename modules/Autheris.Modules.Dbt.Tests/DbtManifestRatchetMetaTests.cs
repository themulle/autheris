namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Governance.Classification;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class DbtManifestRatchetMetaTests
{
    private static readonly TableIdentifier TableId = new("warehouse", "analytics", "customers");

    [Fact]
    public void MergeColumnMeta_KeepsAStoredCategoryThatTheIncomingSetNoLongerNames()
    {
        var stored = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classifications"] = "PII, FINANCIAL" };
        var suppressed = new List<DbtSuppressedRelaxation>();

        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            stored,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classifications"] = "PII" },
            suppressed,
            NullLogger.Instance);

        merged["classifications"].ShouldBe("PII, FINANCIAL");
        suppressed.ShouldContain(s => s.Field == "email.classification");
    }

    [Fact]
    public void MergeColumnMeta_DropsNonRatchetKeysMissingFromIncoming_EvenWhenIncomingIsEmpty()
    {
        var stored = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["classification"] = "secret",
            ["classifications"] = "INTERNAL",
            ["custom_tag"] = "legacy",
            ["long_description"] = "Old long desc"
        };

        var suppressed = new List<DbtSuppressedRelaxation>();

        var mergedNonEmpty = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            stored,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["schutzklasse"] = "2_internal" },
            suppressed,
            NullLogger.Instance);

        mergedNonEmpty["classification"].ShouldBe("secret");
        mergedNonEmpty["classifications"].ShouldBe("INTERNAL");
        mergedNonEmpty.ContainsKey("custom_tag").ShouldBeFalse();
        mergedNonEmpty.ContainsKey("long_description").ShouldBeFalse();
        mergedNonEmpty["schutzklasse"].ShouldBe("2_internal");
        suppressed.ShouldContain(s => s.Field == "email.classification");

        suppressed.Clear();
        var mergedAdmin = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            stored,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["schutzklasse"] = "2_internal" },
            suppressed,
            NullLogger.Instance,
            allowClassificationRelaxation: true);

        mergedAdmin.ContainsKey("classification").ShouldBeFalse();
        mergedAdmin.ContainsKey("classifications").ShouldBeFalse();
        mergedAdmin.ContainsKey("custom_tag").ShouldBeFalse();
        mergedAdmin.ContainsKey("long_description").ShouldBeFalse();
        mergedAdmin["schutzklasse"].ShouldBe("2_internal");
        suppressed.ShouldBeEmpty();

        var mergedEmpty = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            stored,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            suppressed,
            NullLogger.Instance,
            allowClassificationRelaxation: true);

        mergedEmpty.ShouldBeEmpty();
        suppressed.ShouldBeEmpty();

        var mergedNull = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            stored,
            incomingMeta: null,
            suppressed,
            NullLogger.Instance,
            allowClassificationRelaxation: true);

        mergedNull.ShouldBeEmpty();
        suppressed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MergeColumnMeta_PreservesProtectedAndReleaseKeys_WhileDroppingStaleNonRatchetKeys()
    {
        var stored = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["pii"] = "true",
            ["is_pii"] = "1",
            ["sensitivity"] = "HIGH",
            ["release_value_list"] = "false",
            ["release_allowed_values"] = "false",
            ["release_custom"] = "false",
            ["classification_review"] = "approved",
            ["classification"] = "secret",
            ["obsolete_key"] = "drop_me"
        };

        var incoming = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["schutzklasse"] = "2_internal"
        };

        var suppressed = new List<DbtSuppressedRelaxation>();
        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            stored,
            incoming,
            suppressed,
            NullLogger.Instance);

        merged["pii"].ShouldBe("true");
        merged["is_pii"].ShouldBe("1");
        merged["sensitivity"].ShouldBe("HIGH");
        merged["release_value_list"].ShouldBe("false");
        merged["release_allowed_values"].ShouldBe("false");
        merged["release_custom"].ShouldBe("false");
        merged["classification_review"].ShouldBe("approved");
        merged["classification"].ShouldBe("secret");
        merged["schutzklasse"].ShouldBe("2_internal");
        merged.ContainsKey("obsolete_key").ShouldBeFalse();
        suppressed.ShouldContain(s => s.Field == "email.pii");
        suppressed.ShouldContain(s => s.Field == "email.classification");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MergeColumnMeta_PreservesProtectedKeys_WhenIncomingMetaIsEmpty()
    {
        var stored = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["pii"] = "true",
            ["sensitivity"] = "SECRET",
            ["release_value_list"] = "false",
            ["classification_review"] = "reviewed",
            ["classification"] = "secret"
        };

        var suppressed = new List<DbtSuppressedRelaxation>();
        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "ssn",
            stored,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            suppressed,
            NullLogger.Instance);

        merged["pii"].ShouldBe("true");
        merged["sensitivity"].ShouldBe("SECRET");
        merged["release_value_list"].ShouldBe("false");
        merged["classification_review"].ShouldBe("reviewed");
        merged["classification"].ShouldBe("secret");
        suppressed.ShouldContain(s => s.Field == "ssn.pii");
        suppressed.ShouldContain(s => s.Field == "ssn.classification");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("internal")]
    [InlineData("confidential")]
    [InlineData("2_internal")]
    public void MergeColumnMeta_DbtAdmin_DroppedNonSecretProtectionClass_IsRemovedWithoutSuppression(string storedClass)
    {
        // Intended: a protection class below Secret is owned by dbt, so a dropped key (or a stored deprecated numbered prefix below Secret) is removed for a non-admin too.
        var stored = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = storedClass };
        var suppressed = new List<DbtSuppressedRelaxation>();
        var removed = new List<string>();

        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId, "email", stored, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), suppressed, NullLogger.Instance, removed);

        merged.ContainsKey("classification").ShouldBeFalse();
        suppressed.ShouldBeEmpty();
        removed.ShouldContain("classification");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MergeColumnMeta_DbtAdmin_LowersProtectionClassBelowSecret_ButNeverLeavesSecret()
    {
        var suppressed = new List<DbtSuppressedRelaxation>();
        var lowered = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "confidential" },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "internal" },
            suppressed,
            NullLogger.Instance);

        lowered["classification"].ShouldBe("internal");
        suppressed.ShouldBeEmpty();

        var kept = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "secret" },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "internal" },
            suppressed,
            NullLogger.Instance);

        kept["classification"].ShouldBe("secret");
        suppressed.ShouldContain(s => s.Field == "email.classification");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MergeColumnMeta_DbtAdmin_UnknownIncomingToken_WithNoRatchetedStoredValue_IsLetThroughToFailClosed()
    {
        var suppressed = new List<DbtSuppressedRelaxation>();
        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "internal" },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "foo" },
            suppressed,
            NullLogger.Instance);

        merged["classification"].ShouldBe("foo");
        suppressed.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MergeColumnMeta_DbtAdmin_StoredLegacyInternalPrefix_IsReplacedByIncomingCanonicalClassWithoutSuppression()
    {
        var suppressed = new List<DbtSuppressedRelaxation>();
        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "2_internal" },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "internal" },
            suppressed,
            NullLogger.Instance);

        merged["classification"].ShouldBe("internal");
        suppressed.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("secret", "4_secret")]
    [InlineData("4_secret", "4_secret")]
    [InlineData("4_secret", "secret")]
    public void MergeColumnMeta_DbtAdmin_SecretStoredOrIncomingInEitherSpelling_IsNotSuppressedWhenStillSecret(string storedValue, string incomingValue)
    {
        var suppressed = new List<DbtSuppressedRelaxation>();
        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = storedValue },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = incomingValue },
            suppressed,
            NullLogger.Instance);

        merged["classification"].ShouldBe(incomingValue);
        suppressed.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("internal")]
    [InlineData("3_confidential")]
    [InlineData(null)]
    public void MergeColumnMeta_DbtAdmin_StoredLegacySecret_IsKeptAndSuppressionReportedWhenIncomingIsLowerOrOmitted(string? incomingValue)
    {
        var suppressed = new List<DbtSuppressedRelaxation>();
        var incoming = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (incomingValue is not null)
        {
            incoming["classification"] = incomingValue;
        }

        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = "4_secret" },
            incoming,
            suppressed,
            NullLogger.Instance);

        merged["classification"].ShouldBe("4_secret");
        suppressed.ShouldContain(s => s.Field == "email.classification");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("RESTRICTED, foo")]
    [InlineData("PII, foo")]
    public void MergeColumnMeta_DbtAdmin_StoredRealCategoryWithUnknownToken_IsPreservedWhenKeyOmitted(string storedValue)
    {
        var suppressed = new List<DbtSuppressedRelaxation>();
        var merged = DbtManifestRatchet.MergeColumnMeta(
            TableId,
            "email",
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["classification"] = storedValue },
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            suppressed,
            NullLogger.Instance);

        merged["classification"].ShouldBe(storedValue);
        suppressed.ShouldContain(s => s.Field == "email.classification");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Sync_WhenPiiAndUnknownClassificationBothDropped_PreservesPiiAndDropsClassification()
    {
        var colId = Guid.NewGuid();
        var tableGuid = Guid.NewGuid();
        var metaRepo = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = TableId,
            Table = new Table
            {
                Id = tableGuid,
                SourceName = "warehouse",
                SchemaName = "analytics",
                TableName = "customers",
                SourceType = "PostgreSQL",
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns =
            [
                new TableColumn
                {
                    Id = colId,
                    TableId = tableGuid,
                    ColumnName = "email",
                    DataType = "varchar",
                    Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["pii"] = "true",
                        ["classification"] = "2_internal"
                    }
                }
            ]
        });

        var classRepo = new FakeClassificationRepository();
        await classRepo.AssignColumnClassificationAsync(new ColumnClassification
        {
            Scope = ClassificationScopes.Global,
            TableColumnId = colId.ToString(),
            Code = ClassificationScopes.PiiCode,
            Source = "INGESTION",
            AssignedBy = "system:dbt-sync",
            AssignedAt = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero)
        });
        await classRepo.AssignColumnClassificationAsync(new ColumnClassification
        {
            Scope = ClassificationScopes.Global,
            TableColumnId = colId.ToString(),
            Code = ClassificationScopes.ConfidentialCode,
            Source = "INGESTION",
            AssignedBy = "system:dbt-sync",
            AssignedAt = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero)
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
            new InMemoryAuditLogRepository(),
            FakeSourceColumnProbe.Unavailable,
            classificationRepository: classRepo,
            ingestionColumnWriter: Autheris.Application.Policy.Classification.IngestionColumnWriter.Over(new InMemoryColumnClassificationService(
                classRepo.Rows, InMemoryColumnClassificationService.ResolverOf(() => metaRepo.GetAllTablesAsync().GetAwaiter().GetResult()))));

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.proj.customers": {
              "name": "customers",
              "database": "warehouse",
              "schema": "analytics",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": {},
              "columns": {
                "email": { "name": "email", "data_type": "varchar", "tags": [], "meta": {} }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.Warnings.ShouldNotContain(w => w.Contains("unknown classification code(s)", StringComparison.Ordinal));
        result.SuppressedRelaxations.ShouldContain(s => s.Field == "email.pii");
        result.RemovedColumnMetaKeys.ShouldContain(k => k.ColumnName == "email" && string.Equals(k.Key, "classification", StringComparison.OrdinalIgnoreCase));
        result.RemovedColumnClassifications.ShouldContain(c => c.ColumnName == "email" && c.Code == ClassificationScopes.ConfidentialCode && c.Source == "INGESTION");

        var updatedMeta = (await metaRepo.GetTableMetadataAsync(TableId))!.Columns.Single().Meta;
        updatedMeta["pii"].ShouldBe("true");
        updatedMeta.ContainsKey("classification").ShouldBeFalse();

        classRepo.Rows.ShouldContain(r => r.Code == ClassificationScopes.PiiCode && r.Source == "INGESTION");
        classRepo.Rows.ShouldNotContain(r => r.Code == ClassificationScopes.ConfidentialCode);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("omitted_column", true)]
    [InlineData("omitted_meta", true)]
    [InlineData("typo_token", true)]
    [InlineData("lowered_public", true)]
    [InlineData("omitted_column", false)]
    [InlineData("omitted_meta", false)]
    [InlineData("typo_token", false)]
    [InlineData("lowered_public", false)]
    public async Task SEC_DbtAdmin_CannotDowngradeOrDrop_StoredPiiSpecialClassification(string scenario, bool seedMetaClassification)
    {
        var colId = Guid.NewGuid();
        var tableGuid = Guid.NewGuid();
        var initialMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (seedMetaClassification)
        {
            initialMeta["classification"] = ClassificationScopes.PiiSpecialCode;
        }

        var metaRepo = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = TableId,
            Table = new Table
            {
                Id = tableGuid,
                SourceName = "warehouse",
                SchemaName = "analytics",
                TableName = "customers",
                SourceType = "PostgreSQL",
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns =
            [
                new TableColumn
                {
                    Id = colId,
                    TableId = tableGuid,
                    ColumnName = "email",
                    DataType = "varchar",
                    Meta = initialMeta
                }
            ]
        });

        var classRepo = new FakeClassificationRepository();
        await classRepo.AssignColumnClassificationAsync(new ColumnClassification
        {
            Scope = ClassificationScopes.Global,
            TableColumnId = colId.ToString(),
            Code = ClassificationScopes.PiiSpecialCode,
            Source = "INGESTION",
            AssignedBy = "system:dbt-sync",
            AssignedAt = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero)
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
            new InMemoryAuditLogRepository(),
            FakeSourceColumnProbe.Unavailable,
            classificationRepository: classRepo,
            ingestionColumnWriter: Autheris.Application.Policy.Classification.IngestionColumnWriter.Over(new InMemoryColumnClassificationService(
                classRepo.Rows, InMemoryColumnClassificationService.ResolverOf(() => metaRepo.GetAllTablesAsync().GetAwaiter().GetResult()))));

        var columnsJson = scenario switch
        {
            "omitted_column" => "{}",
            "omitted_meta" => """{ "email": { "name": "email", "data_type": "varchar", "tags": [], "meta": {} } }""",
            "typo_token" => """{ "email": { "name": "email", "data_type": "varchar", "tags": [], "meta": { "classification": "PII_SPECAL" } } }""",
            "lowered_public" => """{ "email": { "name": "email", "data_type": "varchar", "tags": [], "meta": { "classification": "PUBLIC" } } }""",
            _ => throw new ArgumentOutOfRangeException(nameof(scenario))
        };

        var manifest = $$"""
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.proj.customers": {
              "name": "customers",
              "database": "warehouse",
              "schema": "analytics",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": {},
              "columns": {{columnsJson}}
            }
          }
        }
        """;

        var dbtAdminCaller = new DbtGovernanceImportCaller(
            new Autheris.Application.VirtualFilters.VirtualFilterActor(new Sid("S-1-5-21-DBT-ADMIN"), IsSync: false, null));

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsync(stream, dbtAdminCaller, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldContain(s => s.Table == TableId && s.Field == "email.classification");
        result.RemovedColumnClassifications.ShouldBeEmpty();
        classRepo.Rows.ShouldContain(r => r.Code == ClassificationScopes.PiiSpecialCode && r.Source == "INGESTION");
        classRepo.Rows.ShouldNotContain(r => r.Code == ClassificationScopes.ConfidentialCode);
        classRepo.Rows.ShouldNotContain(r => r.Code == ClassificationScopes.PublicCode);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_ClusterAdmin_MayLower_StoredPiiSpecialClassification()
    {
        var colId = Guid.NewGuid();
        var tableGuid = Guid.NewGuid();
        var metaRepo = new InMemoryTableMetadataRepository(new TableMetadata
        {
            Identifier = TableId,
            Table = new Table
            {
                Id = tableGuid,
                SourceName = "warehouse",
                SchemaName = "analytics",
                TableName = "customers",
                SourceType = "PostgreSQL",
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns =
            [
                new TableColumn
                {
                    Id = colId,
                    TableId = tableGuid,
                    ColumnName = "email",
                    DataType = "varchar",
                    Meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["classification"] = ClassificationScopes.PiiSpecialCode
                    }
                }
            ]
        });

        var classRepo = new FakeClassificationRepository();
        await classRepo.AssignColumnClassificationAsync(new ColumnClassification
        {
            Scope = ClassificationScopes.Global,
            TableColumnId = colId.ToString(),
            Code = ClassificationScopes.PiiSpecialCode,
            Source = "INGESTION",
            AssignedBy = "system:dbt-sync",
            AssignedAt = new DateTimeOffset(2026, 11, 1, 0, 0, 0, TimeSpan.Zero)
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
            new InMemoryAuditLogRepository(),
            FakeSourceColumnProbe.Unavailable,
            classificationRepository: classRepo,
            ingestionColumnWriter: Autheris.Application.Policy.Classification.IngestionColumnWriter.Over(new InMemoryColumnClassificationService(
                classRepo.Rows, InMemoryColumnClassificationService.ResolverOf(() => metaRepo.GetAllTablesAsync().GetAwaiter().GetResult()))));

        const string manifest = """
        {
          "metadata": { "dbt_version": "1.8.0" },
          "nodes": {
            "model.proj.customers": {
              "name": "customers",
              "database": "warehouse",
              "schema": "analytics",
              "config": { "materialized": "table" },
              "tags": [],
              "meta": {},
              "columns": {
                "email": { "name": "email", "data_type": "varchar", "tags": [], "meta": { "classification": "PUBLIC" } }
              }
            }
          }
        }
        """;

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(manifest));
        var result = await svc.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false, CancellationToken.None);

        result.Success.ShouldBeTrue();
        result.SuppressedRelaxations.ShouldBeEmpty();
        result.RemovedColumnClassifications.ShouldContain(c => c.ColumnName == "email" && c.Code == ClassificationScopes.PiiSpecialCode);
        classRepo.Rows.ShouldNotContain(r => r.Code == ClassificationScopes.PiiSpecialCode);
        classRepo.Rows.ShouldNotContain(r => r.Code == ClassificationScopes.PublicCode);
    }

    private sealed class FakeClassificationRepository : IClassificationRepository
    {
        public List<ColumnClassification> Rows { get; } = [];

        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<DataClassification>>([]);

        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default)
            => Task.FromResult<DataClassification?>(null);

        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, int? expectedVersion, CancellationToken ct = default)
            => Task.FromResult(classification);

        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([]);

        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default)
            => Task.FromResult<ClassificationMaskRule?>(null);

        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, int? expectedVersion, CancellationToken ct = default)
            => Task.FromResult(rule);

        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ColumnClassification>>(Rows.Where(r => r.TableColumnId == tableColumnId).ToList());

        public Task AssignColumnClassificationAsync(ColumnClassification assignment, CancellationToken ct = default)
        {
            Rows.RemoveAll(r => r.Scope == assignment.Scope && r.TableColumnId == assignment.TableColumnId && r.Code == assignment.Code);
            Rows.Add(assignment);
            return Task.CompletedTask;
        }

        public Task<bool> RemoveColumnClassificationAsync(string scope, string tableColumnId, string code, CancellationToken ct = default)
            => Task.FromResult(Rows.RemoveAll(r => r.Scope == scope && r.TableColumnId == tableColumnId && r.Code == code) > 0);

        public Task<IReadOnlyList<ColumnMaskOverride>> GetColumnMaskOverridesAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ColumnMaskOverride>>([]);

        public Task<ColumnMaskOverride> UpsertColumnMaskOverrideAsync(ColumnMaskOverride maskOverride, CancellationToken ct = default)
            => Task.FromResult(maskOverride);

        public Task<bool> DeleteColumnMaskOverrideAsync(string scope, string tableColumnId, string? code, CancellationToken ct = default)
            => Task.FromResult(false);

        public Task<bool> IsClassificationReferencedAsync(string scope, string code, CancellationToken ct = default)
            => Task.FromResult(false);
    }
}

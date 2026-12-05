namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Application.VirtualFilters;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class DbtNonPersonalClassificationGateTests
{
    private static readonly TableIdentifier TargetTable = new("warehouse", "analytics", "orders_mart");
    private static readonly TenantId TenantA = new("warehouse");

    private static GatewayOptions BuildOptions(bool activateNewTables = false)
    {
        var sources = new SqlDataSourceOptions();
        sources.Connections["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        return new GatewayOptions
        {
            Tenancy = new TenancyOptions { DefaultTenantId = TenantA.Value },
            Dbt = new DbtOptions { CreateMissingTables = true, ActivateNewTables = activateNewTables },
            DataSources = sources
        };
    }

    private static (DbtMetadataIngestionService Service, InMemoryTableMetadataRepository Repo, InMemoryAuditWriter AuditWriter)
        CreateHarness(IClassificationRepository? classificationRepo = null, bool activateNewTables = false, params TableMetadata[] seeded)
    {
        var repo = new InMemoryTableMetadataRepository(seeded);
        var auditWriter = new InMemoryAuditWriter();
        var auditLog = new InMemoryAuditLogRepository();
        var service = new DbtMetadataIngestionService(
            new InMemoryDbtProposalRepository(),
            repo,
            new InMemoryLineageGraphStore(),
            null,
            Options.Create(BuildOptions(activateNewTables)),
            null,
            null,
            null,
            null,
            null,
            null,
            NullLogger<DbtMetadataIngestionService>.Instance,
            auditLog,
            classificationRepository: classificationRepo,
            auditWriter: auditWriter);
        return (service, repo, auditWriter);
    }

    private static DbtGovernanceImportCaller MakeCaller(
        string actorSid = "user:alice",
        bool isClusterAdmin = false,
        bool isGovernanceAdmin = true) =>
        new(
            new VirtualFilterActor(new Sid(actorSid), IsSync: false, null),
            TenantA,
            IsClusterAdmin: isClusterAdmin,
            IsGovernanceAdmin: isGovernanceAdmin);

    private static string BuildFirstImportManifest(
        Dictionary<string, object?> columnMeta,
        string[]? columnTags = null,
        string columnName = "amount")
    {
        var manifest = new
        {
            metadata = new { dbt_version = "1.8.0", project_name = "analytics" },
            nodes = new Dictionary<string, object>
            {
                ["model.analytics.orders_mart"] = new
                {
                    name = "orders_mart",
                    database = "warehouse",
                    schema = "analytics",
                    description = "Orders aggregate mart",
                    config = new { materialized = "table" },
                    tags = Array.Empty<string>(),
                    meta = new Dictionary<string, object?> { ["autheris.non_personal"] = true },
                    columns = new Dictionary<string, object>
                    {
                        ["id"] = new
                        {
                            name = "id",
                            data_type = "bigint",
                            description = "Surrogate key",
                            tags = Array.Empty<string>(),
                            meta = new Dictionary<string, object?> { ["classification"] = "public" }
                        },
                        [columnName] = new
                        {
                            name = columnName,
                            data_type = "varchar",
                            description = "Target column",
                            tags = columnTags ?? Array.Empty<string>(),
                            meta = columnMeta
                        }
                    },
                    depends_on = new { nodes = Array.Empty<string>() }
                }
            }
        };

        return JsonSerializer.Serialize(manifest);
    }

    [Fact]
    public async Task FirstImport_ColumnWithFinancialDataCategory_ForcesNonPersonalFalseAndWarns()
    {
        var (svc, repo, auditWriter) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["data_categories"] = "FINANCIAL"
        });

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        result.CreatedTables.ShouldContain(TargetTable.ToString());
        var stored = repo.Peek(TargetTable).ShouldNotBeNull();
        stored.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("amount", StringComparison.Ordinal) &&
            w.Contains("FINANCIAL", StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
        auditWriter.Entries.ShouldNotContain(e => e.EventType == AuditEventTypes.CatalogMinGroupSizeChanged);
    }

    [Theory]
    [InlineData("PII")]
    [InlineData("PII_SPECIAL")]
    [InlineData("CREDENTIALS")]
    [InlineData("CONFIDENTIAL")]
    [InlineData("PERSONAL")]
    public async Task FirstImport_ColumnWithSensitiveClassification_ForcesNonPersonalFalseAndWarns(string classificationToken)
    {
        var (svc, repo, _) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["classification"] = classificationToken
        }, columnName: "subject_attr");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        var stored = repo.Peek(TargetTable).ShouldNotBeNull();
        stored.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("subject_attr", StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("confidential")]
    [InlineData("secret")]
    [InlineData("CONFIDENTIAL")]
    [InlineData("SECRET")]
    public async Task FirstImport_ColumnWithConfidentialOrSecretProtectionClass_ForcesNonPersonalFalseAndWarns(string protectionClass)
    {
        var (svc, repo, _) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["protection_class"] = protectionClass
        }, columnName: "contract_value");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        var stored = repo.Peek(TargetTable).ShouldNotBeNull();
        stored.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("contract_value", StringComparison.Ordinal) &&
            w.Contains(protectionClass.ToUpperInvariant(), StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("classification", "UNKNOWN_TIER")]
    [InlineData("data_categories", "UNKNOWN_CATEGORY")]
    [InlineData("protection_class", "02_internal")]
    [InlineData("protection_class", "FINANCIAL")]
    public async Task FirstImport_ColumnWithUnknownClassificationOrProtectionToken_FailsClosedToNonPersonalFalse(string key, string token)
    {
        var (svc, repo, _) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            [key] = token
        }, columnName: "mystery_col");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        var stored = repo.Peek(TargetTable).ShouldNotBeNull();
        stored.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("mystery_col", StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task FirstImport_ColumnWithCustomActiveClassification_ForcesNonPersonalFalseAndWarns()
    {
        var classRepo = new FakeClassificationRepository([
            new DataClassification
            {
                Scope = ClassificationScopes.Global,
                Code = ClassificationScopes.PublicCode,
                DisplayName = "Public",
                RestrictionRank = 0,
                IsActive = true
            },
            new DataClassification
            {
                Scope = ClassificationScopes.Global,
                Code = "TAX_IDENTIFIER",
                DisplayName = "Tax Identifier",
                RestrictionRank = 50,
                IsActive = true
            }
        ]);

        var (svc, repo, _) = CreateHarness(classificationRepo: classRepo);
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["data_categories"] = "TAX_IDENTIFIER"
        }, columnName: "vat_no");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        var stored = repo.Peek(TargetTable).ShouldNotBeNull();
        stored.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("vat_no", StringComparison.Ordinal) &&
            w.Contains("TAX_IDENTIFIER", StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("public")]
    [InlineData("internal")]
    public async Task FirstImport_PublicOrInternalOnlyColumns_AllowsNonPersonalAndAuditsCallerSidWithViaField(string protectionClass)
    {
        var (svc, repo, auditWriter) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["protection_class"] = protectionClass,
            ["data_categories"] = "PUBLIC"
        }, columnTags: ["id", "Classification.PUBLIC"], columnName: "total_orders");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(actorSid: "user:alice"), dryRun: false);

        result.Success.ShouldBeTrue();
        var stored = repo.Peek(TargetTable).ShouldNotBeNull();
        stored.Table.NonPersonal.ShouldBeTrue();
        result.Warnings.ShouldNotContain(w => w.Contains("forced to false", StringComparison.OrdinalIgnoreCase));

        var audit = auditWriter.Entries
            .Where(e => e.EventType == AuditEventTypes.CatalogMinGroupSizeChanged)
            .ShouldHaveSingleItem();
        audit.ActorSid.Value.ShouldBe("user:alice");
        audit.TargetTable.ShouldBe(TargetTable.ToString());
        audit.Decision.ShouldBe("ALLOW");

        using var details = JsonDocument.Parse(audit.DetailsJson);
        details.RootElement.GetProperty("source").GetString().ShouldBe("dbt");
        details.RootElement.GetProperty("via").GetString().ShouldBe("system:dbt-sync");
        details.RootElement.GetProperty("before").GetProperty("nonPersonal").GetBoolean().ShouldBeFalse();
        details.RootElement.GetProperty("after").GetProperty("nonPersonal").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public async Task FirstImport_Legacy2Internal_AllowsNonPersonal_WhileLegacy3ConfidentialAndLegacy4SecretBlock()
    {
        var (svc, repo, auditWriter) = CreateHarness(activateNewTables: true);
        var internalJson = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["protection_class"] = "2_internal"
        }, columnName: "region_code");

        await using (var s1 = new MemoryStream(Encoding.UTF8.GetBytes(internalJson)))
        {
            var r1 = await svc.IngestManifestStreamAsync(s1, MakeCaller(actorSid: "user:alice"), dryRun: false);
            r1.Success.ShouldBeTrue();
        }

        repo.Peek(TargetTable)!.Table.NonPersonal.ShouldBeTrue();
        auditWriter.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.CatalogMinGroupSizeChanged &&
            e.ActorSid.Value == "user:alice");

        var confidentialJson = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["protection_class"] = "3_confidential"
        }, columnName: "region_code");

        await using (var s2 = new MemoryStream(Encoding.UTF8.GetBytes(confidentialJson)))
        {
            var r2 = await svc.IngestManifestStreamAsync(s2, MakeCaller(actorSid: "user:bob"), dryRun: false);
            r2.Success.ShouldBeTrue();
            r2.Warnings.ShouldContain(w => w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
        }

        repo.Peek(TargetTable)!.Table.NonPersonal.ShouldBeFalse();
        auditWriter.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.CatalogMinGroupSizeChanged &&
            e.ActorSid.Value == "user:bob");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task FirstImport_Legacy4SecretColumn_ForcesNonPersonalFalseWithoutAnyOption()
    {
        var (svc, repo, _) = CreateHarness(activateNewTables: true);
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["protection_class"] = "4_secret"
        }, columnName: "region_code");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        repo.Peek(TargetTable)!.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w => w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("Classification.FINANCIAL")]
    [InlineData("PII.Email")]
    [InlineData("GDPR.Article9")]
    [InlineData("pii")]
    [InlineData("ssn")]
    [InlineData("confidential")]
    public async Task FirstImport_SensitiveColumnTag_ForcesNonPersonalFalseAndWarns(string sensitiveTag)
    {
        var (svc, repo, _) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>(), columnTags: [sensitiveTag], columnName: "tag_col");

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        repo.Peek(TargetTable)!.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("tag_col", StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task DirectApplyAsync_WithoutCallerSid_FallsBackToSystemDbtSyncAndPreservesViaField()
    {
        var auditWriter = new InMemoryAuditWriter();
        var warnings = new List<string>();
        var model = new DbtModelDefinition(
            "model.analytics.orders_mart",
            "orders_mart",
            "warehouse",
            "analytics",
            "table",
            null,
            [],
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["autheris.non_personal"] = "true" },
            new Dictionary<string, DbtColumnDefinition>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_count"] = new("order_count", "bigint", null, [], new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase))
            },
            []);

        var (_, nonPersonal) = await DbtCatalogPrivacyMeta.ApplyAsync(
            model,
            existingMetadata: null,
            TargetTable,
            storedMinGroupSize: null,
            storedNonPersonal: false,
            auditWriter,
            TenantA,
            hasStanding: true,
            warnings,
            NullLogger.Instance,
            CancellationToken.None,
            callerSid: null);

        nonPersonal.ShouldBeTrue();
        var audit = auditWriter.Entries.ShouldHaveSingleItem();
        audit.ActorSid.Value.ShouldBe("system:dbt-sync");
        using var details = JsonDocument.Parse(audit.DetailsJson);
        details.RootElement.GetProperty("via").GetString().ShouldBe("system:dbt-sync");
    }

    [Theory]
    [InlineData("pii", "true", "flag_col", new string[0])]
    [InlineData("is_pii", "1", "flag_col", new string[0])]
    [InlineData("classification", "public", "customer_email", new string[0])]
    [InlineData("classification", "public", "contact_handle", new[] { "email" })]
    public async Task FirstImport_ExistingPiiAndEmailSignals_StillForceNonPersonalFalse(
        string metaKey,
        string metaValue,
        string columnName,
        string[] columnTags)
    {
        var (svc, repo, _) = CreateHarness();
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            [metaKey] = metaValue
        }, columnTags: columnTags, columnName: columnName);

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(), dryRun: false);

        result.Success.ShouldBeTrue();
        repo.Peek(TargetTable)!.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains(columnName, StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ReImport_ExistingNonPersonalTableAddingFinancialColumn_RevertsToFalseAndAuditsCaller()
    {
        var tableId = Guid.NewGuid();
        var seeded = new TableMetadata
        {
            Identifier = TargetTable,
            OwnerTenantId = TenantA.Value,
            Table = new Table
            {
                Id = tableId,
                SourceType = "PostgreSql",
                SourceName = "warehouse",
                SchemaName = "analytics",
                TableName = "orders_mart",
                DataSourceType = DataSourceType.Sql,
                IsActive = true,
                NonPersonal = true
            },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "id", DataType = "bigint" },
                new TableColumn { Id = Guid.NewGuid(), TableId = tableId, ColumnName = "amount", DataType = "varchar" }
            ]
        };

        var (svc, repo, auditWriter) = CreateHarness(seeded: seeded);
        var json = BuildFirstImportManifest(new Dictionary<string, object?>
        {
            ["data_categories"] = "FINANCIAL"
        });

        await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var result = await svc.IngestManifestStreamAsync(stream, MakeCaller(actorSid: "user:carol"), dryRun: false);

        result.Success.ShouldBeTrue();
        repo.Peek(TargetTable)!.Table.NonPersonal.ShouldBeFalse();
        result.Warnings.ShouldContain(w =>
            w.Contains("amount", StringComparison.Ordinal) &&
            w.Contains("FINANCIAL", StringComparison.Ordinal) &&
            w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));

        var audit = auditWriter.Entries
            .Where(e => e.EventType == AuditEventTypes.CatalogMinGroupSizeChanged)
            .ShouldHaveSingleItem();
        audit.ActorSid.Value.ShouldBe("user:carol");
        using var details = JsonDocument.Parse(audit.DetailsJson);
        details.RootElement.GetProperty("before").GetProperty("nonPersonal").GetBoolean().ShouldBeTrue();
        details.RootElement.GetProperty("after").GetProperty("nonPersonal").GetBoolean().ShouldBeFalse();
        details.RootElement.GetProperty("via").GetString().ShouldBe("system:dbt-sync");
    }

    private sealed class FakeClassificationRepository(IReadOnlyList<DataClassification> definitions) : IClassificationRepository
    {
        public Task<IReadOnlyList<DataClassification>> GetClassificationsAsync(string? tenantScope, bool includeInactive = false, CancellationToken ct = default)
            => Task.FromResult(definitions);

        public Task<DataClassification?> GetClassificationAsync(string scope, string code, CancellationToken ct = default)
            => Task.FromResult<DataClassification?>(definitions.FirstOrDefault(d => string.Equals(d.Code, code, StringComparison.OrdinalIgnoreCase)));

        public Task<DataClassification> UpsertClassificationAsync(DataClassification classification, CancellationToken ct = default)
            => Task.FromResult(classification);

        public Task<IReadOnlyList<ClassificationMaskRule>> GetClassificationMaskRulesAsync(string? tenantScope, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ClassificationMaskRule>>([]);

        public Task<ClassificationMaskRule?> GetClassificationMaskRuleAsync(string scope, string code, CancellationToken ct = default)
            => Task.FromResult<ClassificationMaskRule?>(null);

        public Task<ClassificationMaskRule> UpsertClassificationMaskRuleAsync(ClassificationMaskRule rule, CancellationToken ct = default)
            => Task.FromResult(rule);

        public Task<IReadOnlyList<ColumnClassification>> GetColumnClassificationsAsync(string tableColumnId, string? tenantScope = null, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ColumnClassification>>([]);

        public Task AssignColumnClassificationAsync(ColumnClassification assignment, CancellationToken ct = default)
            => Task.CompletedTask;

        public Task<bool> RemoveColumnClassificationAsync(string scope, string tableColumnId, string code, CancellationToken ct = default)
            => Task.FromResult(false);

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

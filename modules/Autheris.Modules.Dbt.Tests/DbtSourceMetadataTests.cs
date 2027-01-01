namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Lineage;
using Autheris.Application.Sql.Endpoints.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Modules.Dbt;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class DbtSourceMetadataTests
{
    private const string SourceUniqueId = "source.proj.crm.customers";
    private static readonly TableIdentifier CustomersId = new("warehouse", "raw_crm", "customers");

    [Fact]
    public async Task ParseManifest_ReadsSourceNameDescriptionAndSourceMeta_WithConfigMetaFallback()
    {
        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                name: "customers",
                sourceName: "crm_prod",
                sourceDescription: "Core CRM records.\nRefreshed nightly.\u0007",
                sourceMeta: new Dictionary<string, object?>
                {
                    ["tier"] = "gold",
                    ["refresh_cadence"] = "daily",
                    ["owner"] = "team-crm"
                }),
            ["source.proj.erp.orders"] = new Dictionary<string, object?>
            {
                ["name"] = "orders",
                ["source_name"] = "erp_prod",
                ["source_description"] = "ERP source system orders",
                ["database"] = "warehouse",
                ["schema"] = "raw_erp",
                ["config"] = new Dictionary<string, object?>
                {
                    ["meta"] = new Dictionary<string, object?>
                    {
                        ["system_owner"] = "erp-ops",
                        ["domain_tier"] = "silver"
                    }
                },
                ["columns"] = DefaultColumns()
            }
        });

        using var stream = new MemoryStream(manifest);
        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        parsed.Warnings.ShouldBeEmpty();
        var crm = parsed.Models.Single(m => m.UniqueId == SourceUniqueId);
        crm.SourceName.ShouldBe("crm_prod");
        crm.SourceDescription.ShouldBe("Core CRM records.\nRefreshed nightly.");
        crm.SourceMeta.ShouldNotBeNull();
        crm.SourceMeta!["tier"].ShouldBe("gold");
        crm.SourceMeta["refresh_cadence"].ShouldBe("daily");

        var erp = parsed.Models.Single(m => m.UniqueId == "source.proj.erp.orders");
        erp.SourceName.ShouldBe("erp_prod");
        erp.SourceDescription.ShouldBe("ERP source system orders");
        erp.SourceMeta.ShouldNotBeNull();
        erp.SourceMeta!["system_owner"].ShouldBe("erp-ops");
        erp.SourceMeta["domain_tier"].ShouldBe("silver");
    }

    [Fact]
    public async Task ParseManifest_TopLevelSourceMetaPrecedesConfigMetaFallback()
    {
        var node = SourceNode("customers", sourceName: "crm", sourceDescription: "desc", sourceMeta: new Dictionary<string, object?> { ["from_top"] = "yes" });
        node["config"] = new Dictionary<string, object?>
        {
            ["meta"] = new Dictionary<string, object?> { ["from_config"] = "ignored" }
        };

        using var stream = new MemoryStream(BuildManifest(new Dictionary<string, object?> { [SourceUniqueId] = node }));
        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        var crm = parsed.Models.Single();
        crm.SourceMeta.ShouldNotBeNull();
        crm.SourceMeta!.ContainsKey("from_top").ShouldBeTrue();
        crm.SourceMeta.ContainsKey("from_config").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ParseManifest_MalformedSourceFields_EmitReasonCodedWarningsWithoutFreeText()
    {
        const string secretMarker = "SECRET-MANIFEST-PAYLOAD-XYZ";
        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = new Dictionary<string, object?>
            {
                ["name"] = "customers",
                ["database"] = "warehouse",
                ["schema"] = "raw_crm",
                ["source_name"] = $"bad;drop table {secretMarker}",
                ["source_description"] = new[] { secretMarker },
                ["source_meta"] = secretMarker,
                ["columns"] = DefaultColumns()
            },
            ["source.proj.crm.invoices"] = new Dictionary<string, object?>
            {
                ["name"] = "invoices",
                ["database"] = "warehouse",
                ["schema"] = "raw_crm",
                ["source_name"] = 42,
                ["source_description"] = "valid desc",
                ["config"] = new Dictionary<string, object?> { ["meta"] = secretMarker },
                ["columns"] = DefaultColumns()
            }
        });

        using var stream = new MemoryStream(manifest);
        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_NAME_INVALID", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_DESCRIPTION_INVALID_SHAPE", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_META_INVALID_SHAPE", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_NAME_INVALID_SHAPE", StringComparison.Ordinal));
        parsed.Warnings.ShouldAllBe(w => !w.Contains(secretMarker, StringComparison.Ordinal));
    }

    [Fact]
    public async Task ParseManifest_EnforcesReaderBounds_AndEmitsReasonCodedWarnings()
    {
        var tooManyKeys = new Dictionary<string, object?>();
        for (var i = 0; i < DbtSourceMetadataReader.MaxRawSourceMetaKeys + 5; i++)
        {
            tooManyKeys[$"k_{i:D3}"] = "v";
        }

        var longKey = new string('k', DbtSourceMetadataReader.MaxRawSourceMetaKeyRunes + 10);
        tooManyKeys[longKey] = "ignored";

        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            ["source.proj.crm.a"] = SourceNode(
                "customers",
                sourceName: "crm",
                sourceDescription: new string('a', DbtSourceMetadataReader.MaxSourceDescriptionRunes + 50),
                sourceMeta: tooManyKeys),
            ["source.proj.crm.b"] = SourceNode(
                "orders",
                sourceName: "crm",
                sourceDescription: "ok",
                sourceMeta: new Dictionary<string, object?>
                {
                    [new string('x', DbtSourceMetadataReader.MaxRawSourceMetaKeyRunes + 5)] = "skipped",
                    ["huge_val"] = new string('z', DbtSourceMetadataReader.MaxRawSourceMetaValueRunes + 25),
                    ["k1"] = new string('1', 4000),
                    ["k2"] = new string('2', 4000),
                    ["k3"] = new string('3', 4000),
                    ["k4"] = new string('4', 4000),
                    ["k5"] = new string('5', 4000),
                    ["k6"] = new string('6', 4000),
                    ["k7"] = new string('7', 4000),
                    ["k8"] = new string('8', 4000),
                    ["k9"] = new string('9', 4000)
                })
        });

        using var stream = new MemoryStream(manifest);
        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(stream);

        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_DESCRIPTION_TRUNCATED", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_META_TOO_MANY_KEYS", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_META_KEY_TOO_LONG", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_META_VALUE_TRUNCATED", StringComparison.Ordinal));
        parsed.Warnings.ShouldContain(w => w.Contains("SOURCE_META_SIZE_EXCEEDED", StringComparison.Ordinal));

        var first = parsed.Models.Single(m => m.UniqueId == "source.proj.crm.a");
        first.SourceDescription!.Length.ShouldBeLessThanOrEqualTo(DbtSourceMetadataReader.MaxSourceDescriptionRunes);
        first.SourceMeta!.Count.ShouldBe(DbtSourceMetadataReader.MaxRawSourceMetaKeys);
    }

    [Fact]
    public async Task IngestSource_InheritsGovernanceDefaultsAndCreatesRlsProposal_WithoutTableMeta()
    {
        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                name: "customers",
                sourceName: "crm_source",
                sourceDescription: "All CRM customer master tables",
                sourceMeta: new Dictionary<string, object?>
                {
                    ["owner"] = "crm-stewards",
                    ["owner_email"] = "stewards@example.com",
                    ["rls_filter"] = "country = 'DE'",
                    ["required_filter_columns"] = new[] { "tenant_id" },
                    ["required_filter_column_groups"] = new[] { new[] { "country" } },
                    ["autheris.min_group_size"] = 12,
                    ["autheris.non_personal"] = false,
                    ["autheris.object_kind"] = "table",
                    ["system_tier"] = "tier_1"
                })
        });

        var tableRepo = new InMemoryTableMetadataRepository();
        var proposalRepo = new InMemoryDbtProposalRepository();
        var service = CreateService(tableRepo, proposalRepo);

        using var stream = new MemoryStream(manifest);
        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        result.CreatedTables.Count.ShouldBe(1);
        var stored = tableRepo.Peek(CustomersId).ShouldNotBeNull();
        stored.Table.SourceDescription.ShouldBe("All CRM customer master tables");
        stored.Table.MinGroupSize.ShouldBe(12);
        stored.Table.NonPersonal.ShouldBeFalse();
        stored.Table.RequiredFilterColumns.ShouldBe(["tenant_id"]);
        stored.Table.RequiredFilterColumnGroups.ShouldBe([["country"]]);
        stored.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.Table);

        stored.Table.SourceMeta.ShouldNotBeNull();
        stored.Table.SourceMeta!["owner"].ShouldBe("crm-stewards");
        stored.Table.SourceMeta["system_tier"].ShouldBe("tier_1");
        stored.Table.SourceMeta.ContainsKey("owner_email").ShouldBeFalse();
        stored.Table.SourceMeta.ContainsKey("rls_filter").ShouldBeFalse();
        stored.Table.SourceMeta.ContainsKey("autheris.min_group_size").ShouldBeFalse();

        proposalRepo.Proposals.ShouldContain(p =>
            p.Table == CustomersId &&
            p.Status == DbtProposalStatus.PendingReview &&
            p.ColumnName == "*" &&
            p.SuggestedRuleType == "RLS_FILTER:country = 'DE'");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task IngestSource_MergesGovernanceKeysFailClosed_UnderneathTableMeta()
    {
        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                name: "customers",
                sourceName: "crm_source",
                sourceDescription: "CRM source prose",
                sourceMeta: new Dictionary<string, object?>
                {
                    ["required_filter_columns"] = new[] { "tenant_id" },
                    ["required_filter_column_groups"] = new[] { new[] { "region" } },
                    ["autheris.min_group_size"] = 25,
                    ["autheris.non_personal"] = false
                },
                tableMeta: new Dictionary<string, object?>
                {
                    ["required_filter_columns"] = new[] { "country" },
                    ["required_filter_column_groups"] = new[] { new[] { "region", "segment" } },
                    ["autheris.min_group_size"] = 5,
                    ["autheris.non_personal"] = true
                })
        });

        var tableRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(tableRepo, new InMemoryDbtProposalRepository());

        using var stream = new MemoryStream(manifest);
        await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        var stored = tableRepo.Peek(CustomersId).ShouldNotBeNull();
        stored.Table.MinGroupSize.ShouldBe(25);
        stored.Table.NonPersonal.ShouldBeFalse();
        stored.Table.RequiredFilterColumns.ShouldBe(["tenant_id", "country"]);
        stored.Table.RequiredFilterColumnGroups.Length.ShouldBe(2);
        stored.Table.RequiredFilterColumnGroups[0].ShouldBe(["region"]);
        stored.Table.RequiredFilterColumnGroups[1].ShouldBe(["region", "segment"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task IngestSource_SuppressesWeakerTableFilterGroup_UnderneathSourceMeta()
    {
        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                name: "customers",
                sourceName: "crm_source",
                sourceDescription: "CRM source prose",
                sourceMeta: new Dictionary<string, object?>
                {
                    ["required_filter_column_groups"] = new[] { new[] { "region", "country" } }
                },
                tableMeta: new Dictionary<string, object?>
                {
                    ["required_filter_column_groups"] = new[] { new[] { "region" }, new[] { "segment" } }
                })
        });

        var tableRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(tableRepo, new InMemoryDbtProposalRepository());

        using var stream = new MemoryStream(manifest);
        var result = await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        var stored = tableRepo.Peek(CustomersId).ShouldNotBeNull();
        stored.Table.RequiredFilterColumnGroups.Length.ShouldBe(1);
        stored.Table.RequiredFilterColumnGroups[0].ShouldBe(["region", "country"]);
        result.Warnings.ShouldContain(w => w.Contains("SOURCE_FILTER_GROUP_RELAXATION_SUPPRESSED", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ApplySourceGovernanceDefaults_InvalidSourcePrivacy_ForcesFailClosedWithWarnings()
    {
        var warnings = new List<string>();
        var model = new DbtModelDefinition(
            UniqueId: SourceUniqueId,
            Name: "customers",
            Database: "warehouse",
            Schema: "raw_crm",
            Materialization: "source",
            Description: null,
            Tags: Array.Empty<string>(),
            Meta: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["autheris.min_group_size"] = "4",
                ["autheris.non_personal"] = "true"
            },
            Columns: new Dictionary<string, DbtColumnDefinition>(),
            DependsOnNodes: Array.Empty<string>())
        {
            SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["autheris.min_group_size"] = "-5",
                ["autheris.non_personal"] = "not-a-bool"
            }
        };

        var merged = DbtSourceMetaMerger.ApplySourceGovernanceDefaults(model, warnings);

        merged.Meta["autheris.min_group_size"].ShouldBe("4");
        merged.Meta["autheris.non_personal"].ShouldBe("false");
        warnings.ShouldContain(w => w.Contains("SOURCE_MIN_GROUP_SIZE_INVALID", StringComparison.Ordinal));
        warnings.ShouldContain(w => w.Contains("SOURCE_NON_PERSONAL_INVALID", StringComparison.Ordinal));
    }

    [Fact]
    public async Task IngestSource_NeverInheritsTableSpecificKeysFromSourceMeta()
    {
        var manifest = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                name: "customers",
                sourceName: "crm_source",
                sourceDescription: "CRM source",
                sourceMeta: new Dictionary<string, object?>
                {
                    ["indexes"] = new[]
                    {
                        new Dictionary<string, object?> { ["columns"] = new[] { "id" }, ["primary_key"] = true }
                    },
                    ["synthetic_samples"] = new[]
                    {
                        new Dictionary<string, object?> { ["id"] = 1 }
                    },
                    ["golden_queries"] = new[]
                    {
                        new Dictionary<string, object?> { ["title"] = "q", ["sql"] = "SELECT 1" }
                    },
                    ["autheris.count_measure"] = "customer_count",
                    ["long_description"] = "Should remain uninherited"
                })
        });

        var tableRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(tableRepo, new InMemoryDbtProposalRepository());

        using var parseStream = new MemoryStream(manifest);
        var parsed = await DbtArtifactStreamingParser.ParseManifestWithRelationshipsAsync(parseStream);
        parsed.Models.Single().SyntheticSamples.ShouldBeNull();

        using var stream = new MemoryStream(manifest);
        await service.IngestManifestStreamAsClusterAdminAsync(stream, dryRun: false);

        var stored = tableRepo.Peek(CustomersId).ShouldNotBeNull();
        stored.PrimaryKeyColumns.ShouldBeEmpty();
        stored.Indexes.ShouldBeEmpty();
        stored.Table.MetricViewCountMeasure.ShouldBeNull();
        stored.Table.LongDescription.ShouldBeNull();
        stored.Table.SourceMeta.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void BuildDisplaySourceMeta_StripsReservedKeysAndEnforcesCaps()
    {
        var raw = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["rls_filter"] = "1=1",
            ["owner_email"] = "a@example.com",
            ["autheris"] = "{\"min_group_size\":10}",
            ["autheris.min_group_size"] = "10",
            ["autheris.non_personal"] = "false",
            ["autheris.object_kind"] = "table",
            ["autheris.count_measure"] = "cnt",
            [Autheris.Application.Catalog.Services.CatalogImportHold.MetaKey] = "x",
            ["required_filter_columns"] = "[\"tenant_id\"]",
            ["required_filter_column_groups"] = "[[\"id\"]]",
            ["requiredFilterColumns"] = "[\"id\"]",
            ["pii"] = "true",
            ["is_pii"] = "true",
            ["sensitivity"] = "HIGH",
            ["classification_review"] = "done",
            ["release_stage"] = "prod",
            ["indexes"] = "[]",
            ["synthetic_samples"] = "[]",
            ["golden_queries"] = "[]",
            ["long_description"] = "long",
            ["origin"] = "dbt",
            ["history"] = "log",
            ["owner"] = "analytics-team",
            ["notes"] = new string('n', DiscoveryTextSanitizer.MaxSourceMetaValueRunes + 40) + "\u0007"
        };
        for (var i = 0; i < 40; i++)
        {
            raw[$"zz_extra_{i:D2}"] = $"value_{i:D2}";
        }

        var display = DbtSourceMetaMerger.BuildDisplaySourceMeta(raw).ShouldNotBeNull();

        display.ContainsKey("owner").ShouldBeTrue();
        display.ContainsKey("notes").ShouldBeTrue();
        display["notes"].Length.ShouldBeLessThanOrEqualTo(DiscoveryTextSanitizer.MaxSourceMetaValueRunes);
        display["notes"].ShouldNotContain("\u0007");
        display.Count.ShouldBeLessThanOrEqualTo(DiscoveryTextSanitizer.MaxSourceMetaKeys);
        Encoding.UTF8.GetByteCount(JsonSerializer.Serialize(display)).ShouldBeLessThanOrEqualTo(DiscoveryTextSanitizer.MaxSourceMetaJsonBytes);

        foreach (var forbidden in new[]
        {
            "rls_filter", "owner_email", "autheris", "autheris.min_group_size", "autheris.non_personal",
            "autheris.object_kind", "autheris.count_measure", Autheris.Application.Catalog.Services.CatalogImportHold.MetaKey, "required_filter_columns", "required_filter_column_groups",
            "requiredFilterColumns", "pii", "is_pii", "sensitivity", "classification_review", "release_stage",
            "indexes", "synthetic_samples", "golden_queries", "long_description", "origin", "history"
        })
        {
            display.ContainsKey(forbidden).ShouldBeFalse();
        }
    }

    [Fact]
    public async Task ReSync_ClearingSourceMetadata_ResetsValuesOnOwnedDbtSource()
    {
        var withSourceMeta = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                "customers",
                sourceName: "crm",
                sourceDescription: "CRM source documentation",
                sourceMeta: new Dictionary<string, object?> { ["tier"] = "gold" })
        });
        var clearedSourceMeta = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode("customers", sourceName: "crm", sourceDescription: null, sourceMeta: null)
        });

        var tableRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(tableRepo, new InMemoryDbtProposalRepository());

        using (var s1 = new MemoryStream(withSourceMeta))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(s1, dryRun: false);
        }

        tableRepo.Peek(CustomersId)!.Table.SourceDescription.ShouldBe("CRM source documentation");
        tableRepo.Peek(CustomersId)!.Table.SourceMeta!["tier"].ShouldBe("gold");

        using (var s2 = new MemoryStream(clearedSourceMeta))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(s2, dryRun: false);
        }

        var updated = tableRepo.Peek(CustomersId).ShouldNotBeNull();
        updated.Table.SourceDescription.ShouldBeNull();
        updated.Table.SourceMeta.ShouldBeNull();
    }

    [Fact]
    public async Task ReSync_DetectsSourceMetadataChanges_AndSkipsWhenUnchanged()
    {
        var manifestA = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                "customers",
                sourceName: "crm",
                sourceDescription: "Initial source description",
                sourceMeta: new Dictionary<string, object?> { ["tier"] = "silver" })
        });
        var manifestB = BuildManifest(new Dictionary<string, object?>
        {
            [SourceUniqueId] = SourceNode(
                "customers",
                sourceName: "crm",
                sourceDescription: "Updated source description",
                sourceMeta: new Dictionary<string, object?> { ["tier"] = "gold" })
        });

        var tableRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(tableRepo, new InMemoryDbtProposalRepository());

        using (var s1 = new MemoryStream(manifestA))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(s1, dryRun: false);
        }
        var afterFirstSync = tableRepo.UpsertCalls;
        afterFirstSync.ShouldBeGreaterThanOrEqualTo(1);

        using (var s2 = new MemoryStream(manifestA))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(s2, dryRun: false);
        }
        tableRepo.UpsertCalls.ShouldBe(afterFirstSync);

        using (var s3 = new MemoryStream(manifestB))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(s3, dryRun: false);
        }
        tableRepo.UpsertCalls.ShouldBe(afterFirstSync + 1);
        tableRepo.Peek(CustomersId)!.Table.SourceDescription.ShouldBe("Updated source description");
        tableRepo.Peek(CustomersId)!.Table.SourceMeta!["tier"].ShouldBe("gold");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ReSync_BlocksWeakeningSourceRatchet_WhenRequiredFilterRemovedOrNonPersonalRelaxed()
    {
        var strictNode = SourceNode(
            "customers",
            sourceName: "crm",
            sourceDescription: "CRM",
            sourceMeta: new Dictionary<string, object?>
            {
                ["required_filter_columns"] = new[] { "tenant_id" },
                ["autheris.non_personal"] = false
            });
        ((Dictionary<string, object?>)strictNode["columns"]!)["email"] = new Dictionary<string, object?>
        {
            ["name"] = "email",
            ["data_type"] = "varchar",
            ["tags"] = Array.Empty<string>(),
            ["meta"] = new Dictionary<string, object?> { ["pii"] = true }
        };
        var strictManifest = BuildManifest(new Dictionary<string, object?> { [SourceUniqueId] = strictNode });

        var relaxedNode = SourceNode(
            "customers",
            sourceName: "crm",
            sourceDescription: "CRM",
            sourceMeta: new Dictionary<string, object?>
            {
                ["required_filter_columns"] = Array.Empty<string>(),
                ["autheris.non_personal"] = true
            });
        ((Dictionary<string, object?>)relaxedNode["columns"]!)["email"] = new Dictionary<string, object?>
        {
            ["name"] = "email",
            ["data_type"] = "varchar",
            ["tags"] = Array.Empty<string>(),
            ["meta"] = new Dictionary<string, object?> { ["pii"] = true }
        };
        var relaxedManifest = BuildManifest(new Dictionary<string, object?> { [SourceUniqueId] = relaxedNode });

        var tableRepo = new InMemoryTableMetadataRepository();
        var service = CreateService(tableRepo, new InMemoryDbtProposalRepository());

        using (var s1 = new MemoryStream(strictManifest))
        {
            await service.IngestManifestStreamAsClusterAdminAsync(s1, dryRun: false);
        }

        using (var s2 = new MemoryStream(relaxedManifest))
        {
            var r2 = await service.IngestManifestStreamAsClusterAdminAsync(s2, dryRun: false);
            r2.SuppressedRelaxations.ShouldContain(s => s.Field == "required_filter_columns");
            r2.Warnings.ShouldContain(w => w.Contains("autheris.non_personal forced to false", StringComparison.OrdinalIgnoreCase));
        }

        var stored = tableRepo.Peek(CustomersId).ShouldNotBeNull();
        stored.Table.RequiredFilterColumns.ShouldBe(["tenant_id"]);
        stored.Table.NonPersonal.ShouldBeFalse();
    }

    private static DbtMetadataIngestionService CreateService(
        InMemoryTableMetadataRepository tables,
        InMemoryDbtProposalRepository proposals)
    {
        var dataSources = new SqlDataSourceOptions();
        dataSources.Connections["warehouse"] = new DataSourceConnectionOptions { Provider = "PostgreSql" };
        var opts = new GatewayOptions
        {
            Dbt = new DbtOptions { CreateMissingTables = true, ActivateNewTables = true },
            DataSources = dataSources
        };

        return new DbtMetadataIngestionService(
            proposals,
            tables,
            new InMemoryLineageGraphStore(),
            null,
            Microsoft.Extensions.Options.Options.Create(opts),
            new SqlEndpointLoader(new InMemorySqlEndpointRegistry(), NullLogger<SqlEndpointLoader>.Instance),
            new InMemoryTableRelationRepository(),
            null,
            null,
            null,
            null,
            new InMemoryAuditWriter(),
            NullLogger<DbtMetadataIngestionService>.Instance);
    }

    private static Dictionary<string, object?> SourceNode(
        string name,
        string? sourceName,
        string? sourceDescription,
        Dictionary<string, object?>? sourceMeta,
        Dictionary<string, object?>? tableMeta = null)
    {
        var node = new Dictionary<string, object?>
        {
            ["name"] = name,
            ["database"] = "warehouse",
            ["schema"] = "raw_crm",
            ["description"] = "Table-level description",
            ["meta"] = tableMeta ?? new Dictionary<string, object?>(),
            ["tags"] = Array.Empty<string>(),
            ["columns"] = DefaultColumns()
        };
        if (sourceName is not null) node["source_name"] = sourceName;
        if (sourceDescription is not null) node["source_description"] = sourceDescription;
        if (sourceMeta is not null) node["source_meta"] = sourceMeta;
        return node;
    }

    private static Dictionary<string, object?> DefaultColumns() => new()
    {
        ["id"] = new Dictionary<string, object?> { ["name"] = "id", ["data_type"] = "varchar", ["tags"] = Array.Empty<string>(), ["meta"] = new Dictionary<string, object?>() },
        ["tenant_id"] = new Dictionary<string, object?> { ["name"] = "tenant_id", ["data_type"] = "varchar", ["tags"] = Array.Empty<string>(), ["meta"] = new Dictionary<string, object?>() },
        ["country"] = new Dictionary<string, object?> { ["name"] = "country", ["data_type"] = "varchar", ["tags"] = Array.Empty<string>(), ["meta"] = new Dictionary<string, object?>() },
        ["region"] = new Dictionary<string, object?> { ["name"] = "region", ["data_type"] = "varchar", ["tags"] = Array.Empty<string>(), ["meta"] = new Dictionary<string, object?>() },
        ["segment"] = new Dictionary<string, object?> { ["name"] = "segment", ["data_type"] = "varchar", ["tags"] = Array.Empty<string>(), ["meta"] = new Dictionary<string, object?>() }
    };

    private static byte[] BuildManifest(Dictionary<string, object?> sources) =>
        JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object?>
        {
            ["metadata"] = new Dictionary<string, object?> { ["dbt_version"] = "1.8.0" },
            ["nodes"] = new Dictionary<string, object?>(),
            ["sources"] = sources
        });
}

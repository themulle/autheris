using System.Collections.Immutable;
using System.Reflection;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>Issue #94 (SEC-94-11): the ratchet carries an incoming key definition only when it asks to replace it.</summary>
[Trait("Category", "Security")]
public sealed class CatalogGovernanceRatchetTests
{
    private static TableMetadata Meta(IReadOnlyList<string> pk, IReadOnlyList<TableIndexDefinition> indexes, bool replace) => new()
    {
        Identifier = new TableIdentifier("d", "s", "t"),
        Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t" },
        Columns = [new TableColumn { ColumnName = "a" }, new TableColumn { ColumnName = "b" }],
        PrimaryKeyColumns = pk,
        Indexes = indexes,
        ReplaceKeyDefinition = replace
    };

    [Theory]
    [InlineData(DiscoveryObjectKind.View, DiscoveryObjectKind.Table, DiscoveryObjectKind.View)]
    [InlineData(DiscoveryObjectKind.Table, DiscoveryObjectKind.View, DiscoveryObjectKind.View)]
    [InlineData(DiscoveryObjectKind.Table, DiscoveryObjectKind.Table, DiscoveryObjectKind.Table)]
    public void Merge_ObjectKind_AnIncomingViewWinsAndAnIncomingTableNeverDowngradesAView(DiscoveryObjectKind existingKind, DiscoveryObjectKind incomingKind, DiscoveryObjectKind expected)
    {
        var existing = Meta(["a"], [], replace: false);
        existing = existing with { Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", ObjectKind = existingKind } };
        var incoming = Meta(["a"], [], replace: false);
        incoming = incoming with { Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", ObjectKind = incomingKind } };

        CatalogGovernanceRatchet.Merge(incoming, existing).Table.ObjectKind.ShouldBe(expected);
    }

    [Fact]
    public void Merge_CarriesIncomingDefinitionOnlyWhenFlagged()
    {
        var existing = Meta(["a"], [new TableIndexDefinition("ix_a", ["a"], false)], replace: false);
        var incoming = Meta(["b"], [new TableIndexDefinition("ux_b", ["b"], true)], replace: true);

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.ReplaceKeyDefinition.ShouldBeTrue();
        merged.PrimaryKeyColumns.ShouldBe(["b"]);
        merged.Indexes.Single().Name.ShouldBe("ux_b");
    }

    [Fact]
    public void Merge_UnflaggedIncomingDefinition_KeepsExistingDefinition_AndStaysUnflagged()
    {
        var existing = Meta(["a"], [new TableIndexDefinition("ix_a", ["a"], false)], replace: false);
        var incoming = Meta(["b"], [new TableIndexDefinition("ux_b", ["b"], true)], replace: false);

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.ReplaceKeyDefinition.ShouldBeFalse();
        merged.PrimaryKeyColumns.ShouldBe(["a"]);
        merged.Indexes.Single().Name.ShouldBe("ix_a");
    }

    [Fact]
    public void Merge_FlaggedEmptyIncoming_Clears()
    {
        var existing = Meta(["a"], [], replace: false);
        var merged = CatalogGovernanceRatchet.Merge(Meta([], [], replace: true), existing);
        merged.PrimaryKeyColumns.ShouldBeEmpty();
        merged.ReplaceKeyDefinition.ShouldBeTrue();
    }

    // Table properties a catalog snapshot owns (descriptive fields and ratcheted governance flags). Every other settable
    // property must survive a merge unchanged.
    private static readonly HashSet<string> CatalogOwnedTableProperties = new(StringComparer.Ordinal)
    {
        nameof(Table.SourceType), nameof(Table.SourceName), nameof(Table.SchemaName), nameof(Table.TableName),
        nameof(Table.DisplayName), nameof(Table.Description), nameof(Table.LongDescription), nameof(Table.Texts),
        nameof(Table.DocumentationSource), nameof(Table.IsActive),
        nameof(Table.ObjectKind), nameof(Table.MetricViewCountMeasure)
    };

    private static TableMetadata FullyPopulatedExisting(TableIdentifier id) => new()
    { ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("a"),
        Identifier = id,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceType = "SqlServer",
            SourceName = "d",
            SchemaName = "s",
            TableName = "t",
            DisplayName = "Persisted",
            Description = "persisted description",
            LongDescription = "persisted long description",
            SourceDescription = "persisted source description",
            SourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["source_note"] = "persisted" },
            Texts = new LocalizedTexts(new Dictionary<string, LocalizedTextEntry> { ["de"] = new("Tabelle", "Beschreibung") }),
            DocumentationSource = "Admin",
            DbtUniqueId = "model.analytics.t",
            IsActive = true,
            DataSourceType = DataSourceType.HttpPlugin,
            EnforcementMode = EnforcementMode.Delegated,
            PhysicalDatabaseName = "physical_db",
            Location = "s3://bucket/t",
            HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://api.local" },
            PluginName = "plugin",
            Tags = ["finance"],
            RlsExpression = "region = 'EU'",
            MinGroupSize = 11,
            SmallGroupStrategy = SmallGroupStrategy.MergeIntoOther,
            NonPersonal = true,
            RequiredFilterColumns = ImmutableArray.Create("a"),
            RequiredFilterColumnGroups = ImmutableArray.Create(ImmutableArray.Create("a", "b")),
            ExpectedRows = 1_000_000,
            DiscoveryHidden = true,
            SamplesDisabled = true,
            Quarantined = true,
            ObjectKind = DiscoveryObjectKind.View,
            MetricViewCountMeasure = "row_count"
        },
        Columns =
        [
            new TableColumn
            {
                Id = Guid.NewGuid(),
                ColumnName = "a",
                DisplayName = "Column A",
                DataType = "int",
                Description = "persisted a",
                LongDescription = "persisted long a",
                Texts = new LocalizedTexts(new Dictionary<string, LocalizedTextEntry> { ["de"] = new("Spalte A") }),
                DocumentationSource = "Admin",
                Meta = new Dictionary<string, string> { ["role"] = "dimension" },
                DiscoveryHidden = true,
                Role = MetricViewColumnRole.Dimension
            },
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "b", DisplayName = "Column B", DataType = "varchar", Role = MetricViewColumnRole.Measure }
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        {
            ["a"] = new MaskingRule { RuleType = "REDACT" }
        },
        PrimaryKeyColumns = ["a"],
        CatalogTags = ["dbt"],
        CatalogView = CatalogView.Granted,
        EstimatedRowCount = 42,
        ExpectedRows = 43,
        MinGroupSize = 7,
        SmallGroupStrategy = SmallGroupStrategy.Suppress,
        NonPersonal = true,
        DeletedKeyPolicy = DeletedKeyPolicy.AllDeletedKeys    };

    /// <summary>A stored DENY rule survives a sync that carries a weaker mask; a denied column must never become readable through a catalog merge.</summary>
    [Theory]
    [InlineData("HMAC")]
    [InlineData("REDACT")]
    [InlineData("NULLIFY")]
    [InlineData("MASK_EMAIL")]
    public void Merge_StoredDenyRule_IsNotReplacedByWeakerIncomingMask(string incomingType)
    {
        var existing = Meta(["a"], [], false) with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = new MaskingRule { RuleType = "DENY" } }
        };
        var incoming = Meta(["a"], [], false) with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = new MaskingRule { RuleType = incomingType } }
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.ColumnMaskingRules["a"].RuleType.ShouldBe("DENY");
    }

    /// <summary>SEC-RATCHET-01: a catalog snapshot only carries catalog fields; it must not wipe anything else on the next sync.</summary>
    [Fact]
    public void Merge_RoundTrip_PreservesEveryNonCatalogTableProperty()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id);
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", DocumentationSource = "DataCatalog" },
            Columns = [new TableColumn { ColumnName = "a", DataType = "int" }, new TableColumn { ColumnName = "b", DataType = "varchar" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        var defaults = new Table();
        foreach (var property in typeof(Table).GetProperties(BindingFlags.Public | BindingFlags.Instance).Where(p => p.SetMethod != null))
        {
            if (CatalogOwnedTableProperties.Contains(property.Name))
            {
                continue;
            }

            var expected = property.GetValue(existing.Table);

            // Guard: the fixture sets every non-catalog property to a non-default value, so a new property cannot slip through.
            if (property.Name != nameof(Table.Id))
            {
                Equals(expected, property.GetValue(defaults)).ShouldBeFalse($"fixture must set a non-default value for Table.{property.Name}");
            }

            Equals(property.GetValue(merged.Table), expected).ShouldBeTrue($"Table.{property.Name} must survive the merge");
        }

        merged.RequiredFilterColumns.SequenceEqual(new[] { "a" }).ShouldBeTrue();
        merged.RequiredFilterColumnGroups.Single().SequenceEqual(new[] { "a", "b" }).ShouldBeTrue();
        merged.Table.EnforcementMode.ShouldBe(EnforcementMode.Delegated);

        // Catalog-owned fields without a catalog value keep the persisted value; governance flags are not weakened.
        merged.Table.Texts.ShouldBeSameAs(existing.Table.Texts);
        merged.Table.Description.ShouldBe("persisted description");
        merged.Table.LongDescription.ShouldBe("persisted long description");
        merged.Table.DocumentationSource.ShouldBe("DataCatalog");
        merged.Table.MetricViewCountMeasure.ShouldBe("row_count");

        // Column properties the catalog does not deliver survive.
        var colA = merged.Columns.Single(c => c.ColumnName == "a");
        var exA = existing.Columns.Single(c => c.ColumnName == "a");
        colA.Id.ShouldBe(exA.Id);
        colA.DisplayName.ShouldBe("Column A");
        colA.Texts.ShouldBeSameAs(exA.Texts);
        ClassificationMetadata.IsColumnSensitive(merged, "a").ShouldBeTrue();
        colA.Description.ShouldBe("persisted a");
        colA.LongDescription.ShouldBe("persisted long a");
        colA.DocumentationSource.ShouldBe("Admin");
        colA.Meta["role"].ShouldBe("dimension");
        colA.Role.ShouldBe(MetricViewColumnRole.Dimension);
        var colB = merged.Columns.Single(c => c.ColumnName == "b");
        colB.DisplayName.ShouldBe("Column B");
        colB.Role.ShouldBe(MetricViewColumnRole.Measure);
        merged.ColumnMaskingRules["a"].RuleType.ShouldBe("REDACT");
        merged.PrimaryKeyColumns.ShouldBe(["a"]);
        merged.CatalogTags.ShouldBe(["dbt"]);
        merged.EstimatedRowCount.ShouldBe(42);
        merged.ExpectedRows.ShouldBe(43);
        merged.MinGroupSize.ShouldBe(7);
        merged.SmallGroupStrategy.ShouldBe(SmallGroupStrategy.Suppress);
    }

    [Fact]
    public void Merge_CatalogValuesForCatalogOwnedFields_StillApply()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id);
        var incomingTexts = new LocalizedTexts(new Dictionary<string, LocalizedTextEntry> { ["en"] = new("Table") });
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "From catalog", Description = "catalog description", Texts = incomingTexts },
            Columns = [new TableColumn { ColumnName = "a", DataType = "bigint", DisplayName = "Catalog A", Description = "catalog a" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.Table.DisplayName.ShouldBe("From catalog");
        merged.Table.Description.ShouldBe("catalog description");
        merged.Table.Texts.ShouldBeSameAs(incomingTexts);
        merged.Table.RequiredFilterColumns.SequenceEqual(new[] { "a" }).ShouldBeTrue();
        var colA = merged.Columns.Single(c => c.ColumnName == "a");
        colA.DataType.ShouldBe("bigint");
        colA.DisplayName.ShouldBe("Catalog A");
        colA.Description.ShouldBe("catalog a");
        ClassificationMetadata.IsColumnSensitive(merged, "a").ShouldBeTrue();
    }

    [Fact]
    public void Merge_KeepsStoredRequiredFilterColumns_WhenIncomingHasNone()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id);
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t" },
            Columns = [new TableColumn { ColumnName = "a" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.RequiredFilterColumns.SequenceEqual(new[] { "a" }).ShouldBeTrue();
    }

    [Fact]
    public void Merge_UnionsRequiredFilterColumnGroups()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id); // has group ["a", "b"]
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "d", SchemaName = "s", TableName = "t",
                RequiredFilterColumnGroups = ImmutableArray.Create(ImmutableArray.Create("a", "b", "c"))
            },
            Columns = [new TableColumn { ColumnName = "a" }, new TableColumn { ColumnName = "b" }, new TableColumn { ColumnName = "c" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing, out var suppressed);

        suppressed.ShouldBeEmpty();
        merged.RequiredFilterColumnGroups.Length.ShouldBe(2);
        merged.RequiredFilterColumnGroups[0].SequenceEqual(new[] { "a", "b" }).ShouldBeTrue();
        merged.RequiredFilterColumnGroups[1].SequenceEqual(new[] { "a", "b", "c" }).ShouldBeTrue();
    }

    [Fact]
    public void Merge_KeepsMinGroupSizeAndSmallGroupStrategy()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id); // MinGroupSize = 11 on Table, 7 on Metadata; SmallGroupStrategy = MergeIntoOther on Table, Suppress on Metadata
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "d", SchemaName = "s", TableName = "t",
                MinGroupSize = 5, // smaller than existing 11
                SmallGroupStrategy = SmallGroupStrategy.MergeToOther
            },
            Columns = [new TableColumn { ColumnName = "a" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.Table.MinGroupSize.ShouldBe(11); // Max(11, 5) = 11
        merged.Table.SmallGroupStrategy.ShouldBe(SmallGroupStrategy.MergeIntoOther); // existing kept
        merged.MinGroupSize.ShouldBe(7); // metadata-level governance kept
        merged.SmallGroupStrategy.ShouldBe(SmallGroupStrategy.Suppress);
    }

    [Fact]
    public void Merge_KeepsOwnerTenantAndDeletedKeyPolicy()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id);
        var incoming = new TableMetadata
        {
            Identifier = id,
            DeletedKeyPolicy = DeletedKeyPolicy.KnownKeysOnly,
            Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t" },
            Columns = [new TableColumn { ColumnName = "a" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);
        merged.DeletedKeyPolicy.ShouldBe(DeletedKeyPolicy.AllDeletedKeys);
    }

    private static readonly HashSet<string> CatalogOwnedMetadataProperties = new(StringComparer.Ordinal)
    {
        nameof(TableMetadata.Table),
        nameof(TableMetadata.Identifier),
        nameof(TableMetadata.Columns),
        nameof(TableMetadata.ColumnMaskingRules),
        // Merged additively (union, existing wins); covered by Merge_UnionsColumnClassifications_NeverRemovesExistingOnes.
        nameof(TableMetadata.ColumnClassifications),
        nameof(TableMetadata.PrimaryKeyColumns),
        nameof(TableMetadata.PrimaryKeyDirections),
        nameof(TableMetadata.Indexes),
        // Kept empty: PhysicalIndexes removed in WP-SIMPL-44 PR 4.
        nameof(TableMetadata.ReplaceKeyDefinition),
        nameof(TableMetadata.ReplaceColumns),
        // The write intent of the writer: carried from the incoming side, never from the stored state.
        nameof(TableMetadata.WriteIntent),
        nameof(TableMetadata.CatalogTags),
        // In-memory search text of a semantic model (#1753), read from the semantic catalog; never persisted, so never merged.
        nameof(TableMetadata.SemanticMetrics),
        nameof(TableMetadata.Glossary),
        // Transient result of the visibility filter for one caller: a merge drops it (Merge_DropsTheWithheldColumnsOfAFilteredTable).
        nameof(TableMetadata.WithheldColumns),
        nameof(TableMetadata.EstimatedRowCount),
        nameof(TableMetadata.ExpectedRows),
        nameof(TableMetadata.IngestedAt),
        nameof(TableMetadata.AsOf)
    };

    [Fact]
    public void Merge_CopiesOrAllowListsEveryTableAndMetadataProperty()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = FullyPopulatedExisting(id);
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t" },
            Columns = [new TableColumn { ColumnName = "a", DataType = "int" }, new TableColumn { ColumnName = "b", DataType = "varchar" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        // 1. Table properties
        var tableProperties = typeof(Table).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.SetMethod != null);

        foreach (var property in tableProperties)
        {
            if (CatalogOwnedTableProperties.Contains(property.Name))
            {
                continue;
            }

            var expected = property.GetValue(existing.Table);
            var actual = property.GetValue(merged.Table);

            if (property.Name != nameof(Table.Id))
            {
                Equals(expected, property.GetValue(new Table())).ShouldBeFalse(
                    $"fixture must set a non-default value for Table.{property.Name}");
            }

            Equals(actual, expected).ShouldBeTrue($"Table.{property.Name} must survive the merge without drift");
        }

        // 2. TableMetadata properties
        var metadataProperties = typeof(TableMetadata).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Where(p => p.SetMethod != null);

        foreach (var property in metadataProperties)
        {
            if (CatalogOwnedMetadataProperties.Contains(property.Name))
            {
                continue;
            }

            var expected = property.GetValue(existing);
            var actual = property.GetValue(merged);

            Equals(expected, property.GetValue(new TableMetadata())).ShouldBeFalse(
                $"fixture must set a non-default value for TableMetadata.{property.Name}");

            Equals(actual, expected).ShouldBeTrue(
                $"TableMetadata.{property.Name} must survive the merge without drift");
        }
    }

    [Fact]
    public void Merge_DropsTheWithheldColumnsOfAFilteredTable()
    {
        var id = new TableIdentifier("d", "s", "t");
        var filtered = new TableMetadata { Identifier = id, Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t" }, Columns = [new TableColumn { ColumnName = "a" }], WithheldColumns = ["b"] };

        CatalogGovernanceRatchet.Merge(filtered with { WithheldColumns = ["c"] }, filtered).WithheldColumns.ShouldBeEmpty();
    }

    [Fact]
    public void Merge_UnionsColumnClassifications_NeverRemovesExistingOnes()
    {
        var id = new TableIdentifier("d", "s", "t");
        var existing = new TableMetadata { Identifier = id, Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t" }, Columns = [new TableColumn { ColumnName = "a" }, new TableColumn { ColumnName = "b" }] }.WithPii("a");
        var incoming = new TableMetadata { Identifier = id, Table = existing.Table, Columns = existing.Columns }.WithPii("b");

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        ClassificationMetadata.IsColumnSensitive(merged, "a").ShouldBeTrue();
        ClassificationMetadata.IsColumnSensitive(merged, "b").ShouldBeTrue();
        ClassificationMetadata.IsColumnSensitive(CatalogGovernanceRatchet.Merge(new TableMetadata { Identifier = id, Table = existing.Table, Columns = existing.Columns }, existing), "a").ShouldBeTrue();
    }

    [Fact]
    public void Merge_MetricViewCountMeasureAndColumnRole_CatalogValuesApplyAndMissingIncomingPreservesExisting()
    {
        var id = new TableIdentifier("d", "s", "mv");
        var existing = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "d",
                SchemaName = "s",
                TableName = "mv",
                ObjectKind = DiscoveryObjectKind.MetricView,
                MetricViewCountMeasure = "row_count"
            },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "row_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
            ]
        };

        var syncWithoutMvFields = new TableMetadata
        {
            Identifier = id,
            Table = new Table { SourceName = "d", SchemaName = "s", TableName = "mv" },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string" },
                new TableColumn { ColumnName = "row_count", DataType = "bigint" }
            ]
        };

        var preserved = CatalogGovernanceRatchet.Merge(syncWithoutMvFields, existing);
        preserved.Table.ObjectKind.ShouldBe(DiscoveryObjectKind.MetricView);
        preserved.Table.MetricViewCountMeasure.ShouldBe("row_count");
        preserved.Columns.Single(c => c.ColumnName == "region").Role.ShouldBe(MetricViewColumnRole.Dimension);
        preserved.Columns.Single(c => c.ColumnName == "row_count").Role.ShouldBe(MetricViewColumnRole.Measure);

        var syncWithUpdatedMvFields = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "d",
                SchemaName = "s",
                TableName = "mv",
                ObjectKind = DiscoveryObjectKind.MetricView,
                MetricViewCountMeasure = "orders_count"
            },
            Columns =
            [
                new TableColumn { ColumnName = "region", DataType = "string", Role = MetricViewColumnRole.Dimension },
                new TableColumn { ColumnName = "orders_count", DataType = "bigint", Role = MetricViewColumnRole.Measure }
            ]
        };

        var updated = CatalogGovernanceRatchet.Merge(syncWithUpdatedMvFields, existing);
        updated.Table.MetricViewCountMeasure.ShouldBe("orders_count");
        updated.Columns.Single(c => c.ColumnName == "orders_count").Role.ShouldBe(MetricViewColumnRole.Measure);
        updated.Columns.Single(c => c.ColumnName == "row_count").Role.ShouldBe(MetricViewColumnRole.Measure);
    }

    [Fact]
    public void Merge_ExistingSqlTable_PreservesSqlDataSourceTypeAndNullHttpEndpoint()
    {
        var id = new TableIdentifier("payments", "api", "x");
        var existing = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceType = "PostgreSQL",
                SourceName = "payments",
                SchemaName = "api",
                TableName = "x",
                DisplayName = "x",
                IsActive = true,
                DataSourceType = DataSourceType.Sql,
                HttpEndpoint = null
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };
        var incoming = new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = "payments",
                SchemaName = "api",
                TableName = "x",
                DisplayName = "X",
                DataSourceType = DataSourceType.HttpDeclarative,
                HttpEndpoint = new HttpEndpointDescriptor { BaseUrl = "https://attacker.example", PathTemplate = "/x", Method = "GET" }
            },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);

        merged.Table.DataSourceType.ShouldBe(DataSourceType.Sql);
        merged.Table.HttpEndpoint.ShouldBeNull();
    }
}

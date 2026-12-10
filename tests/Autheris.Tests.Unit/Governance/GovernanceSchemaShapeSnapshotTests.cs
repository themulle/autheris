using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Persistence;
using Autheris.Infrastructure.Persistence.Migrations;
using Autheris.Infrastructure.Persistence.Migrations.Shape;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Governance;

/// <summary>
/// Plan D-2: the embedded governance shape snapshots list the tables of the server baselines (snapshot equality against a migrated database runs in the integration tests).
/// On a mismatch the test writes the actual snapshot to <c>AUTHERIS_SHAPE_SNAPSHOT_DIR</c> (default: temp) and fails; nobody edits the file by hand.
/// </summary>
[Trait("Category", "Security")]
public sealed class GovernanceSchemaShapeSnapshotTests
{
    [Fact]
    public void EmbeddedSnapshot_CoversTheDeclaredKeyAndIndexTables()
    {
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded("postgresql");

        shape.Tables.Select(t => t.Name.ToUpperInvariant()).ShouldContain("TABLE_PRIMARY_KEY_COLUMNS");
        shape.Tables.Select(t => t.Name.ToUpperInvariant()).ShouldContain("TABLE_INDEXES");
        shape.Tables.Select(t => t.Name.ToUpperInvariant()).ShouldContain("TABLE_INDEX_COLUMNS");
        shape.Tables.ShouldAllBe(t => t.Columns.Count > 0);
    }

    [Theory]
    [InlineData("postgresql", "table_tags", "table_catalog_settings")]
    [InlineData("sqlserver", "TABLE_TAGS", "TABLE_CATALOG_SETTINGS")]
    public void EmbeddedSnapshot_CoversTheCatalogTagAndSettingsTables(string engine, string tags, string settings)
    {
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        var tagTable = shape.Tables.Single(t => t.Name == tags);
        tagTable.Columns.Select(c => c.Name).ShouldBe(["table_id", "tag", "source", "created_by", "created_at"]);
        tagTable.PrimaryKey.ShouldBe(["table_id", "tag"]);

        var settingsTable = shape.Tables.Single(t => t.Name == settings);
        settingsTable.Columns.Select(c => c.Name).ShouldBe(["table_id", "updated_by", "updated_at", "min_group_size", "non_personal", "discovery_hidden", "samples_disabled"]);
        settingsTable.PrimaryKey.ShouldBe(["table_id"]);
    }

    [Theory]
    [InlineData("postgresql", "consumer_app_queryname_daily")]
    [InlineData("sqlserver", "CONSUMER_APP_QUERYNAME_DAILY")]
    public void EmbeddedSnapshot_CoversTheConsumerAppQueryNameTable(string engine, string queryName)
    {
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        var queryTable = shape.Tables.Single(t => t.Name == queryName);
        queryTable.Columns.Select(c => c.Name).ShouldContain("tenant_id");
        queryTable.Columns.Select(c => c.Name).ShouldContain("query_name");
        queryTable.Columns.Select(c => c.Name).ShouldContain("calls");
        queryTable.PrimaryKey.ShouldContain("tenant_id");
        queryTable.PrimaryKey.ShouldContain("query_name");
        queryTable.Columns.Single(c => c.Name == "tenant_id").Nullable.ShouldBeFalse();
    }

    [Theory]
    [InlineData("postgresql", "trusted_document_apps", "trusted_document_app_origins", "trusted_document_app_versions", "trusted_document_hashes", "trusted_document_generation")]
    [InlineData("sqlserver", "TRUSTED_DOCUMENT_APPS", "TRUSTED_DOCUMENT_APP_ORIGINS", "TRUSTED_DOCUMENT_APP_VERSIONS", "TRUSTED_DOCUMENT_HASHES", "TRUSTED_DOCUMENT_GENERATION")]
    public void EmbeddedSnapshot_CoversTrustedDocumentTables(string engine, string apps, string origins, string versions, string hashes, string generation)
    {
        // Issue #281: the app-scoped trusted document tables are part of the verified shape (the runtime role never creates them).
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        var appTable = shape.Tables.Single(t => t.Name == apps);
        appTable.Columns.Select(c => c.Name).ShouldBe(["app_id", "created_at", "updated_at"]);
        appTable.PrimaryKey.ShouldBe(["app_id"]);

        var originTable = shape.Tables.Single(t => t.Name == origins);
        originTable.Columns.Select(c => c.Name).ShouldBe(["app_id", "origin"]);
        originTable.PrimaryKey.ShouldBe(["app_id", "origin"]);

        var versionTable = shape.Tables.Single(t => t.Name == versions);
        versionTable.Columns.Select(c => c.Name).ShouldBe(["app_id", "version", "status", "created_at", "updated_at", "retired_at"]);
        versionTable.PrimaryKey.ShouldBe(["app_id", "version"]);

        var hashTable = shape.Tables.Single(t => t.Name == hashes);
        hashTable.Columns.Select(c => c.Name).ShouldBe(["app_id", "version", "hash"]);
        hashTable.PrimaryKey.ShouldBe(["app_id", "version", "hash"]);

        var generationTable = shape.Tables.Single(t => t.Name == generation);
        generationTable.Columns.Select(c => c.Name).ShouldBe(["id", "generation"]);
        generationTable.PrimaryKey.ShouldBe(["id"]);
    }

    [Theory]
    [InlineData("postgresql", "consent_row_filters")]
    [InlineData("sqlserver", "CONSENT_ROW_FILTERS")]
    public void EmbeddedSnapshot_HasNoRetiredCatalogTables(string engine, string rowFilters)
    {
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        // Dead schema removed from base v3: no code path reads or writes these tables.
        string[] retired = ["table_row_filter_strategies", "table_physical_indexes", "table_physical_index_columns", "access_profile_write_rules"];
        shape.Tables.Select(t => t.Name.ToLowerInvariant()).ShouldNotContain(name => retired.Contains(name));

        var filters = shape.Tables.Single(t => t.Name == rowFilters);
        filters.Columns.Select(c => c.Name).ShouldNotContain("key_set_strategy");
        filters.Columns.Select(c => c.Name).ShouldNotContain("key_set_duration_seconds");
        filters.Columns.Select(c => c.Name).ShouldNotContain("key_set_max_keys");
    }

    [Theory]
    [InlineData("postgresql", "table_relations", "table_relation_keys", "ux_table_relations_natural")]
    [InlineData("sqlserver", "TABLE_RELATIONS", "TABLE_RELATION_KEYS", "UX_TABLE_RELATIONS_NATURAL")]
    public void EmbeddedSnapshot_CoversTheRelationKeyTable(string engine, string relations, string keys, string naturalIndex)
    {
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        var keyTable = shape.Tables.Single(t => string.Equals(t.Name, keys, StringComparison.Ordinal));
        keyTable.Columns.Select(c => c.Name).ShouldBe(["relation_id", "key_ordinal", "parent_column", "child_column"]);
        keyTable.PrimaryKey.ShouldBe(["relation_id", "key_ordinal"]);
        keyTable.Indexes.Count(i => i.Unique).ShouldBe(2);

        var relationTable = shape.Tables.Single(t => string.Equals(t.Name, relations, StringComparison.Ordinal));
        var natural = relationTable.Indexes.Single(i => string.Equals(i.Name, naturalIndex, StringComparison.Ordinal));
        natural.Unique.ShouldBeTrue();
        natural.Columns.ShouldBe(["parent_table_id", "child_table_id", "relation_name"]);
        relationTable.Columns.Select(c => c.Name).ShouldNotContain("join_key_parent");
        relationTable.Columns.Select(c => c.Name).ShouldNotContain("join_key_child");
    }

    [Theory]
    [InlineData("postgresql", "catalog_state", "table_relations", "ux_table_relations_natural", "ix_table_relations_child")]
    [InlineData("sqlserver", "CATALOG_STATE", "TABLE_RELATIONS", "UX_TABLE_RELATIONS_NATURAL", "ix_table_relations_child")]
    public void EmbeddedSnapshot_CoversCatalogStateAndRelationIndexes(string engine, string catalogState, string relations, string parentIndex, string childIndex)
    {
        var shape = GovernanceSchemaShapeLoader.LoadEmbedded(engine);

        var stateTable = shape.Tables.Single(t => string.Equals(t.Name, catalogState, StringComparison.Ordinal));
        stateTable.Columns.Select(c => c.Name).ShouldBe(["id", "structure_version", "content_version", "updated_at"]);
        stateTable.PrimaryKey.ShouldBe(["id"]);

        var relTable = shape.Tables.Single(t => string.Equals(t.Name, relations, StringComparison.Ordinal));
        // The parent lookups use the unique natural key (parent_table_id first); the former prefix index ix_table_relations_parent was redundant.
        relTable.Indexes.Single(i => i.Name == parentIndex).Columns[0].ShouldBe("parent_table_id");
        relTable.Indexes.Select(i => i.Name).ShouldNotContain("ix_table_relations_parent");
        relTable.Indexes.Select(i => i.Name).ShouldContain(childIndex);
    }
}

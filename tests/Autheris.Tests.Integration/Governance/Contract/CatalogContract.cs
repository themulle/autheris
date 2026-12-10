using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>
/// Engine-agnostic contract suite for <c>ITableMetadataRepository</c>, <c>ICatalogVersionFlusher</c>, <c>IPolicyEpochRepository</c>, <c>ICatalogChangeStore</c> and <c>IGovernanceRetentionStore</c> (catalog change feed retention; the manifest proposal purge is covered by <c>ManifestProposalContract</c>).
/// </summary>
public abstract partial class CatalogContract : GovernanceContractBase
{
    private static readonly Sid AdminSid = new("S-1-5-21-700-1");

    private static TableMetadata BuildTable(
        string name,
        IReadOnlyList<string>? primaryKey = null,
        IReadOnlyList<TableIndexDefinition>? indexes = null)
    {
        var id = new TableIdentifier("catalog", "dbo", name + "_" + Guid.NewGuid().ToString("N")[..8]);
        var emailColId = Guid.NewGuid();
        return new TableMetadata
        {
            Identifier = id,
            ReplaceKeyDefinition = true,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                Description = "Catalog contract table",
                IsActive = true
            },
            Columns =
            [
                new TableColumn
                {
                    Id = Guid.NewGuid(),
                    ColumnName = "id",
                    DataType = "bigint"
                },
                new TableColumn
                {
                    Id = Guid.NewGuid(),
                    ColumnName = "tenant_code",
                    DataType = "varchar"
                },
                new TableColumn
                {
                    Id = emailColId,
                    ColumnName = "email",
                    DataType = "varchar"
                }
            ],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] = new MaskingRule
                {
                    Id = Guid.NewGuid(),
                    TableColumnId = emailColId,
                    RuleType = "PARTIAL_MASK",
                    KeepPrefix = 2,
                    KeepSuffix = 2
                }
            },
            PrimaryKeyColumns = primaryKey ?? ["id"],
            Indexes = indexes ?? []
        }.WithPii("email");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Reads_never_return_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        var tableA = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("tenant_a_cat"));
        var tableB = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("tenant_b_cat"));

        _ = await Store.Consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = tableA.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = AdminSid,
            ValidFrom = DateTimeOffset.UtcNow.AddMinutes(-5),
            ValidTo = DateTimeOffset.UtcNow.AddDays(5),
            TenantId = Store.TenantA
        });
        _ = await Store.Consents.CreateConsentAsync(new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = tableB.Identifier,
            Effect = ConsentEffect.Allow,
            GranteeType = GranteeType.User,
            GranteeSid = AdminSid,
            ValidFrom = DateTimeOffset.UtcNow.AddMinutes(-5),
            ValidTo = DateTimeOffset.UtcNow.AddDays(5),
            TenantId = Store.TenantB
        });

        var visibleToA = await Store.Consents.GetTablesWithConsentsForTenantAsync(Store.TenantA);
        visibleToA.Should().Contain(tableA.Identifier).And.NotContain(tableB.Identifier);

        var visibleToB = await Store.Consents.GetTablesWithConsentsForTenantAsync(Store.TenantB);
        visibleToB.Should().Contain(tableB.Identifier).And.NotContain(tableA.Identifier);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Writes_cannot_modify_other_tenant_rows()
    {
        if (!Store.IsAvailable) return;

        var tableA = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("isolated_a"));
        var tableB = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("isolated_b"));
        var epochBBefore = await Store.PolicyEpochs.GetTableEpochAsync(tableB.Identifier);

        _ = await Store.TableMetadata.ReplaceDatasetTagsAsync(tableA.Identifier, ["finance", "governed"], DatasetTagSource.Admin, AdminSid);
        _ = await Store.TableMetadata.ReplaceTableKeyDefinitionAsync(
            tableA.Identifier,
            ["id", "tenant_code"],
            [new TableIndexDefinition("ix_email", ["email"], false)]);

        var settingsB = await Store.TableMetadata.GetDatasetCatalogSettingsAsync(tableB.Identifier);
        settingsB.Should().NotBeNull();
        settingsB!.Tags.Should().BeEmpty();
        settingsB.Tags.Should().BeEmpty();

        var reloadedB = await Store.TableMetadata.GetTableMetadataAsync(tableB.Identifier);
        reloadedB!.PrimaryKeyColumns.Should().Equal("id");
        (await Store.PolicyEpochs.GetTableEpochAsync(tableB.Identifier)).Should().Be(epochBBefore);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override Task Missing_or_unparseable_tenant_id_throws()
    {
        var emptyAct = () => new TenantId(string.Empty);
        emptyAct.Should().Throw<ArgumentException>();

        var reservedAct = () => new TenantId("_platform_reserved");
        reservedAct.Should().Throw<ArgumentException>();

        var writableAct = () => StoredTenant.RequireWritable(default);
        writableAct.Should().Throw<ArgumentException>();

        var parseAct = () => StoredTenant.Parse("   ");
        parseAct.Should().Throw<StoredTenantIntegrityException>();

        return Task.CompletedTask;
    }

    [RequiresContainerRuntimeFact]
    public override async Task Upsert_is_idempotent()
    {
        if (!Store.IsAvailable) return;

        var definition = BuildTable(
            "idem_tbl",
            primaryKey: ["id", "tenant_code"],
            indexes: [new TableIndexDefinition("ix_email", ["email"], true, [KeyColumnDirection.Descending])]);

        var first = await Store.TableMetadata.UpsertTableMetadataAsync(definition);
        var second = await Store.TableMetadata.UpsertTableMetadataAsync(definition);

        second.Table.Id.Should().Be(first.Table.Id);
        second.PrimaryKeyColumns.Should().Equal("id", "tenant_code");
        second.Indexes.Should().ContainSingle(i => i.Name == "ix_email" && i.IsUnique);
        second.Columns.Should().HaveCount(3);
        second.ColumnMaskingRules.Should().ContainKey("email");

        var all = await Store.TableMetadata.GetAllTablesAsync();
        all.Count(t => t.Identifier.Equals(definition.Identifier)).Should().Be(1);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Unique_violation_maps_to_conflict_exception()
    {
        if (!Store.IsAvailable) return;

        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("dup_idx_tbl"));
        var epochBefore = await Store.PolicyEpochs.GetTableEpochAsync(table.Identifier);

        var dupIndexAct = () => Store.TableMetadata.ReplaceTableKeyDefinitionAsync(
            table.Identifier,
            ["id"],
            [
                new TableIndexDefinition("ix_dup", ["email"], false),
                new TableIndexDefinition("IX_DUP", ["tenant_code"], false)
            ]);
        await dupIndexAct.Should().ThrowAsync<TableDefinitionException>();

        var unknownColAct = () => Store.TableMetadata.ReplaceTableKeyDefinitionAsync(
            table.Identifier,
            ["non_existent_column"],
            []);
        await unknownColAct.Should().ThrowAsync<TableDefinitionException>();

        (await Store.PolicyEpochs.GetTableEpochAsync(table.Identifier)).Should().Be(epochBefore);
    }

    [RequiresContainerRuntimeFact]
    public override async Task Paging_is_stable_and_ordered()
    {
        if (!Store.IsAvailable) return;

        var t1 = await Store.TableMetadata.UpsertTableMetadataAsync(
            BuildTable("ord_1", primaryKey: ["tenant_code", "id"]));
        var t2 = await Store.TableMetadata.UpsertTableMetadataAsync(
            BuildTable("ord_2", primaryKey: ["id", "tenant_code"]));


        var loaded1 = await Store.TableMetadata.GetTableMetadataAsync(t1.Identifier);
        loaded1!.PrimaryKeyColumns.Should().Equal("tenant_code", "id");

        var loaded2 = await Store.TableMetadata.GetTableMetadataAsync(t2.Identifier);
        loaded2!.PrimaryKeyColumns.Should().Equal("id", "tenant_code");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Page_size_above_cap_is_clamped_or_rejected()
    {
        if (!Store.IsAvailable) return;

        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("phys_cap_tbl"));
        var overCapDeclaredIndexes = Enumerable.Range(0, TableKeyDefinitionValidator.MaxIndexesPerTable + 1)
            .Select(i => new TableIndexDefinition($"ix_cap_{i}", ["id"], false))
            .ToList();
        var declaredAct = () => Store.TableMetadata.UpsertTableMetadataAsync(
            table with { Indexes = overCapDeclaredIndexes, ReplaceKeyDefinition = true });
        await declaredAct.Should().ThrowAsync<TableDefinitionException>();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public override async Task Soft_deleted_rows_are_invisible_to_reads()
    {
        if (!Store.IsAvailable) return;

        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("inactive_cat"));
        await Store.ExecuteNonQueryAsync(
            "UPDATE TABLES SET is_active = 0 WHERE id = @id",
            ("@id", table.Table.Id.ToString()));
        Store.InvalidateMetadataCache();

        (await Store.TableMetadata.GetActiveTableIdentifierAsync(table.Identifier)).Should().BeNull();
        (await Store.TableMetadata.GetActiveTableIdentifierByIdAsync(table.Table.Id)).Should().BeNull();
        (await Store.TableMetadata.GetDatasetCatalogSettingsAsync(table.Identifier)).Should().BeNull();
        (await Store.TableMetadata.ReplaceDatasetTagsAsync(table.Identifier, ["tag1"], DatasetTagSource.Admin, AdminSid)).Should().BeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Corrupt_key_definition_fails_closed_but_allows_narrow_repair()
    {
        if (!Store.IsAvailable) return;

        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("corrupt_keys"));
        await Store.ExecuteNonQueryAsync(
            "UPDATE TABLE_PRIMARY_KEY_COLUMNS SET key_ordinal = 2 WHERE table_id = @tid",
            ("@tid", table.Table.Id.ToString()));
        Store.InvalidateMetadataCache();

        var getAct = () => Store.TableMetadata.GetTableMetadataAsync(table.Identifier);
        await getAct.Should().ThrowAsync<TableMetadataUnavailableException>();

        var allTables = await Store.TableMetadata.GetAllTablesAsync();
        allTables.Select(t => t.Identifier).Should().NotContain(table.Identifier);

        var activeId = await Store.TableMetadata.GetActiveTableIdentifierAsync(table.Identifier);
        activeId.Should().Be(table.Identifier);

        var repaired = await Store.TableMetadata.ReplaceTableKeyDefinitionAsync(
            table.Identifier,
            ["id"],
            [new TableIndexDefinition("ix_tenant", ["tenant_code"], false)]);
        repaired.Should().NotBeNull();

        var afterRepair = await Store.TableMetadata.GetTableMetadataAsync(table.Identifier);
        afterRepair.Should().NotBeNull();
        afterRepair!.PrimaryKeyColumns.Should().Equal("id");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_catalog_visibility_and_tag_ownership_preserve_admin_over_dbt()
    {
        if (!Store.IsAvailable) return;

        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("tag_ownership"));

        _ = await Store.TableMetadata.ReplaceDatasetTagsAsync(table.Identifier, ["pii", "shared"], DatasetTagSource.Admin, AdminSid);
        _ = await Store.TableMetadata.ReplaceDatasetTagsAsync(table.Identifier, ["shared", "dbt-only"], DatasetTagSource.Dbt, AdminSid);

        var settings = await Store.TableMetadata.GetDatasetCatalogSettingsAsync(table.Identifier);
        settings!.Tags.Select(t => t.Tag).Should().BeEquivalentTo(["dbt-only", "pii", "shared"]);
        settings.Tags.Single(t => t.Tag == "shared").Source.Should().Be(DatasetTagSource.Admin);
        settings.Tags.Single(t => t.Tag == "dbt-only").Source.Should().Be(DatasetTagSource.Dbt);

        _ = await Store.TableMetadata.ReplaceDatasetTagsAsync(table.Identifier, [], DatasetTagSource.Dbt, AdminSid);
        var afterDbtClear = await Store.TableMetadata.GetDatasetCatalogSettingsAsync(table.Identifier);
        afterDbtClear!.Tags.Select(t => t.Tag).Should().BeEquivalentTo(["pii", "shared"]);

        _ = await Store.TableMetadata.UpsertTableMetadataAsync(table);

        var afterReingest = await Store.TableMetadata.GetDatasetCatalogSettingsAsync(table.Identifier);
        afterReingest!.Tags.Select(t => t.Tag).Should().BeEquivalentTo(["pii", "shared"]);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Epoch_increment_with_missing_policy_epoch_row_advances_and_keys_by_table_id()
    {
        if (!Store.IsAvailable) return;

        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("epoch_missing_row"));
        var tableId = table.Table.Id.ToString();
        await Store.ExecuteNonQueryAsync("DELETE FROM POLICY_EPOCHS WHERE table_id = @tid", ("@tid", tableId));
        var missingRowEpoch = await Store.PolicyEpochs.GetTableEpochAsync(table.Identifier);

        var first = await Store.PolicyEpochs.IncrementTableEpochAsync(table.Identifier);
        first.Should().BeGreaterThan(missingRowEpoch);
        var second = await Store.PolicyEpochs.IncrementTableEpochAsync(table.Identifier);
        second.Should().BeGreaterThan(first);

        var rows = await Store.ExecuteScalarAsync(
            "SELECT COUNT(*) FROM POLICY_EPOCHS WHERE LOWER(table_name) = LOWER(@name)", ("@name", table.Identifier.TableName));
        Convert.ToInt64(rows).Should().Be(1);
        var keyed = await Store.ExecuteScalarAsync(
            "SELECT COUNT(*) FROM POLICY_EPOCHS WHERE table_id = @tid", ("@tid", tableId));
        Convert.ToInt64(keyed).Should().Be(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Epoch_increment_for_unregistered_table_writes_no_row_and_does_not_throw()
    {
        if (!Store.IsAvailable) return;

        var unknown = new TableIdentifier("nosuchsource", "dbo", "epoch_unregistered_table");
        var before = Convert.ToInt64(await Store.ExecuteScalarAsync("SELECT COUNT(*) FROM POLICY_EPOCHS"));

        // A throw here fails the test: an unregistered table must not abort the surrounding transaction.
        await Store.PolicyEpochs.IncrementTableEpochAsync(unknown);

        var after = Convert.ToInt64(await Store.ExecuteScalarAsync("SELECT COUNT(*) FROM POLICY_EPOCHS"));
        after.Should().Be(before);
        var named = await Store.ExecuteScalarAsync(
            "SELECT COUNT(*) FROM POLICY_EPOCHS WHERE LOWER(table_name) = LOWER(@name)", ("@name", unknown.TableName));
        Convert.ToInt64(named).Should().Be(0);
    }

    [RequiresContainerRuntimeFact]
    public async Task Flush_catalog_version_advances_structure_and_content_versions()
    {
        if (!Store.IsAvailable) return;

        var before = await Store.TableMetadata.GetCatalogVersionAsync();
        await Store.TableMetadata.FlushCatalogVersionAsync(2, 3);
        var after = await Store.TableMetadata.GetCatalogVersionAsync();

        after.StructureVersion.Should().BeGreaterOrEqualTo(before.StructureVersion + 2);
        after.ContentVersion.Should().BeGreaterOrEqualTo(before.ContentVersion + 3);
    }

    [RequiresContainerRuntimeFact]
    public async Task CatalogChangeStore_RoundTripsVersionsAndFeed()
    {
        if (!Store.IsAvailable) return;

        var changeStore = (Autheris.Application.Catalog.External.ICatalogChangeStore)Store.PolicyEpochs;
        var objectId = $"catalog.dbo.chg_{Guid.NewGuid():N}";
        var now = new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
        var hash1 = new string('a', 64);
        var hash2 = new string('b', 64);

        var seq1 = await changeStore.ApplyVersionChangesAsync(
            TestTenants.Default,
            [new Autheris.Application.Catalog.External.CatalogVersionUpsert(objectId, hash1, Removed: false)],
            now);
        seq1.Should().BeGreaterThan(0);

        var versions = await changeStore.GetObjectVersionsAsync(TestTenants.Default);
        versions.Should().ContainKey(objectId);
        versions[objectId].Removed.Should().BeFalse();

        var seq2 = await changeStore.ApplyVersionChangesAsync(
            TestTenants.Default,
            [new Autheris.Application.Catalog.External.CatalogVersionUpsert(objectId, hash2, Removed: true)],
            now.AddMinutes(1));
        seq2.Should().BeGreaterThan(seq1);

        var feed = await changeStore.ReadCatalogChangesAsync(TestTenants.Default, seq1 - 1, 10);
        feed.Changes.Should().Contain(c => c.ObjectId == objectId && c.Kind == "UPSERT" && c.Seq == seq1);
        feed.Changes.Should().Contain(c => c.ObjectId == objectId && c.Kind == "REMOVED" && c.Seq == seq2);
    }

    private static TableMetadata MaskedTable(string tableName, Guid ruleId, params string[] maskedColumns)
    {
        var id = Guid.NewGuid();
        var columns = maskedColumns.Select(c => new TableColumn { TableId = id, ColumnName = c, DataType = "TEXT" }).ToList();
        return new TableMetadata
        {
            Identifier = new TableIdentifier("MaskDomain", "dbo", tableName),
            Table = new Table { Id = id, SourceName = "MaskDomain", SchemaName = "dbo", TableName = tableName, IsActive = true },
            Columns = columns,
            ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor(maskedColumns),
            ColumnMaskingRules = maskedColumns.ToDictionary(c => c, c => new MaskingRule { Id = ruleId, RuleType = "REDACT" })
        };
    }

    [RequiresContainerRuntimeFact]
    public async Task Upsert_ReusedRuleIdAcrossColumns_BothColumnsMasked()
    {
        if (!Store.IsAvailable) return;
        var name = "mask_" + Guid.NewGuid().ToString("N")[..8];

        await Store.TableMetadata.UpsertTableMetadataAsync(MaskedTable(name, Guid.NewGuid(), "email", "phone"));

        var read = await Store.TableMetadata.GetTableMetadataAsync(new TableIdentifier("MaskDomain", "dbo", name));
        read.Should().NotBeNull();
        read!.ColumnMaskingRules.Keys.Should().BeEquivalentTo(["email", "phone"]);
    }

    [RequiresContainerRuntimeFact]
    public async Task Upsert_RuleIdOfOtherTable_ColumnMasked()
    {
        if (!Store.IsAvailable) return;
        var shared = Guid.NewGuid();
        var first = "maskA_" + Guid.NewGuid().ToString("N")[..8];
        var second = "maskB_" + Guid.NewGuid().ToString("N")[..8];

        await Store.TableMetadata.UpsertTableMetadataAsync(MaskedTable(first, shared, "email"));
        await Store.TableMetadata.UpsertTableMetadataAsync(MaskedTable(second, shared, "email"));

        (await Store.TableMetadata.GetTableMetadataAsync(new TableIdentifier("MaskDomain", "dbo", first)))!.ColumnMaskingRules.Should().ContainKey("email");
        (await Store.TableMetadata.GetTableMetadataAsync(new TableIdentifier("MaskDomain", "dbo", second)))!.ColumnMaskingRules.Should().ContainKey("email");
    }

    // ---- atomic dataset settings (state, keys, required filters, catalog settings in one transaction) ----

    private async Task<TableIdentifier> SeedSettingsTableAsync(string name)
    {
        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable(name));
        return table.Identifier;
    }

    private static DatasetSettingsWrite SettingsWrite(
        TableIdentifier id,
        string? state = null,
        DatasetKeyEdit? keys = null,
        DatasetRequiredFilters? filters = null,
        IReadOnlyList<string>? addTags = null) =>
        new(id, AdminSid, State: state, Keys: keys, RequiredFilters: filters, AddTags: addTags) { AllowUnhide = true };

    private async Task<DatasetSettingsSnapshot> SettingsOfAsync(TableIdentifier id, bool includeInactive = false) =>
        (await Store.TableMetadata.GetDatasetSettingsAsync(id, includeInactive))!;

    private async Task<(TableIdentifier Id, Guid TableId)> SeedProtectedTableAsync(string name)
    {
        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable(name));
        return (table.Identifier, table.Table.Id);
    }

    private Autheris.Application.Governance.Classification.DatasetProtectionPart ProtectionPart(Guid tableId, Autheris.Domain.Security.ProtectionClass cls,
        Func<Autheris.Application.Governance.Classification.TableProtectionWriteResult, System.Threading.CancellationToken, Task>? applied = null) =>
        new(new Autheris.Application.Governance.Classification.TableProtectionWrite(
                Store.TenantA, tableId, new ObjectProtection(cls), cls, "ADMIN", AdminSid.Value,
                OwnSourceRemovalsOnly: false, DryRun: false, At: DateTimeOffset.UtcNow),
            applied);

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_with_protection_commit_together_and_run_the_audit_callback_in_the_transaction()
    {
        if (!Store.IsAvailable) return;
        var (id, tableId) = await SeedProtectedTableAsync("settings_with_protection");
        var epochBefore = await Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>().GetEpochAsync(Store.TenantA);
        var audited = 0;

        var result = await Store.TableMetadata.ApplyDatasetSettingsWithProtectionAsync(
            SettingsWrite(id, addTags: ["fold"]),
            ProtectionPart(tableId, Autheris.Domain.Security.ProtectionClass.Internal, (_, _) => { audited++; return Task.CompletedTask; }));

        result.Settings.Should().NotBeNull();
        result.Protection!.Outcome.Should().Be(Autheris.Application.Governance.Classification.ColumnWriteOutcome.Applied);
        audited.Should().Be(1);
        (await SettingsOfAsync(id)).Catalog.Tags.Select(t => t.Tag).Should().Contain("fold");
        var (table, _) = await Store.GovernanceDomains.GetProtectionAsync(Store.TenantA, tableId);
        table!.Class.Should().Be(Autheris.Domain.Security.ProtectionClass.Internal);
        table.Source.Should().Be("ADMIN");
        (await Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>().GetEpochAsync(Store.TenantA)).Should().BeGreaterThan(epochBefore);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_with_protection_roll_back_both_parts_when_the_audit_callback_fails()
    {
        if (!Store.IsAvailable) return;
        var (id, tableId) = await SeedProtectedTableAsync("settings_with_protection_rollback");
        var epochBefore = await Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>().GetEpochAsync(Store.TenantA);

        var act = () => Store.TableMetadata.ApplyDatasetSettingsWithProtectionAsync(
            SettingsWrite(id, addTags: ["fold"]),
            ProtectionPart(tableId, Autheris.Domain.Security.ProtectionClass.Internal, (_, _) => throw new InvalidOperationException("audit unavailable")));

        await act.Should().ThrowAsync<InvalidOperationException>();
        (await SettingsOfAsync(id)).Catalog.Tags.Should().BeEmpty();
        var (table, _) = await Store.GovernanceDomains.GetProtectionAsync(Store.TenantA, tableId);
        table.Should().BeNull();
        (await Store.Services.GetRequiredService<Autheris.Application.Governance.Caching.IGovernanceEpochStore>().GetEpochAsync(Store.TenantA)).Should().Be(epochBefore);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_with_protection_refused_settings_write_leaves_the_protection_untouched()
    {
        if (!Store.IsAvailable) return;
        var (id, tableId) = await SeedProtectedTableAsync("settings_with_protection_refused");

        var result = await Store.TableMetadata.ApplyDatasetSettingsWithProtectionAsync(
            SettingsWrite(id, addTags: ["fold"]) with { ExpectedETags = ["\"stale\""] },
            ProtectionPart(tableId, Autheris.Domain.Security.ProtectionClass.Internal));

        result.Settings!.Status.Should().Be(DatasetSettingsWriteStatus.PreconditionFailed);
        result.Protection.Should().BeNull();
        var (table, _) = await Store.GovernanceDomains.GetProtectionAsync(Store.TenantA, tableId);
        table.Should().BeNull();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_apply_rolls_back_all_when_key_definition_is_invalid()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_rollback");
        var before = await SettingsOfAsync(id);

        // The state and the filter statements run before the key replacement; the invalid key must undo both.
        var act = () => Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(
            id, "deprecated", new DatasetKeyEdit(["no_such_column"], []), new DatasetRequiredFilters(["email"], []), ["pii"]));
        await act.Should().ThrowAsync<TableDefinitionException>();

        var after = await SettingsOfAsync(id);
        after.State.Should().Be(before.State).And.Be("active");
        after.RequiredFilters.IsEmpty.Should().BeTrue();
        after.Keys.PrimaryKey.Should().Equal(before.Keys.PrimaryKey.ToArray());
        after.Catalog.Tags.Should().BeEmpty();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_state_keys_filters_apply_is_atomic_under_fault()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_fault");
        var epochBefore = await Store.PolicyEpochs.GetTableEpochAsync(id);
        var versionBefore = await Store.TableMetadata.GetCatalogVersionAsync();

        // A duplicate index name fails inside the key replacement, after the earlier statements.
        var duplicate = new DatasetKeyEdit(["id"], [new TableIndexDefinition("ix_dup", ["email"], false), new TableIndexDefinition("ix_dup", ["tenant_code"], false)]);
        var act = () => Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(
            id, "quarantined", duplicate, new DatasetRequiredFilters(["email"], [["id", "tenant_code"]])));
        await act.Should().ThrowAsync<TableDefinitionException>();

        var after = await SettingsOfAsync(id);
        after.State.Should().Be("active");
        after.RequiredFilters.IsEmpty.Should().BeTrue();
        after.Keys.Indexes.Should().BeEmpty();
        (await Store.PolicyEpochs.GetTableEpochAsync(id)).Should().Be(epochBefore);
        (await Store.TableMetadata.GetCatalogVersionAsync()).Should().Be(versionBefore);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_apply_with_stale_etag_writes_nothing()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_stale");
        var first = await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, addTags: ["one"]));
        first!.Status.Should().Be(DatasetSettingsWriteStatus.Written);

        var stale = await Store.TableMetadata.ApplyDatasetSettingsAsync(
            SettingsWrite(id, "deprecated", filters: new DatasetRequiredFilters(["email"], [])) with { ExpectedETags = [first.BeforeETag] });

        stale!.Status.Should().Be(DatasetSettingsWriteStatus.PreconditionFailed);
        var after = await SettingsOfAsync(id);
        after.State.Should().Be("active");
        after.RequiredFilters.IsEmpty.Should().BeTrue();

        var current = await Store.TableMetadata.ApplyDatasetSettingsAsync(
            SettingsWrite(id, "deprecated") with { ExpectedETags = [first.AfterETag] });
        current!.Status.Should().Be(DatasetSettingsWriteStatus.Written);
        current.StateChanged.Should().BeTrue();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_concurrent_writer_between_get_and_patch_gives_412()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_concurrent");
        var read = await SettingsOfAsync(id);
        var readTag = Autheris.Application.Governance.Services.DatasetSettingsETag.Compute(read);

        // Another writer changes the settings between the GET and the PATCH.
        (await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, addTags: ["other-writer"])))!.Changed.Should().BeTrue();

        var patch = await Store.TableMetadata.ApplyDatasetSettingsAsync(
            SettingsWrite(id, "deprecated") with { ExpectedETags = [readTag] });

        patch!.Status.Should().Be(DatasetSettingsWriteStatus.PreconditionFailed);
        (await SettingsOfAsync(id)).State.Should().Be("active");
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_parallel_patches_serialize_on_row_lock()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_parallel");
        var epochBefore = await Store.PolicyEpochs.GetTableEpochAsync(id);

        var results = await Task.WhenAll(Enumerable.Range(0, 6).Select(i =>
            Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, addTags: ["tag" + i]))));

        results.Should().OnlyContain(r => r!.Status == DatasetSettingsWriteStatus.Written && r.TagsChanged);
        // One serial chain: every write started from the state the previous one committed, so no update was lost.
        results.Select(r => r!.BeforeETag).Distinct().Should().HaveCount(6);
        results.Select(r => r!.AfterETag).Distinct().Should().HaveCount(6);
        (await SettingsOfAsync(id)).Catalog.Tags.Select(t => t.Tag).Should().BeEquivalentTo(Enumerable.Range(0, 6).Select(i => "tag" + i));
        (await Store.PolicyEpochs.GetTableEpochAsync(id)).Should().BeGreaterThan(epochBefore + 5);
    }

    [RequiresContainerRuntimeFact]
    public async Task Dataset_settings_dry_run_persists_nothing()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_dry");

        var dry = await Store.TableMetadata.ApplyDatasetSettingsAsync(
            SettingsWrite(id, "deprecated", new DatasetKeyEdit(["id", "tenant_code"], []), new DatasetRequiredFilters(["email"], []), ["pii"]) with { DryRun = true });

        dry!.Status.Should().Be(DatasetSettingsWriteStatus.Written);
        dry.After.State.Should().Be("deprecated");
        dry.After.RequiredFilters.Columns.Should().Equal("email");
        dry.AfterETag.Should().NotBe(dry.BeforeETag);

        var after = await SettingsOfAsync(id);
        after.State.Should().Be("active");
        after.RequiredFilters.IsEmpty.Should().BeTrue();
        after.Keys.PrimaryKey.Should().Equal("id");
        after.Catalog.Tags.Should().BeEmpty();
        Autheris.Application.Governance.Services.DatasetSettingsETag.Compute(after).Should().Be(dry.BeforeETag);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_dry_run_leaves_epoch_and_version_unchanged()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_dry_epoch");
        var epochBefore = await Store.PolicyEpochs.GetTableEpochAsync(id);
        var versionBefore = await Store.TableMetadata.GetCatalogVersionAsync();

        await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, "quarantined", filters: new DatasetRequiredFilters(["email"], []), addTags: ["x"]) with { DryRun = true });

        (await Store.PolicyEpochs.GetTableEpochAsync(id)).Should().Be(epochBefore);
        (await Store.TableMetadata.GetCatalogVersionAsync()).Should().Be(versionBefore);
        (await Store.TableMetadata.GetActiveTableIdentifierAsync(id)).Should().NotBeNull();

        // The real write bumps both once.
        await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, filters: new DatasetRequiredFilters(["email"], []), addTags: ["x"]));
        (await Store.PolicyEpochs.GetTableEpochAsync(id)).Should().BeGreaterThan(epochBefore);
        (await Store.TableMetadata.GetCatalogVersionAsync()).Should().NotBe(versionBefore);
    }

    [RequiresContainerRuntimeFact]
    public async Task Dataset_settings_required_filter_groups_round_trip()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_groups");

        var applied = await Store.TableMetadata.ApplyDatasetSettingsAsync(
            SettingsWrite(id, filters: new DatasetRequiredFilters(["email"], [["id", "tenant_code"], ["email"]])));
        applied!.RequiredFiltersChanged.Should().BeTrue();

        Store.InvalidateMetadataCache();
        var metadata = await Store.TableMetadata.GetTableMetadataAsync(id);
        metadata!.RequiredFilterColumns.ToArray().Should().Equal("email");
        metadata.RequiredFilterColumnGroups.Select(g => g.ToArray()).Should().BeEquivalentTo(new[] { new[] { "id", "tenant_code" }, new[] { "email" } });
        (await SettingsOfAsync(id)).RequiredFilters.Groups.Select(g => g.ToArray()).Should().BeEquivalentTo(new[] { new[] { "id", "tenant_code" }, new[] { "email" } });
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_required_filter_groups_enforced_after_patch_on_next_query()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_enforced");
        (await Store.TableMetadata.GetTableMetadataAsync(id))!.RequiredFilterColumns.ToArray().Should().BeEmpty();

        // No explicit cache reset: the commit itself must make the very next read on this node see the new filter.
        await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, filters: new DatasetRequiredFilters(["email"], [["id"]])));
        var tightened = await Store.TableMetadata.GetTableMetadataAsync(id);
        tightened!.RequiredFilterColumns.ToArray().Should().Equal("email");
        tightened.RequiredFilterColumnGroups.ToArray().Should().HaveCount(1);

        await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, filters: DatasetRequiredFilters.None));
        var loosened = await Store.TableMetadata.GetTableMetadataAsync(id);
        loosened!.RequiredFilterColumns.ToArray().Should().BeEmpty();
        loosened.RequiredFilterColumnGroups.ToArray().Should().BeEmpty();
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_legacy_array_and_object_json_both_hydrate()
    {
        if (!Store.IsAvailable) return;
        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("settings_legacy"));

        await Store.ExecuteNonQueryAsync("UPDATE TABLES SET required_filter_columns_json = @j WHERE id = @id", ("@j", "[\"email\"]"), ("@id", table.Table.Id.ToString()));
        Store.InvalidateMetadataCache();
        var legacy = await Store.TableMetadata.GetTableMetadataAsync(table.Identifier);
        legacy!.RequiredFilterColumns.ToArray().Should().Equal("email");
        legacy.RequiredFilterColumnGroups.ToArray().Should().BeEmpty();

        await Store.ExecuteNonQueryAsync("UPDATE TABLES SET required_filter_columns_json = @j WHERE id = @id", ("@j", "{\"columns\":[\"email\"],\"groups\":[[\"id\",\"tenant_code\"]]}"), ("@id", table.Table.Id.ToString()));
        Store.InvalidateMetadataCache();
        var current = await Store.TableMetadata.GetTableMetadataAsync(table.Identifier);
        current!.RequiredFilterColumns.ToArray().Should().Equal("email");
        current.RequiredFilterColumnGroups.ToArray().Should().HaveCount(1);
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Dataset_settings_malformed_required_filter_json_denies_query()
    {
        if (!Store.IsAvailable) return;
        var table = await Store.TableMetadata.UpsertTableMetadataAsync(BuildTable("settings_malformed"));

        await Store.ExecuteNonQueryAsync("UPDATE TABLES SET required_filter_columns_json = @j WHERE id = @id", ("@j", "{\"columns\":\"email\"}"), ("@id", table.Table.Id.ToString()));
        Store.InvalidateMetadataCache();

        // The table is unavailable; it never reads as "no required filters".
        var read = () => Store.TableMetadata.GetTableMetadataAsync(table.Identifier);
        await read.Should().ThrowAsync<TableMetadataUnavailableException>();

        // The administrator can still see the flag and repair the definition through the settings write.
        var settings = await SettingsOfAsync(table.Identifier);
        settings.RequiredFiltersUnavailable.Should().BeTrue();
        await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(table.Identifier, filters: new DatasetRequiredFilters(["email"], [])));
        (await Store.TableMetadata.GetTableMetadataAsync(table.Identifier))!.RequiredFilterColumns.ToArray().Should().Equal("email");
    }

    [RequiresContainerRuntimeFact]
    public async Task Dataset_settings_reactivates_inactive_table()
    {
        if (!Store.IsAvailable) return;
        var id = await SeedSettingsTableAsync("settings_reactivate");

        (await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, "quarantined")))!.StateChanged.Should().BeTrue();
        (await Store.TableMetadata.GetActiveTableIdentifierAsync(id)).Should().BeNull();
        (await Store.TableMetadata.GetDatasetSettingsAsync(id, includeInactive: false)).Should().BeNull();
        (await SettingsOfAsync(id, includeInactive: true)).State.Should().Be("quarantined");
        (await Store.TableMetadata.ApplyDatasetSettingsAsync(new DatasetSettingsWrite(id, AdminSid, State: "active"))).Should().BeNull();

        var reactivated = await Store.TableMetadata.ApplyDatasetSettingsAsync(SettingsWrite(id, "active") with { IncludeInactive = true });

        reactivated!.StateChanged.Should().BeTrue();
        (await Store.TableMetadata.GetActiveTableIdentifierAsync(id)).Should().Be(id);
        (await SettingsOfAsync(id)).State.Should().Be("active");
    }
}

[Collection(GovernancePostgresCollection.Name)]
public sealed class PostgreSqlCatalogContractTests(GovernancePostgresFixture fixture) : CatalogContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreatePostgreSqlAsync(fixture, "catalog_contract");
}

[Collection(GovernanceSqlServer2Collection.Name)]
public sealed class SqlServerCatalogContractTests(GovernanceSqlServerFixture fixture) : CatalogContract
{
    protected override Task<GovernanceTestStore> CreateStoreAsync() =>
        GovernanceTestStore.CreateSqlServerAsync(fixture, "catalog_contract");
}

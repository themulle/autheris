using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using FluentAssertions;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Autheris.Tests.Integration.Governance.Contract;

/// <summary>The stored mask of a column that a sync registered and nobody decided about yet.</summary>
public abstract partial class CatalogContract
{
    private static TableMetadata WithUndecided(TableMetadata table, string column)
    {
        var added = new TableColumn { Id = Guid.NewGuid(), TableId = table.Table.Id, ColumnName = column, DataType = "text" };
        return table with
        {
            Columns = [.. table.Columns, added],
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(table.ColumnMaskingRules, StringComparer.OrdinalIgnoreCase) { [column] = MaskingRule.ForUndecidedColumn() }
        };
    }

    private async Task<TableMetadata> SeedUndecidedAsync(params string[] columns)
    {
        var id = Guid.NewGuid();
        var table = new TableIdentifier("UndecidedDomain", "dbo", $"undecided_{id:N}");
        await Store.TableMetadata.UpsertTableMetadataAsync(new TableMetadata
        {
            Identifier = table,
            Table = new Table { Id = id, SourceName = table.Domain, SchemaName = table.Schema, TableName = table.TableName, IsActive = true },
            Columns = [new TableColumn { Id = Guid.NewGuid(), TableId = id, ColumnName = "id", DataType = "integer" }]
        });
        foreach (var column in columns)
        {
            await Store.TableMetadata.UpsertBatchWithFallbackAsync([WithUndecided((await Store.TableMetadata.GetTableMetadataAsync(table))!, column)]);
        }

        return (await Store.TableMetadata.GetTableMetadataAsync(table))!;
    }

    [RequiresContainerRuntimeFact]
    [Trait("Category", "Security")]
    public async Task Undecided_mask_is_stored_with_the_column_and_leaves_only_by_a_decision()
    {
        if (!Store.IsAvailable) return;

        var table = await SeedUndecidedAsync("a", "b", "c");
        table.ColumnMaskingRules.Values.Should().HaveCount(3).And.OnlyContain(r => r.AwaitingDecision);

        // A write that does not know the masks, and one that names a released column only.
        await Store.TableMetadata.UpsertTableMetadataAsync(table with { ColumnMaskingRules = new Dictionary<string, MaskingRule>() });
        await Store.TableMetadata.UpsertTableMetadataAsync(table with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = new() { RuleType = "MASK_EMAIL" } },
            WriteIntent = new CatalogWriteIntent { ReleasedColumns = ["B"] }
        });

        var stored = (await Store.TableMetadata.GetTableMetadataAsync(table.Identifier))!;
        stored.ColumnMaskingRules.Keys.Should().BeEquivalentTo(["a", "c"]);
        (stored.ColumnMaskingRules["a"].RuleType, stored.ColumnMaskingRules["a"].AwaitingDecision).Should().Be(("MASK_EMAIL", false));
        stored.ColumnMaskingRules["c"].AwaitingDecision.Should().BeTrue();

        // The table as a slow sync read it before: what was decided in the meantime stays decided.
        await Store.TableMetadata.UpsertTableMetadataAsync(table with { Table = table.Table with { Description = "later" } });
        stored = (await Store.TableMetadata.GetTableMetadataAsync(table.Identifier))!;
        stored.Table.Description.Should().Be("later");
        stored.ColumnMaskingRules.Keys.Should().BeEquivalentTo(["a", "c"]);
        stored.ColumnMaskingRules["a"].AwaitingDecision.Should().BeFalse();
    }

    [RequiresContainerRuntimeTheory]
    [InlineData(ClassificationSource.Admin, false)]
    [InlineData(ClassificationSource.Proposal, false)]
    [InlineData(ClassificationSource.Ingestion, true)]
    [Trait("Category", "Security")]
    public async Task Classification_by_a_person_decides_an_undecided_column_and_an_ingestion_does_not(string source, bool awaits)
    {
        if (!Store.IsAvailable) return;

        var table = await SeedUndecidedAsync("note", "other");
        var store = Store.Services.GetRequiredService<IColumnClassificationStore>();
        var write = new ColumnClassificationWrite(
            ClassificationScopes.Global, table.GetColumn("note")!.Id.ToString(), source, "S-1-5-21-STEWARD", null, [ClassificationScopes.PiiCode], [], null, OwnSourceRemovalsOnly: false, DryRun: true, DateTimeOffset.UtcNow);

        (await store.ApplyAsync(write)).Outcome.Should().Be(ColumnWriteOutcome.Applied);
        Store.InvalidateMetadataCache();
        (await Store.TableMetadata.GetTableMetadataAsync(table.Identifier))!.ColumnMaskingRules["note"].AwaitingDecision.Should().BeTrue("a dry run decides nothing");

        (await store.ApplyAsync(write with { DryRun = false })).Outcome.Should().Be(ColumnWriteOutcome.Applied);
        Store.InvalidateMetadataCache();
        var rules = (await Store.TableMetadata.GetTableMetadataAsync(table.Identifier))!.ColumnMaskingRules;
        (rules["note"].RuleType, rules["note"].AwaitingDecision).Should().Be(("REDACT", awaits));
        rules["other"].AwaitingDecision.Should().BeTrue();
    }
}

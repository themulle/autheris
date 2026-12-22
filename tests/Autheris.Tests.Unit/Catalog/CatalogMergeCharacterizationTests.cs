using System.Collections.Immutable;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>Behaviour of the catalog merge that every write path relies on and that must not change.</summary>
[Trait("Category", "Security")]
public sealed class CatalogMergeCharacterizationTests
{
    private static readonly TableIdentifier Id = new("d", "s", "t");

    private static TableMetadata Stored(bool active = true, IReadOnlyDictionary<string, string>? meta = null) => new()
    {
        Identifier = Id,
        Table = new Table
        {
            Id = Guid.NewGuid(), SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t",
            IsActive = active, SourceMeta = meta, SourceType = "SqlServer",
            RequiredFilterColumns = ImmutableArray.Create("tenant")
        },
        Columns =
        [
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "a", DataType = "int", DisplayName = "Column A", Role = MetricViewColumnRole.Dimension,
                Meta = new Dictionary<string, string> { ["unit"] = "kg" } },
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "mail", DataType = "varchar" }
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["mail"] = new MaskingRule { RuleType = "NULLIFY" } }
    };

    private static TableMetadata Incoming(bool active = true) => new()
    {
        Identifier = Id,
        Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", IsActive = active },
        Columns = [new TableColumn { ColumnName = "a", DataType = "int" }]
    };

    [Fact]
    public void Merge_KeepsAStoredDeactivationWhenTheIncomingStateIsActive()
    {
        CatalogGovernanceRatchet.Merge(Incoming(), Stored(active: false)).Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public void Merge_AppliesAnIncomingDeactivation()
    {
        CatalogGovernanceRatchet.Merge(Incoming(active: false), Stored()).Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public void Merge_KeepsStoredRequiredFiltersAndUnionsIncomingOnes()
    {
        var incoming = Incoming() with { Table = Incoming().Table with { RequiredFilterColumns = ImmutableArray.Create("region") } };

        CatalogGovernanceRatchet.Merge(incoming, Stored()).RequiredFilterColumns.ShouldBe(["tenant", "region"], ignoreOrder: true);
        CatalogGovernanceRatchet.Merge(Incoming(), Stored()).RequiredFilterColumns.ShouldBe(["tenant"]);
    }

    [Fact]
    public void Merge_KeepsColumnsAndMasksMissingFromTheIncomingSnapshot()
    {
        var merged = CatalogGovernanceRatchet.Merge(Incoming(), Stored());

        merged.Columns.Select(c => c.ColumnName).ShouldBe(["a", "mail"], ignoreOrder: true);
        merged.ColumnMaskingRules["mail"].RuleType.ShouldBe("NULLIFY");
    }

    [Fact]
    public void Merge_NeverWeakensAStoredMaskAndAppliesAStricterOne()
    {
        var weaker = Incoming() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["mail"] = new MaskingRule { RuleType = "PARTIAL_MASK" } } };
        var stricter = Incoming() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["mail"] = new MaskingRule { RuleType = "DENY" } } };

        CatalogGovernanceRatchet.Merge(weaker, Stored()).ColumnMaskingRules["mail"].RuleType.ShouldBe("NULLIFY");
        CatalogGovernanceRatchet.Merge(stricter, Stored()).ColumnMaskingRules["mail"].RuleType.ShouldBe("DENY");
    }

    [Fact]
    public void Merge_KeepsStoredColumnFieldsTheIncomingColumnDoesNotDeliver()
    {
        var column = CatalogGovernanceRatchet.Merge(Incoming(), Stored()).Columns.Single(c => c.ColumnName == "a");

        column.DisplayName.ShouldBe("Column A");
        column.Role.ShouldBe(MetricViewColumnRole.Dimension);
        column.Meta["unit"].ShouldBe("kg");
    }

    [Fact]
    public void Merge_KeepsTheLifecycleMarkerWhenTheIncomingStateCarriesNone()
    {
        var stored = Stored(active: false, new Dictionary<string, string> { ["autheris.lifecycle_state"] = "quarantined" });
        var incoming = Incoming() with { Table = Incoming().Table with { SourceMeta = new Dictionary<string, string> { ["git_commit"] = "abc" } } };

        var merged = CatalogGovernanceRatchet.Merge(incoming, stored);

        merged.Table.SourceMeta!["autheris.lifecycle_state"].ShouldBe("quarantined");
        merged.Table.SourceMeta["git_commit"].ShouldBe("abc");
    }

    [Fact]
    public void Merge_KeepsStoredRoutingFields()
    {
        var stored = Stored() with { Table = Stored().Table with { PluginName = "stored-plugin" } };
        var incoming = Incoming() with { Table = Incoming().Table with { SourceType = "PostgreSQL", PluginName = "other" } };

        var merged = CatalogGovernanceRatchet.Merge(incoming, stored);

        merged.Table.SourceType.ShouldBe("SqlServer");
        merged.Table.PluginName.ShouldBe("stored-plugin");
    }
}

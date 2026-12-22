using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>The merge of a write whose caller states what it owns: mask replacement, activation origin, model identity and non-personal flag.</summary>
[Trait("Category", "Security")]
public sealed class CatalogDbtOwnershipMergeTests
{
    private const string Lifecycle = "autheris.lifecycle_state";
    private static readonly TableIdentifier Id = new("d", "s", "t");

    private static readonly CatalogWriteIntent Owner = new() { IncomingOwnsModelIdentity = true, IncomingDecidesNonPersonal = true };

    private static TableMetadata Stored(Table? table = null) => new()
    {
        Identifier = Id,
        Table = table ?? new Table { Id = Guid.NewGuid(), SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", IsActive = true, SourceType = "SqlServer" },
        Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "a", DataType = "int", DisplayName = "Old title", Meta = new Dictionary<string, string> { ["k"] = "v" } }]
    };

    private static TableMetadata Incoming(Table table, CatalogWriteIntent intent, TableColumn? column = null) => new()
    {
        Identifier = Id,
        Table = table,
        Columns = [column ?? new TableColumn { ColumnName = "a", DataType = "int" }],
        WriteIntent = intent
    };

    private static Table Base() => new() { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", IsActive = true };

    private static MaskingRule Partial(int keep) => new() { RuleType = "PARTIAL_MASK", KeepPrefix = keep };

    [Fact]
    public void Merge_ReplacesAMaskWithAStricterOneOfTheSameTier()
    {
        var stored = Stored() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = Partial(4) } };
        var incoming = Incoming(Base(), CatalogWriteIntent.Preserve) with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = Partial(1) } };

        CatalogGovernanceRatchet.Merge(incoming, stored).ColumnMaskingRules["a"].KeepPrefix.ShouldBe(1);
    }

    [Fact]
    public void Merge_NeverReplacesAMaskWithARelaxation()
    {
        var stored = Stored() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = Partial(1) } };
        var incoming = Incoming(Base(), CatalogWriteIntent.Preserve) with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = Partial(4) } };

        CatalogGovernanceRatchet.Merge(incoming, stored).ColumnMaskingRules["a"].KeepPrefix.ShouldBe(1);
    }

    [Fact]
    public void Merge_ReplacesAMaskWithAHigherTierAndKeepsAHigherStoredTier()
    {
        var stored = Stored() with { ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = Partial(1), ["b"] = new MaskingRule { RuleType = "NULLIFY" } } };
        var incoming = Incoming(Base(), CatalogWriteIntent.Preserve) with
        {
            ColumnMaskingRules = new Dictionary<string, MaskingRule> { ["a"] = new MaskingRule { RuleType = "REDACT" }, ["b"] = new MaskingRule { RuleType = "REDACT" } }
        };

        var merged = CatalogGovernanceRatchet.Merge(incoming, stored);

        merged.ColumnMaskingRules["a"].RuleType.ShouldBe("REDACT");
        merged.ColumnMaskingRules["b"].RuleType.ShouldBe("NULLIFY");
    }

    [Fact]
    public void Merge_LiftsASemanticImportDeactivationMarkedByTheImport()
    {
        var stored = Stored(table: Base() with { IsActive = false, ObjectKind = DiscoveryObjectKind.SemanticModel, SourceMeta = new Dictionary<string, string> { [CatalogActivationOrigins.MetaKey] = CatalogActivationOrigins.SemanticImport } });
        var incoming = Incoming(Base() with { ObjectKind = DiscoveryObjectKind.SemanticModel }, new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.SemanticImport });

        var merged = CatalogGovernanceRatchet.Merge(incoming, stored);

        merged.Table.IsActive.ShouldBeTrue();
        (merged.Table.SourceMeta?.ContainsKey(CatalogActivationOrigins.MetaKey) ?? false).ShouldBeFalse();
    }

    [Fact]
    public void Merge_LiftsASemanticModelRowDeactivatedWithoutMarker_ButNotOtherRows()
    {
        var model = Stored(table: Base() with { IsActive = false, ObjectKind = DiscoveryObjectKind.SemanticModel });
        var plain = Stored(table: Base() with { IsActive = false });
        var intent = new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.SemanticImport };

        CatalogGovernanceRatchet.Merge(Incoming(Base() with { ObjectKind = DiscoveryObjectKind.SemanticModel }, intent), model).Table.IsActive.ShouldBeTrue();
        CatalogGovernanceRatchet.Merge(Incoming(Base(), intent), plain).Table.IsActive.ShouldBeFalse();
    }

    [Theory]
    [InlineData("quarantined")]
    [InlineData("inactive")]
    public void Merge_NeverLiftsAStoredLifecycleState_ForTheSemanticImport(string state)
    {
        var stored = Stored(table: Base() with
        {
            IsActive = false,
            ObjectKind = DiscoveryObjectKind.SemanticModel,
            SourceMeta = new Dictionary<string, string> { [Lifecycle] = state, [CatalogActivationOrigins.MetaKey] = CatalogActivationOrigins.SemanticImport }
        });
        var incoming = Incoming(Base() with { ObjectKind = DiscoveryObjectKind.SemanticModel }, new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.SemanticImport });

        CatalogGovernanceRatchet.Merge(incoming, stored).Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public void Merge_DoesNotLiftADeactivationOfAnotherOrigin_ForTheSemanticImport()
    {
        var stored = Stored(table: Base() with
        {
            IsActive = false,
            ObjectKind = DiscoveryObjectKind.SemanticModel,
            SourceMeta = new Dictionary<string, string> { [CatalogActivationOrigins.MetaKey] = CatalogActivationOrigins.Sync }
        });
        var incoming = Incoming(Base() with { ObjectKind = DiscoveryObjectKind.SemanticModel }, new CatalogWriteIntent { ActivationOrigin = CatalogActivationOrigins.SemanticImport });

        CatalogGovernanceRatchet.Merge(incoming, stored).Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public void Merge_TakesTheModelIdentityFromAnOwningWriter_AndKeepsItOtherwise()
    {
        var stored = Stored(table: Base() with { DbtUniqueId = "model.a.t", ObjectKind = DiscoveryObjectKind.View, SourceType = "Unknown" });
        var table = Base() with { DbtUniqueId = "model.b.t", ObjectKind = DiscoveryObjectKind.Table, SourceType = "PostgreSql" };

        var owned = CatalogGovernanceRatchet.Merge(Incoming(table, Owner), stored).Table;
        var kept = CatalogGovernanceRatchet.Merge(Incoming(table, CatalogWriteIntent.Preserve), stored).Table;

        owned.DbtUniqueId.ShouldBe("model.b.t");
        owned.ObjectKind.ShouldBe(DiscoveryObjectKind.Table);
        owned.SourceType.ShouldBe("PostgreSql");
        kept.DbtUniqueId.ShouldBe("model.a.t");
        kept.ObjectKind.ShouldBe(DiscoveryObjectKind.View);
        kept.SourceType.ShouldBe("Unknown");
    }

    [Fact]
    public void Merge_AppliesAClearedTitleAndColumnMetaForAnOwningWriter_ButNotForOthers()
    {
        var stored = Stored(table: Base() with { DisplayName = "Old", Description = "Old description" });
        var incoming = Incoming(Base() with { DisplayName = "t", Description = null }, Owner, new TableColumn { ColumnName = "a", DataType = "int", DisplayName = null, Meta = new Dictionary<string, string>() });

        var owned = CatalogGovernanceRatchet.Merge(incoming, stored);
        var kept = CatalogGovernanceRatchet.Merge(incoming with { WriteIntent = CatalogWriteIntent.Preserve }, stored);

        owned.Table.DisplayName.ShouldBe("t");
        owned.Table.Description.ShouldBeNull();
        owned.Columns.Single().DisplayName.ShouldBeNull();
        owned.Columns.Single().Meta!.ShouldBeEmpty();
        kept.Table.Description.ShouldBe("Old description");
        kept.Columns.Single().DisplayName.ShouldBe("Old title");
        kept.Columns.Single().Meta!["k"].ShouldBe("v");
    }

    [Fact]
    public void Merge_NonPersonal_IsLoweredAlways_AndRaisedOnlyByAWriterThatDecidesIt()
    {
        var wasTrue = Stored(table: Base() with { NonPersonal = true });
        var wasFalse = Stored(table: Base());

        CatalogGovernanceRatchet.Merge(Incoming(Base() with { NonPersonal = false }, new CatalogWriteIntent { IncomingOwnsModelIdentity = true }), wasTrue).Table.NonPersonal.ShouldBeFalse();
        CatalogGovernanceRatchet.Merge(Incoming(Base() with { NonPersonal = true }, new CatalogWriteIntent { IncomingOwnsModelIdentity = true }), wasFalse).Table.NonPersonal.ShouldBeFalse();
        CatalogGovernanceRatchet.Merge(Incoming(Base() with { NonPersonal = true }, Owner), wasFalse).Table.NonPersonal.ShouldBeTrue();
        CatalogGovernanceRatchet.Merge(Incoming(Base() with { NonPersonal = false }, CatalogWriteIntent.Preserve), wasTrue).Table.NonPersonal.ShouldBeTrue();
    }

    [Fact]
    public void Merge_StoredLifecycleState_WinsOverAnOwningWriter()
    {
        var stored = Stored(table: Base() with { IsActive = false, SourceMeta = new Dictionary<string, string> { [Lifecycle] = "quarantined" } });

        var merged = CatalogGovernanceRatchet.Merge(Incoming(Base(), Owner), stored);

        merged.Table.IsActive.ShouldBeFalse();
        merged.Table.SourceMeta![Lifecycle].ShouldBe("quarantined");
    }
}

using System.Collections.Immutable;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Catalog;

/// <summary>The merge with the stored state under the write intents: activation origin, lifecycle, routing, replaced columns and replace mode.</summary>
[Trait("Category", "Security")]
public sealed class CatalogWriteIntentMergeTests
{
    private const string Lifecycle = "autheris.lifecycle_state";
    private static readonly TableIdentifier Id = new("d", "s", "t");

    private static TableMetadata Stored(bool active, params (string Key, string Value)[] meta) => new()
    {
        Identifier = Id,
        Table = new Table
        {
            Id = Guid.NewGuid(), SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", IsActive = active, SourceType = "SqlServer",
            SourceMeta = meta.Length == 0 ? null : meta.ToDictionary(m => m.Key, m => m.Value, StringComparer.OrdinalIgnoreCase)
        },
        Columns =
        [
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "a", DataType = "int", Collation = "nocase", LengthSemantics = "char" },
            new TableColumn { Id = Guid.NewGuid(), ColumnName = "mail", DataType = "varchar" }
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["mail"] = new MaskingRule { RuleType = "NULLIFY" } }
    };

    private static TableMetadata Incoming(string? origin, bool active = true, CatalogWriteMode mode = CatalogWriteMode.PreserveGovernance) => new()
    {
        Identifier = Id,
        Table = new Table { SourceName = "d", SchemaName = "s", TableName = "t", DisplayName = "t", IsActive = active },
        Columns = [new TableColumn { ColumnName = "a", DataType = "int" }],
        WriteIntent = new CatalogWriteIntent { ActivationOrigin = origin, Mode = mode }
    };

    [Theory]
    [InlineData(CatalogActivationOrigins.Sync, CatalogActivationOrigins.Sync, true)]
    [InlineData(CatalogActivationOrigins.ProductFreshness, CatalogActivationOrigins.ProductFreshness, true)]
    [InlineData(CatalogActivationOrigins.ProductFreshness, CatalogActivationOrigins.Sync, false)]
    [InlineData(CatalogActivationOrigins.Sync, CatalogActivationOrigins.ProductFreshness, false)]
    [InlineData(CatalogActivationOrigins.Sync, null, false)]
    public void Merge_LiftsAStoredDeactivationOnlyForTheOriginThatWroteIt(string markedBy, string? writer, bool reactivated)
    {
        var stored = Stored(false, (CatalogActivationOrigins.MetaKey, markedBy));

        CatalogGovernanceRatchet.Merge(Incoming(writer), stored).Table.IsActive.ShouldBe(reactivated);
    }

    [Theory]
    [InlineData(CatalogActivationOrigins.Sync)]
    [InlineData(CatalogActivationOrigins.ProductFreshness)]
    public void Merge_NeverLiftsAQuarantine_EvenWhenTheOriginMarkerMatches(string origin)
    {
        var stored = Stored(false, (Lifecycle, "quarantined"), (CatalogActivationOrigins.MetaKey, origin));

        var merged = CatalogGovernanceRatchet.Merge(Incoming(origin), stored);

        merged.Table.IsActive.ShouldBeFalse();
        merged.Table.SourceMeta![Lifecycle].ShouldBe("quarantined");
    }

    [Fact]
    public void Merge_NeverLiftsAnInactiveLifecycleState()
    {
        var stored = Stored(false, (Lifecycle, "inactive"));

        CatalogGovernanceRatchet.Merge(Incoming(CatalogActivationOrigins.ProductFreshness), stored).Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public void Merge_ProductRowStoredInactiveWithoutAnyMarker_CountsAsAFreshnessDeactivation()
    {
        CatalogGovernanceRatchet.Merge(Incoming(CatalogActivationOrigins.ProductFreshness), Stored(false)).Table.IsActive.ShouldBeTrue();
        CatalogGovernanceRatchet.Merge(Incoming(CatalogActivationOrigins.Sync), Stored(false)).Table.IsActive.ShouldBeFalse();
        CatalogGovernanceRatchet.Merge(Incoming(null), Stored(false)).Table.IsActive.ShouldBeFalse();
    }

    [Fact]
    public void ASyncDeactivationThatWasQuarantinedLaterCountsAsDeactivatedByAnAdmin()
    {
        var syncOnly = Stored(false, (CatalogActivationOrigins.MetaKey, CatalogActivationOrigins.Sync));
        var quarantined = Stored(false, (CatalogActivationOrigins.MetaKey, CatalogActivationOrigins.Sync), (Lifecycle, "quarantined"));

        Autheris.Application.Catalog.Sync.HttpApiSyncService.IsDeactivatedBySync(syncOnly).ShouldBeTrue();
        Autheris.Application.Catalog.Sync.HttpApiSyncService.IsDeactivatedBySync(quarantined).ShouldBeFalse();
    }

    [Fact]
    public void AnExplicitLifecycleStateEndsTheDeactivationOrigin()
    {
        var syncOnly = Stored(false, (CatalogActivationOrigins.MetaKey, CatalogActivationOrigins.Sync)).Table;

        var quarantined = Autheris.Application.Governance.Services.DatasetLifecycle.Apply(syncOnly, "quarantined");

        quarantined.SourceMeta!.ContainsKey(CatalogActivationOrigins.MetaKey).ShouldBeFalse();
        Autheris.Application.Governance.Services.DatasetLifecycle.HasDenyingState(quarantined).ShouldBeTrue();
        Autheris.Application.Governance.Services.DatasetLifecycle.HasDenyingState(
            Autheris.Application.Governance.Services.DatasetLifecycle.Apply(syncOnly, "inactive")).ShouldBeTrue();
        Autheris.Application.Governance.Services.DatasetLifecycle.HasDenyingState(
            Autheris.Application.Governance.Services.DatasetLifecycle.Apply(syncOnly, "deprecated")).ShouldBeFalse();
    }

    [Fact]
    public void Merge_AReactivatedTableCarriesNoDeactivationOrigin()
    {
        var stored = Stored(false, (CatalogActivationOrigins.MetaKey, CatalogActivationOrigins.Sync), ("keep", "1"));

        var merged = CatalogGovernanceRatchet.Merge(Incoming(CatalogActivationOrigins.Sync), stored);

        merged.Table.IsActive.ShouldBeTrue();
        (merged.Table.SourceMeta?.ContainsKey(CatalogActivationOrigins.MetaKey) ?? false).ShouldBeFalse();
    }

    [Fact]
    public void Merge_ADeactivationKeepsItsOriginWhenTheWriteCarriesNoMarker()
    {
        var stored = Stored(false, (CatalogActivationOrigins.MetaKey, CatalogActivationOrigins.Sync));

        var merged = CatalogGovernanceRatchet.Merge(Incoming(CatalogActivationOrigins.Sync, active: false), stored);

        merged.Table.SourceMeta![CatalogActivationOrigins.MetaKey].ShouldBe(CatalogActivationOrigins.Sync);
    }

    [Fact]
    public void Merge_ReplaceMode_WritesTheGivenStateButNotOverAQuarantine()
    {
        var previous = Incoming(CatalogActivationOrigins.Sync, mode: CatalogWriteMode.Replace) with
        {
            Table = Incoming(null).Table with { RequiredFilterColumns = ImmutableArray<string>.Empty }
        };
        var stored = Stored(true) with { Table = Stored(true).Table with { RequiredFilterColumns = ImmutableArray.Create("tenant") } };

        CatalogGovernanceRatchet.Merge(previous, stored).Table.RequiredFilterColumns.ShouldBeEmpty();

        var quarantined = Stored(false, (Lifecycle, "quarantined"));
        var merged = CatalogGovernanceRatchet.Merge(previous, quarantined);
        merged.Table.IsActive.ShouldBeFalse();
        merged.Table.SourceMeta![Lifecycle].ShouldBe("quarantined");
    }

    [Fact]
    public void Merge_IncomingOwnedRouting_IsWrittenAsGiven_AndOtherwiseTheStoredRoutingWins()
    {
        var incoming = Incoming(null) with { Table = Incoming(null).Table with { SourceType = "PostgreSQL" } };
        var owning = incoming with { WriteIntent = new CatalogWriteIntent { IncomingOwnsRouting = true } };

        CatalogGovernanceRatchet.Merge(owning, Stored(true)).Table.SourceType.ShouldBe("PostgreSQL");
        CatalogGovernanceRatchet.Merge(incoming, Stored(true)).Table.SourceType.ShouldBe("SqlServer");
    }

    [Fact]
    public void Merge_ReplaceColumns_DropsOmittedColumnsWithTheirMask_AndKeepsTheFieldsOfTheOthers()
    {
        var incoming = Incoming(null) with { ReplaceColumns = true };

        var merged = CatalogGovernanceRatchet.Merge(incoming, Stored(true));

        merged.Columns.Select(c => c.ColumnName).ShouldBe(["a"]);
        merged.ColumnMaskingRules.ShouldNotContainKey("mail");
        merged.ReplaceColumns.ShouldBeTrue();
    }

    [Fact]
    public void Merge_ReplaceColumns_TakesCollationAndLengthSemanticsFromTheIncomingColumn()
    {
        var incoming = Incoming(null) with { ReplaceColumns = true };

        var cleared = CatalogGovernanceRatchet.Merge(incoming, Stored(true)).Columns[0];
        cleared.Collation.ShouldBeNull();
        cleared.LengthSemantics.ShouldBeNull();

        var given = incoming with { Columns = [new TableColumn { ColumnName = "a", DataType = "int", Collation = "binary", LengthSemantics = "byte" }] };
        var kept = CatalogGovernanceRatchet.Merge(given, Stored(true)).Columns[0];
        kept.Collation.ShouldBe("binary");
        kept.LengthSemantics.ShouldBe("byte");
    }

    [Fact]
    public void Merge_AChangedNativeType_DoesNotKeepTheStoredCollationAndLengthSemantics()
    {
        var retyped = Incoming(null) with { Columns = [new TableColumn { ColumnName = "a", DataType = "varchar" }] };
        var sameType = Incoming(null);

        var changed = CatalogGovernanceRatchet.Merge(retyped, Stored(true)).Columns[0];
        changed.Collation.ShouldBeNull();
        changed.LengthSemantics.ShouldBeNull();

        var unchanged = CatalogGovernanceRatchet.Merge(sameType, Stored(true)).Columns[0];
        unchanged.Collation.ShouldBe("nocase");
        unchanged.LengthSemantics.ShouldBe("char");
    }

    [Fact]
    public void Merge_ResultCarriesTheWriteIntent_SoAMergedPreviewMergesAgainTheSameWay()
    {
        var stored = Stored(false, (CatalogActivationOrigins.MetaKey, CatalogActivationOrigins.ProductFreshness));
        var once = CatalogGovernanceRatchet.Merge(Incoming(CatalogActivationOrigins.ProductFreshness), stored);

        CatalogGovernanceRatchet.Merge(once, stored).Table.IsActive.ShouldBeTrue();
    }

    [Fact]
    public void Projector_MarksAFreshnessDeactivationAndCarriesTheOrigin()
    {
        var product = new DataProduct(
            Guid.NewGuid(), "sales", "p", DataProductKind.View,
            "SELECT * FROM erp.dbo.orders", "h", [new TableIdentifier("erp", "dbo", "orders")],
            [], new Sid("owner"), ProductCreatorAuthority.DataProductAdmin, DataProductStatus.Retired,
            null, LoadSettings.Default, ProductLimits.Default, null, new Sid("owner"));

        var projected = ProductCatalogProjector.Project(product, null, DateTimeOffset.UtcNow, null);

        projected.Table.IsActive.ShouldBeFalse();
        projected.Table.SourceMeta![CatalogActivationOrigins.MetaKey].ShouldBe(CatalogActivationOrigins.ProductFreshness);
        projected.WriteIntent.ActivationOrigin.ShouldBe(CatalogActivationOrigins.ProductFreshness);
        projected.WriteIntent.Mode.ShouldBe(CatalogWriteMode.PreserveGovernance);
    }
}

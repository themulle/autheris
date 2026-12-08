namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Common;
using Autheris.Application.Governance.Services;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class DatasetSettingsETagTests
{
    private static DatasetSettingsSnapshot Base() => new(
        "active",
        new TableKeyDefinition(["id", "tenant"], [new TableIndexDefinition("ix_a", ["a"], false), new TableIndexDefinition("ix_b", ["b", "c"], true)]),
        new DatasetRequiredFilters(["region", "email"], [["id", "region"], ["email"]]),
        new DatasetCatalogSettings(
            [new DatasetTag("pii", DatasetTagSource.Admin), new DatasetTag("sales", DatasetTagSource.Dbt)],
            MinGroupSize: 5,
            NonPersonal: false,
            DiscoveryHidden: false,
            SamplesDisabled: false,
            HiddenColumns: ["email", "region"]));

    [Fact]
    public void Compute_IsOrderInsensitive()
    {
        var reordered = new DatasetSettingsSnapshot(
            "active",
            new TableKeyDefinition(["id", "tenant"], [new TableIndexDefinition("ix_b", ["b", "c"], true), new TableIndexDefinition("ix_a", ["a"], false)]),
            new DatasetRequiredFilters(["EMAIL", "region"], [["email"], ["region", "id"]]),
            new DatasetCatalogSettings(
                [new DatasetTag("sales", DatasetTagSource.Dbt), new DatasetTag("pii", DatasetTagSource.Admin)],
                MinGroupSize: 5,
                NonPersonal: false,
                DiscoveryHidden: false,
                SamplesDisabled: false,
                HiddenColumns: ["region", "email"]));

        DatasetSettingsETag.Compute(reordered).ShouldBe(DatasetSettingsETag.Compute(Base()));
        DatasetSettingsETag.Compute(Base()).ShouldMatch("^[0-9a-f]{64}$");
    }

    [Fact]
    public void Compute_ChangesPerField()
    {
        var baseTag = DatasetSettingsETag.Compute(Base());
        var variants = new Dictionary<string, DatasetSettingsSnapshot>
        {
            ["state"] = Base() with { State = "deprecated" },
            ["primary key order"] = Base() with { Keys = Base().Keys with { PrimaryKey = ["tenant", "id"] } },
            ["primary key direction"] = Base() with { Keys = Base().Keys with { PrimaryKeyDirections = [KeyColumnDirection.Descending, KeyColumnDirection.Ascending] } },
            ["index unique"] = Base() with { Keys = Base().Keys with { Indexes = [new TableIndexDefinition("ix_a", ["a"], true), new TableIndexDefinition("ix_b", ["b", "c"], true)] } },
            ["required columns"] = Base() with { RequiredFilters = new DatasetRequiredFilters(["region"], Base().RequiredFilters.Groups) },
            ["required groups"] = Base() with { RequiredFilters = new DatasetRequiredFilters(Base().RequiredFilters.Columns, [["id"]]) },
            ["tag source"] = Base() with { Catalog = Base().Catalog with { Tags = [new DatasetTag("pii", DatasetTagSource.Dbt), new DatasetTag("sales", DatasetTagSource.Dbt)] } },
            ["min group size"] = Base() with { Catalog = Base().Catalog with { MinGroupSize = 6 } },
            ["non personal"] = Base() with { Catalog = Base().Catalog with { NonPersonal = true } },
            ["hidden"] = Base() with { Catalog = Base().Catalog with { DiscoveryHidden = true } },
            ["samples"] = Base() with { Catalog = Base().Catalog with { SamplesDisabled = true } },
            ["hidden columns"] = Base() with { Catalog = Base().Catalog with { HiddenColumns = ["email"] } },
            ["keys unavailable"] = Base() with { KeysUnavailable = true },
            ["filters unavailable"] = Base() with { RequiredFiltersUnavailable = true },
            ["protection class"] = Base() with { Protection = new ObjectProtection(Autheris.Domain.Security.ProtectionClass.Internal, null, "ADMIN") },
            ["protection mask"] = Base() with { Protection = new ObjectProtection(Autheris.Domain.Security.ProtectionClass.Internal, "PII_EMAIL", "ADMIN") },
            ["protection source"] = Base() with { Protection = new ObjectProtection(Autheris.Domain.Security.ProtectionClass.Internal, null, "OWNER") }
        };

        foreach (var (field, snapshot) in variants)
        {
            DatasetSettingsETag.Compute(snapshot).ShouldNotBe(baseTag, field);
        }

        variants.Values.Select(DatasetSettingsETag.Compute).Distinct().Count().ShouldBe(variants.Count);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Compute_CoversTheTableProtectionRow_SoAProtectionOnlyChangeRefusesAStaleIfMatch()
    {
        var before = Base() with { Protection = new ObjectProtection(Autheris.Domain.Security.ProtectionClass.Internal, null, "ADMIN") };
        var after = before with { Protection = new ObjectProtection(Autheris.Domain.Security.ProtectionClass.Secret, null, "ADMIN") };
        var staleTag = DatasetSettingsETag.Compute(before);

        DatasetSettingsETag.Compute(after).ShouldNotBe(staleTag);
        EntityTagMatch.Matches([staleTag], DatasetSettingsETag.Compute(after)).ShouldBeFalse();
        EntityTagMatch.Matches([staleTag], DatasetSettingsETag.Compute(before with { })).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Compute_ExcludesSourceMetaOtherThanLifecycle()
    {
        var a = Base();
        var targetA = new TableMetadata { Table = new Table { SourceMeta = new Dictionary<string, string> { ["secret"] = "x", ["autheris.lifecycle_state"] = "deprecated" } } };
        var targetB = new TableMetadata { Table = new Table { SourceMeta = new Dictionary<string, string> { ["secret"] = "y" } } };

        DatasetSettingsETag.Compute(a with { Target = targetA }).ShouldBe(DatasetSettingsETag.Compute(a with { Target = targetB }));
        DatasetSettingsETag.Compute(a with { Target = targetA }).ShouldBe(DatasetSettingsETag.Compute(a));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Compute_NoWildcardBypass()
    {
        var tag = DatasetSettingsETag.Compute(Base());

        tag.ShouldNotBe(EntityTagMatch.Any);
        // The wildcard only matches an existing resource; a stale or empty tag never matches.
        EntityTagMatch.Matches([EntityTagMatch.Any], null).ShouldBeFalse();
        EntityTagMatch.Matches(["stale"], tag).ShouldBeFalse();
        EntityTagMatch.Matches([""], tag).ShouldBeFalse();
        EntityTagMatch.Matches([tag.ToUpperInvariant()], tag).ShouldBeFalse();
        EntityTagMatch.Matches([tag], tag).ShouldBeTrue();
    }
}

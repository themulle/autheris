namespace Autheris.Tests.Unit.Catalog;

using Autheris.Tests.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #111 WP-2 (T-2 items 8-12, M-2, T-R2-4, T-R2-5, F-C13/F-C14, A-1 G1/G2): persisted visibility tiers apply only on the
/// <see cref="CatalogSurface.Discovery"/> surface, and every returned row carries an explicit view.
/// </summary>
public sealed class CatalogVisibilityTierTests
{
    private static readonly TableIdentifier Shared = new("shared", "public", "catalog_t");

    private static TableMetadata Table(TableIdentifier id, IReadOnlyDictionary<string, MaskingRule>? masking = null) => new()
    {
        Identifier = id,
        Table = new Table { SourceName = id.Domain, SchemaName = id.Schema, TableName = id.TableName, DisplayName = id.TableName },
        Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "secret_col", DataType = "varchar" }],
        ColumnMaskingRules = masking ?? new Dictionary<string, MaskingRule>()
    };

    private static Consent Allow(TableIdentifier id, ConsentEffect effect = ConsentEffect.Allow) => new()
    {
        TableIdentifier = id,
        Effect = effect,
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1)
    };

    private static Consent Deny(TableIdentifier id) => Allow(id, ConsentEffect.Deny);

    private static IReadOnlyList<TableMetadata> Filter(IEnumerable<TableMetadata> tables, IEnumerable<Consent>? consents = null) =>
        CatalogVisibility.FilterForSubject(tables, consents ?? [], null);

    // ---- Discovery column handling ----

    [Fact]
    public void Discovery_RemovesTableLevelDenyMaskedColumns()
    {
        var masking = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        {
            ["secret_col"] = new MaskingRule { RuleType = "DENY" },
            ["id"] = new MaskingRule { RuleType = "REDACT" }
        };

        var visible = Filter([Table(Shared, masking: masking)], [Allow(Shared)]);

        visible.ShouldHaveSingleItem().Columns.Select(c => c.ColumnName).ShouldBe(["id"]);
    }

    // ---- Policy neutrality of catalog tags (T-R2-1, T-R2-2, T-R3-1, O-6a) ----

    [Fact]
    [Trait("Category", "Security")]
    public void T_R2_1_CatalogTags_ChangeNoContractResult_AndNoGrantClassification()
    {
        var plain = Table(Shared);
        var tagged = plain with { CatalogTags = ["secret", "pii", "gdpr", "included", "excluded"] };

        var excluding = new Autheris.Application.Governance.Contracts.SchemaContractDefinition("c", excludedClasses: [Autheris.Domain.Security.ProtectionClass.Secret]);
        var including = new Autheris.Application.Governance.Contracts.SchemaContractDefinition("c", includedClasses: [Autheris.Domain.Security.ProtectionClass.Internal]);

        CatalogVisibility.FilterByContract([tagged], excluding).Count.ShouldBe(CatalogVisibility.FilterByContract([plain], excluding).Count);
        CatalogVisibility.FilterByContract([tagged], excluding).Count.ShouldBe(1);
        CatalogVisibility.FilterByContract([tagged], including).Count.ShouldBe(CatalogVisibility.FilterByContract([plain], including).Count);
        CatalogVisibility.FilterByContract([tagged], including).Count.ShouldBe(0);
        Autheris.Application.Governance.Grants.GrantClassifier.ContainsSensitiveData(tagged)
            .ShouldBe(Autheris.Application.Governance.Grants.GrantClassifier.ContainsSensitiveData(plain));
        Autheris.Application.Governance.Grants.GrantClassifier.ContainsSensitiveData(tagged).ShouldBeFalse();
    }
}

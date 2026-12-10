namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1803: a catalog search verifies and ranks its candidates on a compact per-caller search view instead of a projected
/// <see cref="DiscoveryObject"/> per candidate. Every verification answer must equal the one the projected search view gives
/// (<see cref="DiscoveryAccessMapper.MapSearchView"/>), for every decision shape.
/// </summary>
public sealed class DiscoverySearchViewTests
{
    private static readonly TenantId Tenant = new("tenant-a");

    private static readonly string[] Queries =
    [
        "orders", "order", "email", "mailbox", "note", "remarks", "blocked", "secret", "geheimprojekt", "bonusplan", "Bestellungen",
        "beschreibung", "titel", "finance", "erp", "steward", "code", "kennziffer", "zz_nothing", "id", "varchar", "orders email", "long",
        "auftraege", "hidden_col", "versteckt"
    ];

    public enum Shape
    {
        Unconstrained,
        DenyOneColumn,
        MaskWithWithheldText,
        RestrictedScopeHidesMaskedText,
        RowDependentColumn,
        Denied,
        DiscoveryHiddenColumn,
        DuplicateNameDenied,
        NoColumnsDenied
    }

    public static TheoryData<Shape, string?, bool> Cases()
    {
        var data = new TheoryData<Shape, string?, bool>();
        foreach (var shape in Enum.GetValues<Shape>())
        {
            data.Add(shape, null, false);
            data.Add(shape, "de", false);
            data.Add(shape, null, true);
        }

        return data;
    }

    [Theory]
    [Trait("Category", "Security")]
    [MemberData(nameof(Cases))]
    public void Compact_search_view_answers_every_verification_like_the_projected_search_view(Shape shape, string? language, bool hideMaskedText)
    {
        var (table, decision) = Build(shape);
        var projected = DiscoveryAccessMapper.MapSearchView(table, decision, language, Tenant.Value, hideMaskedText);
        var view = DiscoverySearchView.Create(table, decision, language, hideMaskedText, Tenant, procedureRegistry: null);
        var fromProjected = DiscoverySearchView.FromProjected(table, projected);

        foreach (var candidate in new[] { view, fromProjected })
        {
            DiscoveryVisibleTextMatcher.IsRestricted(table, candidate).ShouldBe(DiscoveryVisibleTextMatcher.IsRestricted(table, projected), shape.ToString());
            foreach (var q in Queries)
            {
                var because = $"{shape} q={q}";
                DiscoveryVisibleTextMatcher.ContainsQuery(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.ContainsQuery(table, projected, q), because);
                DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, projected, q), because);
                DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, projected, q), because);
                DiscoveryVisibleTextMatcher.MatchesAnyTerm(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.MatchesAnyTerm(table, projected, q), because);
                DiscoveryVisibleTextMatcher.MatchesAnyDirectTerm(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.MatchesAnyDirectTerm(table, projected, q), because);
                DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, projected, q), because);
                DiscoveryVisibleTextMatcher.DirectVisibleTermMatchCount(table, candidate, q).ShouldBe(DiscoveryVisibleTextMatcher.DirectVisibleTermMatchCount(table, projected, q), because);
            }
        }
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(Shape.DenyOneColumn, "geheimprojekt")]
    [InlineData(Shape.DenyOneColumn, "secret")]
    [InlineData(Shape.MaskWithWithheldText, "mailbox")]
    [InlineData(Shape.Denied, "remarks")]
    [InlineData(Shape.DiscoveryHiddenColumn, "versteckt")]
    public void Compact_search_view_never_matches_a_text_withheld_from_the_caller(Shape shape, string q)
    {
        var (table, decision) = Build(shape);

        var view = DiscoverySearchView.Create(table, decision, language: null, hideMaskedTextForRestrictedScopes: false, Tenant, procedureRegistry: null);

        view.IsRestricted.ShouldBeTrue();
        DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, view, q).ShouldBeFalse();
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, view, q).ShouldBe(0);
    }

    [Fact]
    public void A_table_with_nothing_hidden_from_the_caller_gets_a_view_without_per_column_state()
    {
        var (table, decision) = Build(Shape.Unconstrained);
        _ = DiscoverySearchView.Create(table, decision, language: null, hideMaskedTextForRestrictedScopes: false, Tenant, procedureRegistry: null);

        var before = GC.GetAllocatedBytesForCurrentThread();
        var view = DiscoverySearchView.Create(table, decision, language: null, hideMaskedTextForRestrictedScopes: false, Tenant, procedureRegistry: null);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        view.IsRestricted.ShouldBeFalse();
        allocated.ShouldBeLessThanOrEqualTo(64);
    }

    private static (TableMetadata Table, TableAccessDecision Decision) Build(Shape shape)
    {
        var texts = new LocalizedTexts(new Dictionary<string, LocalizedTextEntry> { ["de"] = new("Bestellungen", "Alle Auftraege", "Lange Auftraege") });
        TableColumn Column(string name, string description, bool discoveryHidden = false) => new()
        {
            ColumnName = name,
            DataType = "varchar",
            DiscoveryHidden = discoveryHidden,
            DisplayName = $"{name} title",
            Description = description,
            LongDescription = $"{name} long",
            Texts = new LocalizedTexts(new Dictionary<string, LocalizedTextEntry> { ["de"] = new($"{name} titel", $"{name} beschreibung") })
        };

        List<TableColumn> columns = shape switch
        {
            Shape.NoColumnsDenied => [],
            Shape.DuplicateNameDenied => [Column("id", "Row key"), Column("Code", "Interne kennziffer geheimprojekt"), Column("code", "Public code")],
            _ =>
            [
                Column("id", "Row key"),
                Column("email", "Contact mailbox"),
                Column("note", "Free remarks"),
                Column("secret_bonus", "Vertraulicher bonusplan geheimprojekt"),
                Column("hidden_col", "Versteckt", discoveryHidden: true)
            ]
        };
        if (shape is not Shape.DiscoveryHiddenColumn and not Shape.NoColumnsDenied and not Shape.DuplicateNameDenied)
        {
            columns.RemoveAt(columns.Count - 1);
        }

        var id = new TableIdentifier("sales", "dbo", "orders");
        var table = new TableMetadata
        {
            Identifier = id,
            OwnerTenantId = Tenant.Value,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                DisplayName = "Orders",
                Description = "All orders",
                Texts = texts,
                SourceDescription = "erp order table",
                SourceMeta = new Dictionary<string, string> { ["steward"] = "Finance steward" },
                IsActive = true
            },
            CatalogTags = ["finance"],
            Columns = columns
        };

        var levels = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
        foreach (var column in columns)
        {
            levels[column.ColumnName] = ColumnAccessLevel.Clear;
        }

        TableAccessDecision decision = shape switch
        {
            Shape.Unconstrained or Shape.DiscoveryHiddenColumn => TableAccessDecision.Allowed(id, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true),
            Shape.Denied or Shape.NoColumnsDenied => TableAccessDecision.Denied(id, "no grant"),
            Shape.DenyOneColumn => TableAccessDecision.Allowed(id, With(levels, ("secret_bonus", ColumnAccessLevel.Deny))),
            Shape.MaskWithWithheldText => TableAccessDecision.Allowed(id, With(levels, ("email", ColumnAccessLevel.Mask))) with
            {
                HiddenCatalogTextColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "email" }
            },
            Shape.RestrictedScopeHidesMaskedText => TableAccessDecision.Allowed(id, With(levels, ("note", ColumnAccessLevel.Mask))) with
            {
                ScopeClearance = new RestrictedScopeClearance(new HashSet<string>(StringComparer.Ordinal) { "restricted" }, new HashSet<string>(StringComparer.OrdinalIgnoreCase))
            },
            Shape.RowDependentColumn => TableAccessDecision.Allowed(id, levels) with
            {
                RowDependentColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "note" }
            },
            Shape.DuplicateNameDenied => TableAccessDecision.Allowed(
                id,
                new Dictionary<string, ColumnAccessLevel>(StringComparer.Ordinal) { ["id"] = ColumnAccessLevel.Clear, ["Code"] = ColumnAccessLevel.Deny, ["code"] = ColumnAccessLevel.Clear }),
            _ => throw new ArgumentOutOfRangeException(nameof(shape))
        };

        return (table, decision);
    }

    private static Dictionary<string, ColumnAccessLevel> With(Dictionary<string, ColumnAccessLevel> levels, (string Column, ColumnAccessLevel Level) change) =>
        new(levels, StringComparer.OrdinalIgnoreCase) { [change.Column] = change.Level };
}

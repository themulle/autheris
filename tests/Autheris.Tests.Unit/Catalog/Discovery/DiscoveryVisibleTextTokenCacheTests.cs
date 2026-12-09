namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1795: the per-field token cache of the caller-visible text verification. Tokens are cached per text, never per caller, so a
/// text one caller may read must never make a table match for a caller that may not read it.
/// </summary>
public sealed class DiscoveryVisibleTextTokenCacheTests
{
    private const string Tenant = "tenant-a";

    [Fact]
    [Trait("Category", "Security")]
    public void Denied_column_text_does_not_match_after_a_full_access_caller_warmed_the_token_cache()
    {
        var table = BuildTable(out var full, out var restricted);

        // A caller with full access reads the column text first: its tokens are now cached.
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, full, "bonusplan").ShouldBe(1);
        DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, full, "bonusplan").ShouldBeTrue();

        // The restricted caller (column denied) never matches through it.
        DiscoveryVisibleTextMatcher.IsRestricted(table, restricted).ShouldBeTrue();
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, restricted, "bonusplan").ShouldBe(0);
        DiscoveryVisibleTextMatcher.DirectVisibleTermMatchCount(table, restricted, "bonusplan").ShouldBe(0);
        DiscoveryVisibleTextMatcher.MatchesAnyTerm(table, restricted, "bonusplan").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, restricted, "bonusplan").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, restricted, "bonusplan").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, restricted, "secret_bonus").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Masked_column_text_withheld_from_the_caller_does_not_match_after_a_full_access_caller_warmed_the_token_cache()
    {
        var table = BuildTable(out var full, out var restricted);

        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, full, "privatanschrift").ShouldBe(1);

        // The masked column stays visible by name, but its withheld text never counts.
        restricted.HiddenTextColumns.ShouldContain("email");
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, restricted, "privatanschrift").ShouldBe(0);
        DiscoveryVisibleTextMatcher.MatchesVisibleSearch(table, restricted, "privatanschrift").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.MatchesDirectVisibleSearch(table, restricted, "privatanschrift").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, restricted, "email").ShouldBe(1);

        // A query mixing visible and withheld terms only scores the visible one.
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, full, "auftragsnummer privatanschrift bonusplan").ShouldBe(3);
        DiscoveryVisibleTextMatcher.VisibleTermMatchCount(table, restricted, "auftragsnummer privatanschrift bonusplan").ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Discovery_hidden_column_text_does_not_match_even_when_another_table_shows_the_same_text()
    {
        const string sharedText = "Verborgener Vermerk zur Kreditlinie";
        var visible = DiscoveryTestBuilder.MakeTable("sales", "open_table", columns: [("id", false, false), ("note", false, false)]);
        visible = visible with { Columns = [visible.Columns[0], new TableColumn { ColumnName = "note", DataType = "varchar", Description = sharedText }] };
        var hidden = DiscoveryTestBuilder.MakeTable("sales", "closed_table", columns: [("id", false, false), ("note", false, true)]);
        hidden = hidden with { Columns = [hidden.Columns[0], new TableColumn { ColumnName = "note", DataType = "varchar", Description = sharedText, DiscoveryHidden = true }] };

        DiscoveryVisibleTextMatcher.NonHiddenTermMatchCount(visible, "kreditlinie").ShouldBe(1);
        DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(visible, "kreditlinie").ShouldBeTrue();

        DiscoveryVisibleTextMatcher.NonHiddenTermMatchCount(hidden, "kreditlinie").ShouldBe(0);
        DiscoveryVisibleTextMatcher.DirectNonHiddenTermMatchCount(hidden, "kreditlinie").ShouldBe(0);
        DiscoveryVisibleTextMatcher.MatchesNonHiddenTextTerms(hidden, "kreditlinie").ShouldBeFalse();
        DiscoveryVisibleTextMatcher.MatchesDirectNonHiddenTextTerms(hidden, "kreditlinie").ShouldBeFalse();
    }

    [Theory]
    [InlineData("Kunde_Auftrag position", "Lieferbedingung des Auftrags 17", "CustomerOrderID", "fct_rev_inv", "Grüße aus Köln", "café", "a b c")]
    [InlineData("_lead_", "trail_", "x__y--z..w//v", "ABCDef ghiJKL", "der die das", "", "  ")]
    public void Per_field_tokens_union_equals_the_tokens_of_the_joined_text(params string[] fields)
    {
        var joined = SmartSchemaTokenizer.Tokenize(string.Join(' ', fields), expandAbbreviations: true).ToHashSet(StringComparer.Ordinal);
        var union = fields.SelectMany(static f => SmartSchemaTokenizer.Tokenize(f, expandAbbreviations: true)).ToHashSet(StringComparer.Ordinal);

        union.ShouldBe(joined, ignoreOrder: true);
        foreach (var field in fields)
        {
            var cached = DiscoveryFieldTokenCache.TokensOf(field);
            var expected = SmartSchemaTokenizer.Tokenize(field, expandAbbreviations: true);
            (cached.Length == 0 ? [] : cached.Split(DiscoveryFieldTokenCache.TokenSeparator)).ShouldBe(expected, ignoreOrder: true);
        }
    }

    [Theory]
    [InlineData("kunde\0auftrag\0position", "auf", true)]
    [InlineData("kunde\0auftrag\0position", "auftragsposition", true)]
    [InlineData("kunde\0auf\0pos", "auftrag", false)]
    [InlineData("kunde\0auftrag", "deauf", false)]
    [InlineData("", "kunde", false)]
    [InlineData("kunde", "kundennummer", true)]
    public void Any_token_matches_applies_the_contains_rule_per_token(string tokens, string term, bool expected) =>
        DiscoveryFieldTokenCache.AnyTokenMatches(tokens, term, minContainedTokenLength: 4).ShouldBe(expected);

    private static TableMetadata BuildTable(out DiscoveryObject full, out DiscoveryObject restricted)
    {
        var table = DiscoveryTestBuilder.MakeTable("sales", $"orders_{Guid.NewGuid():N}", columns: [("id", false, false), ("email", false, false), ("secret_bonus", false, false)]);
        table = table with
        {
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int", Description = "Auftragsnummer" },
                new TableColumn { ColumnName = "email", DataType = "varchar", Description = "Privatanschrift des Kunden" },
                new TableColumn { ColumnName = "secret_bonus", DataType = "decimal", Description = "Vertraulicher Bonusplan" }
            ]
        };

        var fullDecision = TableAccessDecision.Allowed(
            table.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["*"] = ColumnAccessLevel.Clear }, hasUnconstrainedColumnAllow: true);
        var restrictedDecision = TableAccessDecision.Allowed(
            table.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["email"] = ColumnAccessLevel.Mask,
                ["secret_bonus"] = ColumnAccessLevel.Deny
            }) with
        {
            HiddenCatalogTextColumns = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "email" }
        };

        full = DiscoveryAccessMapper.MapSearchView(table, fullDecision, language: null, Tenant, hideMaskedTextForRestrictedScopes: false);
        restricted = DiscoveryAccessMapper.MapSearchView(table, restrictedDecision, language: null, Tenant, hideMaskedTextForRestrictedScopes: false);
        return table;
    }
}

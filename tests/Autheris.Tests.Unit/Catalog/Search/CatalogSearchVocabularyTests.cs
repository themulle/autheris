namespace Autheris.Tests.Unit.Catalog.Search;

using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1901: synonyms and stop words come from a <see cref="CatalogSearchVocabulary"/> (default = the former built-in values), and
/// optional German word forms add stems at index and query time and let partial matches at known word parts count as compound parts.
/// </summary>
public sealed class CatalogSearchVocabularyTests
{
    private static readonly CatalogSearchVocabulary WordForms = new(germanWordForms: true);

    [Theory]
    [InlineData("auftrage", "auftrag")]
    [InlineData("auftrags", "auftrag")]
    [InlineData("auftrages", "auftrag")]
    [InlineData("auftrag", "auftrag")]
    [InlineData("rechnungen", "rechnung")]
    [InlineData("fahrten", "fahrt")]
    [InlineData("offenem", "off")]
    [InlineData("offen", "off")]
    [InlineData("kunden", "kund")]
    [InlineData("kunde", "kund")]
    [InlineData("orders", "order")]
    [InlineData("kna1", "kna1")]
    [InlineData("aufträge", "aufträge")]
    [InlineData("des", "des")]
    public void Stem_StripsGermanEndings(string token, string expected)
    {
        GermanWordForms.Stem(token).ShouldBe(expected);
    }

    [Fact]
    public void Default_KeepsTheFormerSynonymsAndStopWords()
    {
        SmartSchemaTokenizer.Tokenize("kna1 der Kunde").ShouldBe(["kna1", "customer", "kunde", "debitor", "stammdaten"]);
        SmartSchemaTokenizer.Tokenize("Aufträge").ShouldBe(["aufträge", "auftraege", "auftrage"]);
        SmartSchemaTokenizer.Tokenize("Gibt es offene Aufträge je Region?", expandAbbreviations: false, CatalogSearchVocabulary.Default)
            .ShouldBe(SmartSchemaTokenizer.Tokenize("Gibt es offene Aufträge je Region?", expandAbbreviations: false));
        CatalogSearchVocabulary.Default.GermanWordForms.ShouldBeFalse();
    }

    [Fact]
    public void ConfiguredSynonymsAndStopWords_ReplaceTheDefaults()
    {
        var vocabulary = new CatalogSearchVocabulary(
            new Dictionary<string, string[]> { ["SO"] = ["sales", "order"], [" "] = ["ignored"] },
            ["gibt", "es", "je"]);

        SmartSchemaTokenizer.Tokenize("so", vocabulary: vocabulary).ShouldBe(["so", "sales", "order"]);
        SmartSchemaTokenizer.Tokenize("kna1", vocabulary: vocabulary).ShouldBe(["kna1"]);
        SmartSchemaTokenizer.Tokenize("Gibt es offene Aufträge je Region", expandAbbreviations: false, vocabulary)
            .ShouldBe(["offene", "aufträge", "auftraege", "auftrage", "region"]);
        SmartSchemaTokenizer.Tokenize("der Auftrag", vocabulary: vocabulary).ShouldBe(["der", "auftrag"]);
    }

    [Fact]
    public void ConfiguredVocabulary_IsBounded()
    {
        var huge = Enumerable.Range(0, 5000).ToDictionary(i => "k" + i, i => Enumerable.Range(0, 100).Select(j => "v" + j).ToArray());
        var vocabulary = new CatalogSearchVocabulary(huge, Enumerable.Range(0, 5000).Select(i => "s" + i).Append(new string('x', 500)));

        vocabulary.Synonyms.Count.ShouldBe(CatalogSearchVocabulary.MaxSynonymEntries);
        vocabulary.Synonyms.Values.ShouldAllBe(v => v.Length <= CatalogSearchVocabulary.MaxSynonymsPerEntry);
        vocabulary.StopWords.Count.ShouldBe(CatalogSearchVocabulary.MaxStopWords);
    }

    [Fact]
    public void WordForms_AddStemsOnlyWhenOn()
    {
        SmartSchemaTokenizer.Tokenize("Aufträge", vocabulary: WordForms).ShouldBe(["aufträge", "auftraege", "auftrage", "auftraeg", "auftrag"]);
        SmartSchemaTokenizer.Tokenize("VerkaufsAuftragsKopf", vocabulary: WordForms).ShouldContain("auftrag");
        SmartSchemaTokenizer.Tokenize("VerkaufsAuftragsKopf").ShouldNotContain("auftrag");
    }

    private static readonly TableIdentifier Repairs = new("fleet", "service", "repair_jobs");
    private static readonly TableIdentifier Header = new("sales", "erp", "verkaufs_auftrags_kopf");
    private static readonly TableIdentifier Compound = new("sales", "erp", "t_0184");
    private static readonly TableIdentifier Other = new("sales", "erp", "t_0999");

    private static Bm25SearchIndex Index(CatalogSearchVocabulary? vocabulary, params Bm25Document[] docs) =>
        new(docs, vocabulary: vocabulary);

    [Fact]
    public void WordForms_On_InflectedFormFindsTheBaseForm()
    {
        var docs = new[]
        {
            new Bm25Document(Repairs, TechnicalName: "fleet service repair_jobs", DisplayName: "Reparatur-Auftrag"),
            new Bm25Document(Other, TechnicalName: "sales erp t_0999", ShortDescription: "Kundenstamm")
        };

        Index(null, docs).Search("Aufträge").ShouldBeEmpty();
        Index(WordForms, docs).Search("Aufträge").ShouldHaveSingleItem().TableId.ShouldBe(Repairs);
        Index(WordForms, docs).Search("Rechnungen").ShouldBeEmpty();
    }

    [Fact]
    public void WordForms_On_BaseFormFindsCamelCaseCompoundAsWholeWord()
    {
        var docs = new[]
        {
            new Bm25Document(Header, TechnicalName: "sales erp VerkaufsAuftragsKopf"),
            new Bm25Document(Other, TechnicalName: "sales erp t_0999", ShortDescription: "Lieferscheine")
        };

        var off = Index(null, docs).Search("Auftrag");
        var on = Index(WordForms, docs).Search("Auftrag");

        on.ShouldHaveSingleItem().TableId.ShouldBe(Header);
        on[0].Score.ShouldBeGreaterThan(off.ShouldHaveSingleItem().Score);
    }

    [Fact]
    public void WordForms_On_PartAtKnownWordsCountsAsCompoundPart()
    {
        // "verkaufsauftragskopf" is one token; "verkauf" and "kopf" are words of the corpus, so "auftrag" is a compound part of it.
        var docs = new[]
        {
            new Bm25Document(Compound, TechnicalName: "sales erp t_0184", ShortDescription: "Verkaufsauftragskopf"),
            new Bm25Document(Other, TechnicalName: "sales erp t_0999", ShortDescription: "Verkauf Kopf Liste")
        };

        var off = Index(null, docs).Search("Auftrag").ShouldHaveSingleItem();
        var on = Index(WordForms, docs).Search("Auftrag").ShouldHaveSingleItem();

        on.TableId.ShouldBe(Compound);
        // Twice the partial weight; the stems added with word forms change the field lengths slightly.
        (on.Score / off.Score).ShouldBeInRange(1.9, 2.2);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CompoundPart_KnownOnlyInInvisibleTable_DoesNotRaiseScore()
    {
        var docs = new[]
        {
            new Bm25Document(Compound, TechnicalName: "sales erp t_0184", ShortDescription: "Verkaufsauftragskopf"),
            new Bm25Document(Other, TechnicalName: "sales erp t_0999", ShortDescription: "Verkauf Kopf Liste"),
            new Bm25Document(Repairs, TechnicalName: "fleet service repair_jobs", ShortDescription: "Werkstatt")
        };
        var index = Index(WordForms, docs);

        // Without the table that holds "verkauf" and "kopf", the compound part is not known: the same weak partial match as with word
        // forms off, computed over the visible documents only.
        bool WithoutOther(TableIdentifier id) => id != Other;
        var hidden = index.Search("Auftrag", isAllowed: WithoutOther).ShouldHaveSingleItem();
        var baseline = Index(WordForms, docs[0], docs[2]).Search("Auftrag").ShouldHaveSingleItem();
        hidden.Score.ShouldBe(baseline.Score, tolerance: 1e-9);

        // A word known only from a column field of a column-restricted table does not count either.
        var columnOnly = new[]
        {
            new Bm25Document(Compound, TechnicalName: "sales erp t_0184", ShortDescription: "Verkaufsauftragskopf"),
            new Bm25Document(Other, TechnicalName: "sales erp t_0999", ShortDescription: "Liste", ColumnNames: "verkauf kopf")
        };
        var restricted = Index(WordForms, columnOnly).Search("Auftrag", isColumnRestricted: id => id == Other).ShouldHaveSingleItem();
        var unrestricted = Index(WordForms, columnOnly).Search("Auftrag").ShouldHaveSingleItem();
        restricted.Score.ShouldBeLessThan(unrestricted.Score);
    }

    [Fact]
    public void WordForms_Off_ScoresAreUnchanged()
    {
        var docs = new[]
        {
            new Bm25Document(Compound, TechnicalName: "sales erp t_0184", ShortDescription: "Verkaufsauftragskopf Aufträge"),
            new Bm25Document(Other, TechnicalName: "sales erp t_0999", ShortDescription: "Verkauf Kopf Liste Auftrag")
        };

        var implicitDefault = new Bm25SearchIndex(docs).Search("Auftrag Aufträge Kopf");
        var explicitDefault = Index(CatalogSearchVocabulary.Default, docs).Search("Auftrag Aufträge Kopf");

        explicitDefault.Select(h => (h.TableId, h.Score)).ShouldBe(implicitDefault.Select(h => (h.TableId, h.Score)));
    }

    [Fact]
    public void FromOptions_UnsetIsTheDefault_ConfiguredValuesApply()
    {
        CatalogSearchVocabulary.From(new CatalogSearchOptions()).ShouldBeSameAs(CatalogSearchVocabulary.Default);

        var configured = CatalogSearchVocabulary.From(new CatalogSearchOptions
        {
            Synonyms = new() { ["so"] = ["sales", "order"] },
            StopWords = ["gibt"],
            GermanWordForms = true
        });

        configured.GermanWordForms.ShouldBeTrue();
        configured.Synonyms.Keys.ShouldBe(["so"]);
        configured.StopWords.ShouldBe(["gibt"]);
    }

    [Fact]
    public void Validator_RejectsOversizedVocabulary()
    {
        var validator = new CatalogSearchOptionsValidator();

        validator.Validate(null, new CatalogSearchOptions { StopWords = ["gibt"], GermanWordForms = true }).Succeeded.ShouldBeTrue();
        validator.Validate(null, new CatalogSearchOptions
        {
            StopWords = Enumerable.Range(0, CatalogSearchVocabulary.MaxStopWords + 1).Select(i => "w" + i).ToList()
        }).Failed.ShouldBeTrue();
        validator.Validate(null, new CatalogSearchOptions
        {
            Synonyms = new() { ["x"] = Enumerable.Range(0, CatalogSearchVocabulary.MaxSynonymsPerEntry + 1).Select(i => "w" + i).ToArray() }
        }).Failed.ShouldBeTrue();
    }
}

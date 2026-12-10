namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Text;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Search;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1802: the search index on the owner-shaped catalog (5,500 tables x 40 columns, every table with its own description and
/// 85 % described columns) retained about 177 MiB, and a broad keyword query allocated 42-70 MiB inside the search engine. Measured
/// process-wide in the allocation collection, which runs alone.
/// </summary>
[Collection(CatalogSearchAllocationCollection.Name)]
public sealed class CatalogSearchEngineMemoryBudgetTests
{
    private const int Tables = 5500;
    private const int Columns = 40;

    // Measured before #1802: 42-70 MiB per broad query (thousands of hits) and 177 MiB retained by the index; after: 3-6 MiB and 19 MiB.
    private const long MaxBytesPerBroadQuery = 32L * 1024 * 1024;
    private const long MaxRetainedIndexBytes = 48L * 1024 * 1024;

    private static readonly Lazy<Task<(CatalogSearchEngine Engine, List<TableMetadata> Tables, long RetainedIndexBytes)>> Shape =
        new(BuildOwnerShapeAsync);

    [Theory]
    [InlineData("artikel", false)]
    [InlineData("artikel kennzahl", false)]
    [InlineData("rabatt", false)]
    [InlineData("artikel", true)]
    [InlineData("artikel kennzahl", true)]
    public async Task A_broad_keyword_query_on_the_owner_shaped_catalog_allocates_less_than_32_MiB(string q, bool partiallyVisible)
    {
        var (engine, tables, _) = await Shape.Value;
        var query = new CatalogSearchQuery(QueryText: q, DomainFilter: null, Limit: tables.Count, Mode: CatalogSearchMode.KeywordBm25, Language: null);
        Func<TableIdentifier, bool> visible = partiallyVisible ? static id => id.TableName.Length % 2 == 0 : static _ => true;
        Func<TableIdentifier, bool>? restricted = partiallyVisible ? static id => id.TableName.EndsWith('3') : null;
        (await engine.SearchAsync(query, visible, restricted)).Count.ShouldBeGreaterThan(1000);

        var before = GC.GetTotalAllocatedBytes(precise: true);
        var hits = await engine.SearchAsync(query, visible, restricted);
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        hits.Count.ShouldBeGreaterThan(1000);
        allocated.ShouldBeLessThan(MaxBytesPerBroadQuery, $"q={q} partiallyVisible={partiallyVisible} hits={hits.Count} allocated {allocated / 1048576.0:F1} MiB");
    }

    [Fact]
    public async Task The_search_index_of_the_owner_shaped_catalog_retains_a_bounded_amount()
    {
        var (_, _, retained) = await Shape.Value;

        retained.ShouldBeLessThan(MaxRetainedIndexBytes, $"retained {retained / 1048576.0:F1} MiB");
    }

    private static async Task<(CatalogSearchEngine Engine, List<TableMetadata> Tables, long RetainedIndexBytes)> BuildOwnerShapeAsync()
    {
        var tables = BuildOwnerShapedCatalog();
        var engine = new CatalogSearchEngine(
            new CatalogSearchScale4500Tests.NoopEmbeddingGenerator(),
            Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None }),
            NullLogger<CatalogSearchEngine>.Instance,
            new FakeTimeProvider(new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero)));

        var before = HeapAfterFullCollection();
        await engine.RebuildIndexAsync(tables);
        var retained = HeapAfterFullCollection() - before;
        return (engine, tables, retained);
    }

    private static long HeapAfterFullCollection()
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        return GC.GetTotalMemory(forceFullCollection: true);
    }

    private static List<TableMetadata> BuildOwnerShapedCatalog()
    {
        var rng = new Random(1802);
        var words = OwnerVocabulary();
        string Sentence(int minChars, int maxChars)
        {
            var target = rng.Next(minChars, maxChars + 1);
            var sb = new StringBuilder(maxChars + 16);
            while (sb.Length < target)
            {
                // Zipf-like: frequent words appear far more often, like real descriptions.
                sb.Append(words[(int)(words.Length * Math.Pow(rng.NextDouble(), 2.2))]).Append(' ');
            }

            return sb.ToString().TrimEnd();
        }

        var tables = new List<TableMetadata>(Tables);
        for (var i = 0; i < Tables; i++)
        {
            var columns = new List<TableColumn>(Columns);
            for (var c = 0; c < Columns; c++)
            {
                columns.Add(new TableColumn
                {
                    Id = Guid.NewGuid(),
                    ColumnName = $"{words[rng.Next(words.Length)]}_{words[rng.Next(words.Length)]}_{c:D2}",
                    DataType = c % 3 == 0 ? "int" : "nvarchar",
                    Description = rng.NextDouble() < 0.85 ? Sentence(40, 160) : null,
                });
            }

            var id = new TableIdentifier($"src_{i % 10}", "dbo", $"{words[rng.Next(words.Length)]}_{words[rng.Next(words.Length)]}_{i:D4}");
            tables.Add(new TableMetadata
            {
                Identifier = id,
                OwnerTenantId = "tenant-a",
                Table = new Table
                {
                    Id = Guid.NewGuid(),
                    SourceName = id.Domain,
                    SchemaName = id.Schema,
                    TableName = id.TableName,
                    DisplayName = id.TableName,
                    Description = Sentence(200, 600),
                    DataSourceType = DataSourceType.Sql,
                    IsActive = true,
                },
                Columns = columns,
            });
        }

        return tables;
    }

    private static string[] OwnerVocabulary()
    {
        var words = new List<string>(
            ("kunde auftrag rechnung artikel lager bestand lieferant bestellung position preis menge datum status konto buchung kostenstelle "
            + "werk material charge serie vertrag zahlung mahnung gutschrift steuer waehrung betrag rabatt einheit gewicht volumen versand route "
            + "fahrzeug mitarbeiter abteilung projekt aufgabe termin kalender region land stadt adresse telefon email kanal kampagne segment umsatz "
            + "marge kosten budget plan prognose ist soll abweichung quote ziel kennzahl tabelle feld schluessel referenz quelle modell schicht "
            + "staging mart fakt dimension historie snapshot version gueltig von bis erstellt geaendert geloescht flag kennzeichen typ art gruppe "
            + "klasse kategorie customer order invoice item stock supplier purchase price quantity date account ledger cost center plant batch "
            + "contract payment tax currency amount discount unit weight shipping vehicle employee department project task country city address "
            + "phone channel campaign revenue margin forecast actual target metric table field key reference source model fact history valid "
            + "created updated deleted type group class category").Split(' '));
        for (var k = 0; k < 600; k++)
        {
            words.Add($"begriff{k}");
        }

        return [.. words];
    }
}

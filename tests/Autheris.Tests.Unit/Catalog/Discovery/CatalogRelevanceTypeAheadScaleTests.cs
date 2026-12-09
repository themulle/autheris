namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.Policy.Pdp;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using Xunit.Abstractions;

/// <summary>
/// Type-ahead over one schema with about 4,000 tables (issue #1708): a word that matches many table descriptions must not project every
/// match for the caller before the page is cut. Issue #1719: neither may a match found only in column text, a caller who holds a grant on
/// few of the matches, or the fallback while the index is not ready; those need only the Discover decision per match. The full
/// projection count is the deterministic guard; the measured time is logged.
/// </summary>
public sealed class CatalogRelevanceTypeAheadScaleTests(ITestOutputHelper output)
{
    private static readonly TenantId Tenant = new("tenant-a");
    private const string UserSid = "S-1-5-21-1708-1001";
    private const string GroupSid = "S-1-5-21-1708-2001";
    private const int TableCount = 4040;
    private const int NamePrefixCount = 5;
    private const int FirstNumberedTable = 7;

    private static readonly TableIdentifier HiddenId = new("sql_erp", "dbo", "auftrag_hidden");
    private static readonly TableIdentifier ForeignId = new("sql_erp", "dbo", "auftrag_foreign");

    [Fact]
    public async Task Relevance_search_for_a_word_in_2000_descriptions_projects_only_about_one_page_on_the_first_call()
    {
        var harness = await Harness.CreateAsync();

        var sw = Stopwatch.StartNew();
        var result = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "Auftrag", Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine($"first call: {sw.ElapsedMilliseconds} ms, projected objects: {harness.Pdp.ProjectedObjects}");

        result.IsSuccess.ShouldBeTrue();
        result.Value!.Items.Count.ShouldBe(20);
        result.Value.TotalCount.ShouldBe(ExpectedVisibleMatchCount());
        harness.Pdp.ProjectedObjects.ShouldBeLessThanOrEqualTo(100, "only the ranked prefix up to the page may be projected, not every match");

        // The same first call on fresh caches once the code is warm, then repeated.
        var cold = await Harness.CreateAsync();
        sw.Restart();
        var coldResult = await cold.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "Auftrag", Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine($"first call (warm code): {sw.ElapsedMilliseconds} ms, projected objects: {cold.Pdp.ProjectedObjects}");
        coldResult.Value!.Items.Select(static i => i.ObjectId).ShouldBe(result.Value.Items.Select(static i => i.ObjectId));
        sw.Restart();
        await cold.Reader.ListObjectsAsync(Caller(), Tenant, new ExternalCatalogListQuery(Q: "Auftrag", Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine($"repeated call: {sw.ElapsedMilliseconds} ms");

        var short2 = await Harness.CreateAsync();
        sw.Restart();
        var two = await short2.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "au", Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine($"2-character q first call: {sw.ElapsedMilliseconds} ms, projected objects: {short2.Pdp.ProjectedObjects}");
        two.IsSuccess.ShouldBeTrue();
        two.Value!.Items.Take(NamePrefixCount).Select(static i => i.Name).ShouldBe(Enumerable.Range(0, NamePrefixCount).Select(static i => $"auftrag_kopf_{i}"));
        short2.Pdp.ProjectedObjects.ShouldBeLessThanOrEqualTo(100);
    }

    [Fact]
    public async Task Name_prefix_matches_rank_before_description_matches_and_description_matches_still_come_back()
    {
        var harness = await Harness.CreateAsync();

        var result = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 20));

        result.IsSuccess.ShouldBeTrue();
        var names = result.Value!.Items.Select(static i => i.Name).ToList();
        names.Take(NamePrefixCount).ShouldBe(Enumerable.Range(0, NamePrefixCount).Select(static i => $"auftrag_kopf_{i}"));
        names.Skip(NamePrefixCount).ShouldAllBe(n => n.StartsWith('t'));

        // Counter-case: without a name match the description matches are returned.
        var descriptionOnly = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "position", Sort: "relevance", PageSize: 20));
        descriptionOnly.IsSuccess.ShouldBeTrue();
        descriptionOnly.Value!.Items.Count.ShouldBe(20);
        descriptionOnly.Value.TotalCount.ShouldBe(ExpectedVisibleMatchCount() - NamePrefixCount);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Relevance_paging_returns_every_visible_match_once_and_never_an_invisible_table()
    {
        var harness = await Harness.CreateAsync();
        var all = new List<ExternalCatalogObjectDto>();
        string? cursor = null;
        int? firstTotal = null;
        do
        {
            var page = await harness.Reader.ListObjectsAsync(
                Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 50, Cursor: cursor));
            page.IsSuccess.ShouldBeTrue();
            firstTotal ??= page.Value!.TotalCount;
            page.Value!.TotalCount.ShouldBe(firstTotal.Value);
            all.AddRange(page.Value.Items);
            cursor = page.Value.NextCursor;
        }
        while (cursor is not null);

        firstTotal.ShouldBe(ExpectedVisibleMatchCount());
        all.Count.ShouldBe(firstTotal.Value);
        all.Select(static i => i.ObjectId).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(all.Count);
        all.ShouldNotContain(i => i.ObjectId == HiddenId.ToString() || i.ObjectId == ForeignId.ToString());

        // Ranking: name prefixes, then every granted (unrestricted) match before every ungranted (restricted) one.
        var rest = all.Skip(NamePrefixCount).ToList();
        var firstUngranted = rest.FindIndex(static i => i.CallerState!.Access != "granted");
        firstUngranted.ShouldBeGreaterThan(0);
        rest.Skip(firstUngranted).ShouldAllBe(static i => i.CallerState!.Access != "granted");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Invisible_table_with_an_exact_name_match_is_never_returned_or_counted_but_its_owner_gets_it()
    {
        var harness = await Harness.CreateAsync();
        var clean = await Harness.CreateAsync(includeInvisible: false);

        foreach (var invisible in new[] { HiddenId, ForeignId })
        {
            var query = new ExternalCatalogListQuery(Q: invisible.TableName, Sort: "relevance", PageSize: 20);
            var result = await harness.Reader.ListObjectsAsync(Caller(), Tenant, query);
            var baseline = await clean.Reader.ListObjectsAsync(Caller(), Tenant, query);

            result.IsSuccess.ShouldBeTrue();
            result.Value!.Items.ShouldNotContain(i => i.ObjectId == invisible.ToString());
            result.Value.Items.Select(static i => i.ObjectId).ShouldBe(baseline.Value!.Items.Select(static i => i.ObjectId));
            result.Value.TotalCount.ShouldBe(baseline.Value.TotalCount, "an invisible table is not counted");
        }

        // Counter-case: the same caller owning the hidden table gets it, ranked first as an exact name match, and counted.
        var owned = await Harness.CreateAsync(ownsHidden: true);
        var ownerResult = await owned.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: HiddenId.TableName, Sort: "relevance", PageSize: 20));
        var ownerBaseline = await clean.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: HiddenId.TableName, Sort: "relevance", PageSize: 20));
        ownerResult.IsSuccess.ShouldBeTrue();
        ownerResult.Value!.Items[0].ObjectId.ShouldBe(HiddenId.ToString());
        ownerResult.Value.TotalCount.ShouldBe(ownerBaseline.Value!.TotalCount + 1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Invisible_tables_do_not_shift_the_relevance_pages()
    {
        var withInvisible = await Harness.CreateAsync();
        var page1 = await withInvisible.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 20));
        var page2 = await withInvisible.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 20, Cursor: page1.Value!.NextCursor));

        var withoutInvisible = await Harness.CreateAsync(includeInvisible: false);
        var cleanPage1 = await withoutInvisible.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 20));
        var cleanPage2 = await withoutInvisible.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 20, Cursor: cleanPage1.Value!.NextCursor));

        page1.Value.TotalCount.ShouldBe(cleanPage1.Value.TotalCount);
        page1.Value.Items.Select(static i => i.ObjectId).ShouldBe(cleanPage1.Value.Items.Select(static i => i.ObjectId));
        page2.Value!.Items.Select(static i => i.ObjectId).ShouldBe(cleanPage2.Value!.Items.Select(static i => i.ObjectId));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_failure_while_deciding_the_callers_access_answers_no_entries()
    {
        var harness = await Harness.CreateAsync();
        harness.Pdp.Fail = true;

        var result = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "auftrag", Sort: "relevance", PageSize: 20));

        result.IsSuccess.ShouldBeTrue();
        result.Value!.Items.ShouldBeEmpty();
        result.Value.TotalCount.ShouldBe(0);
    }

    [Fact]
    public async Task Column_text_only_matches_are_counted_exactly_without_projecting_every_match()
    {
        var harness = await Harness.CreateAsync();

        var sw = Stopwatch.StartNew();
        var result = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: ColumnWord, Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine(
            $"column-text q: {sw.ElapsedMilliseconds} ms, column-text matches: {ColumnTextMatchCount()}, " +
            $"projected objects: {harness.Pdp.ProjectedObjects}, Discover-only decisions: {harness.Pdp.SingleOperationDecisions}");

        result.IsSuccess.ShouldBeTrue();
        result.Value!.Items.Count.ShouldBe(20);
        result.Value.TotalCount.ShouldBe(ExpectedVisibleColumnTextMatchCount(DefaultGrant));
        harness.Pdp.ProjectedObjects.ShouldBeLessThanOrEqualTo(40, "only the page is projected in full; the count needs the Discover decision only");
    }

    [Fact]
    public async Task A_caller_who_sees_few_unrestricted_matches_projects_only_about_the_page()
    {
        var harness = await Harness.CreateAsync(isGranted: static i => i % 50 == 0);

        var sw = Stopwatch.StartNew();
        var result = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "Auftrag", Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine(
            $"few grants: {sw.ElapsedMilliseconds} ms, projected objects: {harness.Pdp.ProjectedObjects}, " +
            $"Discover-only decisions: {harness.Pdp.SingleOperationDecisions}");

        result.IsSuccess.ShouldBeTrue();
        result.Value!.Items.Count.ShouldBe(20);
        result.Value.TotalCount.ShouldBe(ExpectedVisibleMatchCount());
        harness.Pdp.ProjectedObjects.ShouldBeLessThanOrEqualTo(40, "the restricted flag that orders the matches needs the Discover decision only");
    }

    [Fact]
    public async Task Without_a_ready_index_the_relevance_fallback_projects_only_about_the_page()
    {
        var harness = await Harness.CreateAsync(buildIndex: false);

        var sw = Stopwatch.StartNew();
        var result = await harness.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: "Auftrag", Sort: "relevance", PageSize: 20));
        sw.Stop();
        output.WriteLine(
            $"fallback: {sw.ElapsedMilliseconds} ms, projected objects: {harness.Pdp.ProjectedObjects}, " +
            $"Discover-only decisions: {harness.Pdp.SingleOperationDecisions}");

        result.IsSuccess.ShouldBeTrue();
        result.Value!.Items.Count.ShouldBe(20);
        result.Value.TotalCount.ShouldBe(ExpectedVisibleMatchCount());
        harness.Pdp.ProjectedObjects.ShouldBeLessThanOrEqualTo(40, "the fallback orders by the Discover decision and projects only the page");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Invisible_column_text_only_matches_are_never_returned_or_counted()
    {
        var harness = await Harness.CreateAsync();
        var expected = ExpectedVisibleColumnTextMatchCount(DefaultGrant);
        expected.ShouldBeLessThan(ColumnTextMatchCount() / 2, "most column-text matches are invisible to the caller");

        var all = await ReadAllPagesAsync(harness, ColumnWord, pageSize: 50, expectedTotal: expected);

        all.Count.ShouldBe(expected);
        all.Select(static i => i.ObjectId).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(all.Count);
        foreach (var item in all)
        {
            var number = int.Parse(item.Name.AsSpan(1), System.Globalization.CultureInfo.InvariantCulture);
            HasColumnText(number).ShouldBeTrue();
            DefaultGrant(number).ShouldBeTrue("an ungranted table shows no column, so its column text never matches");
            IsRefDenied(number).ShouldBeFalse("a denied column's text never matches");
        }

        // Counter-case: a caller granted every table and column sees every column-text match.
        var everything = await Harness.CreateAsync(isGranted: static _ => true);
        var allGranted = await everything.Reader.ListObjectsAsync(
            Caller(), Tenant, new ExternalCatalogListQuery(Q: ColumnWord, Sort: "relevance", PageSize: 20));
        allGranted.Value!.TotalCount.ShouldBe(ExpectedVisibleColumnTextMatchCount(static _ => true));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_caller_with_mostly_restricted_matches_pages_through_every_visible_match_once()
    {
        static bool FewGrants(int i) => i % 50 == 0;
        var harness = await Harness.CreateAsync(isGranted: FewGrants);

        var all = await ReadAllPagesAsync(harness, "auftrag", pageSize: 20, expectedTotal: ExpectedVisibleMatchCount());

        all.Count.ShouldBe(ExpectedVisibleMatchCount());
        all.Select(static i => i.ObjectId).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(all.Count);
        all.ShouldNotContain(i => i.ObjectId == HiddenId.ToString() || i.ObjectId == ForeignId.ToString());

        // Name prefixes first, then every granted match before every ungranted one; the ungranted ones share one visible score, so
        // they follow in key order.
        var rest = all.Skip(NamePrefixCount).ToList();
        var firstUngranted = rest.FindIndex(static i => i.CallerState!.Access != "granted");
        firstUngranted.ShouldBe(rest.Count(static i => i.CallerState!.Access == "granted"));
        var ungranted = rest.Skip(firstUngranted).Select(static i => i.ObjectId).ToList();
        ungranted.ShouldBe(ungranted.Order(StringComparer.OrdinalIgnoreCase).ToList());

        // The same pages as an unchanged order: a second walk returns the identical sequence.
        var again = await ReadAllPagesAsync(await Harness.CreateAsync(isGranted: FewGrants), "auftrag", pageSize: 20, expectedTotal: all.Count);
        again.Select(static i => i.ObjectId).ShouldBe(all.Select(static i => i.ObjectId));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_fallback_without_a_ready_index_returns_exactly_the_visible_matches()
    {
        var indexed = await Harness.CreateAsync();
        var fallback = await Harness.CreateAsync(buildIndex: false);

        foreach (var (q, expected) in new[] { (ColumnWord, ExpectedVisibleColumnTextMatchCount(DefaultGrant)), ("auftrag", ExpectedVisibleMatchCount()) })
        {
            var viaFallback = await ReadAllPagesAsync(fallback, q, pageSize: 50, expectedTotal: expected);
            var viaIndex = await ReadAllPagesAsync(indexed, q, pageSize: 50, expectedTotal: expected);

            viaFallback.ShouldNotContain(i => i.ObjectId == HiddenId.ToString() || i.ObjectId == ForeignId.ToString());
            viaFallback.Select(static i => i.ObjectId).Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(expected);
            viaFallback.Select(static i => i.ObjectId).Order(StringComparer.Ordinal)
                .ShouldBe(viaIndex.Select(static i => i.ObjectId).Order(StringComparer.Ordinal), $"same visible set for q={q}");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_failure_of_the_discover_decision_while_verifying_column_text_answers_no_entries()
    {
        foreach (var buildIndex in new[] { true, false })
        {
            var harness = await Harness.CreateAsync(buildIndex: buildIndex);
            harness.Pdp.FailSingleOperation = true;

            foreach (var q in new[] { ColumnWord, "auftrag" })
            {
                var result = await harness.Reader.ListObjectsAsync(
                    Caller(), Tenant, new ExternalCatalogListQuery(Q: q, Sort: "relevance", PageSize: 20));

                result.IsSuccess.ShouldBeTrue();
                result.Value!.Items.ShouldBeEmpty();
                result.Value.TotalCount.ShouldBe(0);
            }
        }
    }

    private static int ExpectedVisibleMatchCount()
    {
        var descriptionMatches = 0;
        for (var i = FirstNumberedTable; i < TableCount; i++)
        {
            if (i % 2 == 0)
            {
                descriptionMatches++;
            }
        }

        return NamePrefixCount + descriptionMatches;
    }

    private const string ColumnWord = "Kostenstelle";

    private static bool DefaultGrant(int i) => i % 3 != 0;

    // Every fourth table holds the column word in the description of its ref column (never in a table-level text).
    private static bool HasColumnText(int i) => i >= FirstNumberedTable && i % 4 == 1;

    // Half of those deny the ref column to the caller: its text is hidden even on a granted table.
    private static bool IsRefDenied(int i) => i % 8 == 5;

    private static int ExpectedVisibleColumnTextMatchCount(Func<int, bool> isGranted)
    {
        var count = 0;
        for (var i = FirstNumberedTable; i < TableCount; i++)
        {
            if (HasColumnText(i) && isGranted(i) && !IsRefDenied(i))
            {
                count++;
            }
        }

        return count;
    }

    private static int ColumnTextMatchCount()
    {
        var count = 0;
        for (var i = FirstNumberedTable; i < TableCount; i++)
        {
            if (HasColumnText(i))
            {
                count++;
            }
        }

        return count;
    }

    private static async Task<List<ExternalCatalogObjectDto>> ReadAllPagesAsync(Harness harness, string q, int pageSize, int expectedTotal)
    {
        var all = new List<ExternalCatalogObjectDto>();
        string? cursor = null;
        do
        {
            var page = await harness.Reader.ListObjectsAsync(
                Caller(), Tenant, new ExternalCatalogListQuery(Q: q, Sort: "relevance", PageSize: pageSize, Cursor: cursor));
            page.IsSuccess.ShouldBeTrue();
            page.Value!.TotalCount.ShouldBe(expectedTotal, "every page reports the same exact count");
            all.AddRange(page.Value.Items);
            cursor = page.Value.NextCursor;
        }
        while (cursor is not null);

        return all;
    }

    private static ClaimsPrincipal Caller()
    {
        var principal = DiscoveryTestBuilder.User(UserSid, Tenant.Value, scopes: "Autheris.Catalog.Read");
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(ClaimTypes.GroupSid, GroupSid, ClaimValueTypes.String, IdentityClaimIssuers.Pipeline));
        return principal;
    }

    private sealed class Harness
    {
        public required ExternalCatalogReader Reader { get; init; }
        public required CountingPdp Pdp { get; init; }

        /// <param name="isGranted">Which numbered tables the caller holds a grant on (default: two of three).</param>
        /// <param name="buildIndex">False leaves the search index unbuilt, so the search uses its fallback ranking.</param>
        public static async Task<Harness> CreateAsync(
            bool ownsHidden = false,
            bool includeInvisible = true,
            Func<int, bool>? isGranted = null,
            bool buildIndex = true)
        {
            isGranted ??= DefaultGrant;
            var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
            var now = time.GetUtcNow();
            var tables = new List<TableMetadata>(TableCount);
            var consents = new FakeDiscoveryConsentRepository();
            var granted = new HashSet<TableIdentifier>();
            var refDenied = new HashSet<TableIdentifier>();

            for (var i = 0; i < TableCount; i++)
            {
                string name;
                string description;
                var hidden = false;
                var ownerTenant = Tenant.Value;
                if (i < NamePrefixCount)
                {
                    name = $"auftrag_kopf_{i}";
                    description = "Order header";
                }
                else if (i == NamePrefixCount)
                {
                    if (!includeInvisible) continue;
                    name = HiddenId.TableName;
                    description = "Auftrag hidden";
                    hidden = true;
                }
                else if (i == NamePrefixCount + 1)
                {
                    if (!includeInvisible) continue;
                    name = ForeignId.TableName;
                    description = "Auftrag foreign";
                    ownerTenant = "tenant-b";
                }
                else
                {
                    name = $"t{i:D4}";
                    description = i % 2 == 0 ? $"Auftrag position data {i}" : $"Ledger data {i}";
                }

                var id = new TableIdentifier("sql_erp", "dbo", name);
                tables.Add(new TableMetadata
                {
                    Identifier = id,
                    OwnerTenantId = ownerTenant,
                    Table = new Table
                    {
                        Id = Guid.NewGuid(),
                        SourceName = id.Domain,
                        SourceType = "SqlServer",
                        SchemaName = id.Schema,
                        TableName = id.TableName,
                        DisplayName = id.TableName,
                        Description = description,
                        DataSourceType = DataSourceType.Sql,
                        IsActive = true,
                        DiscoveryHidden = hidden
                    },
                    Columns =
                    [
                        new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "int" },
                        new TableColumn { Id = Guid.NewGuid(), ColumnName = "amount", DataType = "decimal" },
                        new TableColumn { Id = Guid.NewGuid(), ColumnName = "ref", DataType = "int", Description = HasColumnText(i) ? $"{ColumnWord} {i}" : null }
                    ],
                    PrimaryKeyColumns = ["id"]
                });

                // A caller with many group grants: by default two of three tables are granted, the rest are discoverable without access.
                if (ownerTenant == Tenant.Value && isGranted(i))
                {
                    granted.Add(id);
                    consents.Active.Add(AllowConsent(id, now));
                }

                if (IsRefDenied(i))
                {
                    refDenied.Add(id);
                }
            }

            var repo = new CatalogSearchScale4500Tests.FakeTableRepo(tables);
            var pdp = new CountingPdp(granted, refDenied);
            var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
            var discoveryOptions = Options.Create(new CatalogDiscoveryOptions());
            var searchEngine = new CatalogSearchEngine(
                new CatalogSearchScale4500Tests.NoopEmbeddingGenerator(),
                Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None }),
                NullLogger<CatalogSearchEngine>.Instance,
                time);
            if (buildIndex)
            {
                await searchEngine.RebuildIndexAsync(tables);
            }

            var ownership = new FakeDiscoveryOwnershipRepository();
            if (ownsHidden)
            {
                ownership.OwnedTables.Add(HiddenId);
            }

            var domains = new FakeContainerDomainRepository();
            var governanceEpochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }), timeProvider: time);
            var accessViewCache = new CatalogAccessViewCache(
                discoveryOptions,
                new CatalogSearchScale4500Tests.FakeEpochService(),
                new CatalogSearchScale4500Tests.FakeCatalogVersionProvider(new CatalogVersion(1, 1)),
                null,
                time,
                gatewayOptions,
                new DenyingHookHost(hasHooks: false),
                governanceEpochs);

            var discovery = new DiscoveryService(
                repo,
                pdp,
                consents,
                new FakeDiscoveryApprovalRepository(),
                ownership,
                new FakeDiscoveryArtifactStore(),
                new FakeAuditWriter(),
                gatewayOptions,
                discoveryOptions,
                searchEngine: searchEngine,
                timeProvider: time,
                logger: NullLogger<DiscoveryService>.Instance,
                accessViewCache: accessViewCache);

            var reader = new ExternalCatalogReader(
                repo,
                discovery,
                consents,
                ownership,
                new InMemoryExternalWorkflowRepository(),
                new InMemoryCatalogChangeStore(),
                gatewayOptions,
                timeProvider: time,
                environment: new Autheris.Tests.Common.TestHostEnvironment());

            return new Harness { Reader = reader, Pdp = pdp };
        }

        private static Consent AllowConsent(TableIdentifier id, DateTimeOffset now) => new()
        {
            Id = Guid.NewGuid(),
            GranteeSid = new Sid(GroupSid),
            TenantId = Tenant,
            TableIdentifier = id,
            GrantKind = PermissionGrantKind.Data,
            Effect = ConsentEffect.Allow,
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(30),
            ColumnRules = [new ConsentColumnRule { ColumnName = "*", AccessLevel = ColumnAccessLevel.Clear }]
        };
    }

    /// <summary>
    /// Decides from a fixed grant set. Counts every object the full caller projection decides (four operations, the page path) and every
    /// object decided for a single operation (the lighter Discover-only pass).
    /// </summary>
    private sealed class CountingPdp(HashSet<TableIdentifier> granted, HashSet<TableIdentifier> refDenied) : IAccessDecisionPoint
    {
        private int _projected;
        private int _singleOperation;

        public int ProjectedObjects => Volatile.Read(ref _projected);

        public int SingleOperationDecisions => Volatile.Read(ref _singleOperation);

        public bool Fail { get; set; }

        /// <summary>Fails only the single-operation (Discover-only) decisions.</summary>
        public bool FailSingleOperation { get; set; }

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(DecideOne(request.Object));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default)
        {
            if (Fail || FailSingleOperation)
            {
                throw new InvalidOperationException("decision store unavailable");
            }

            Interlocked.Add(ref _singleOperation, objects.Count);
            return ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(
                objects.Select(o => operation == AccessOperation.Discover ? DecideOne(o) : TableAccessDecision.Denied(o.Identifier, "read-only")).ToList());
        }

        public ValueTask<IReadOnlyList<IReadOnlyList<TableAccessDecision>>> DecideOperationsManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            IReadOnlyList<AccessOperation> operations,
            AccessTransport transport,
            CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("decision store unavailable");
            }

            Interlocked.Add(ref _projected, objects.Count);
            var results = new List<IReadOnlyList<TableAccessDecision>>(operations.Count);
            foreach (var op in operations)
            {
                results.Add(objects.Select(o => op == AccessOperation.Discover ? DecideOne(o) : TableAccessDecision.Denied(o.Identifier, "read-only")).ToList());
            }

            return ValueTask.FromResult<IReadOnlyList<IReadOnlyList<TableAccessDecision>>>(results);
        }

        public ValueTask<IReadOnlyList<AllowOnlyDecision>> DecideAllowedManyWithTransientAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<AllowOnlyDecision>>(objects.Select(o => new AllowOnlyDecision(granted.Contains(o.Identifier), false)).ToList());

        public ValueTask<IReadOnlyList<bool>> DecideAllowedManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<bool>>(objects.Select(o => granted.Contains(o.Identifier)).ToList());

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();

        // A granted table shows id and amount; its ref column too, unless the column is denied (then the column and its text are hidden).
        private TableAccessDecision DecideOne(TableMetadata table)
        {
            if (!granted.Contains(table.Identifier))
            {
                return TableAccessDecision.Denied(table.Identifier, "no grant");
            }

            var columns = new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear, ["amount"] = ColumnAccessLevel.Clear };
            if (!refDenied.Contains(table.Identifier))
            {
                columns["ref"] = ColumnAccessLevel.Clear;
            }

            return TableAccessDecision.Allowed(table.Identifier, columns);
        }
    }
}

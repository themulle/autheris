namespace Autheris.Tests.Unit.Catalog.Discovery;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.External;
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

/// <summary>
/// Issue #1803: a broad catalog search on the owner-shaped catalog (5,500 tables x 40 columns, every table with its own description,
/// half of them granted to the caller, a sixth of those with a denied column) allocated 53-70 MiB end to end, most of it a projected
/// search view (a <see cref="DiscoveryObject"/> with every column) per verified candidate. The totals and the first two pages are pinned
/// to the values measured before the change, so ranking, paging and counts stay identical. Measured process-wide in the allocation
/// collection, which runs alone.
/// </summary>
[Collection(CatalogSearchAllocationCollection.Name)]
public sealed class CatalogSearchOwnerShapeAllocationBudgetTests
{
    private const int Tables = 5500;
    private const int Columns = 40;
    private const string GroupSid = "S-1-5-21-1803-2001";
    private const string DeniedColumnPrefix = "secret_col_";

    // Measured on this harness before #1803: 50-67 MiB per broad query (2,100-4,000 matches); after: 8.5-11.5 MiB.
    private const long MaxBytesPerBroadQuery = 16L * 1024 * 1024;

    private static readonly TenantId Tenant = new("tenant-a");
    private static readonly Lazy<Task<OwnerShapeHarness>> Harness = new(OwnerShapeHarness.CreateAsync);
    private static int s_callerNo;

    [Theory]
    [InlineData("artikel", null, 3786, "81C3D47725E545A4")]
    [InlineData("artikel", "relevance", 3786, "6CCC896DAAED6D11")]
    [InlineData("kennzahl", "relevance", 2136, "62A4A1666CA514EE")]
    [InlineData("artikel kennzahl", "relevance", 3969, "805D15F986668C36")]
    [InlineData("lieferbedingung", "relevance", 183, "2100967B896415D2")]
    public async Task A_broad_search_on_the_owner_shaped_catalog_allocates_less_than_16_MiB_with_identical_results(
        string q, string? sort, int expectedTotal, string expectedPagesDigest)
    {
        var harness = await Harness.Value;
        var query = new ExternalCatalogListQuery(Q: q, PageSize: 50, Sort: sort);
        (await harness.NewReader().ListObjectsAsync(NextCaller(), Tenant, query)).IsSuccess.ShouldBeTrue();

        var caller = NextCaller();
        var reader = harness.NewReader();
        var before = GC.GetTotalAllocatedBytes(precise: true);
        var result = await reader.ListObjectsAsync(caller, Tenant, query);
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

        result.IsSuccess.ShouldBeTrue();
        var page = result.Value!;
        page.TotalCount.ShouldBe(expectedTotal);
        var second = await reader.ListObjectsAsync(caller, Tenant, query with { Cursor = page.NextCursor });
        second.IsSuccess.ShouldBeTrue($"{second.Error}");
        Digest(page, second.Value!).ShouldBe(expectedPagesDigest, $"q={q} sort={sort}");
        allocated.ShouldBeLessThan(MaxBytesPerBroadQuery, $"q={q} sort={sort} total={page.TotalCount} allocated {allocated / 1048576.0:F1} MiB");
    }

    private static string Digest(ExternalCatalogPageDto first, ExternalCatalogPageDto second)
    {
        var text = new StringBuilder();
        foreach (var item in first.Items.Concat(second.Items))
        {
            text.Append(item.ObjectId).Append('|').Append(item.DisplayName).Append('|').Append(item.Description?.Length).Append('\n');
        }

        text.Append(first.TotalCount).Append('/').Append(second.TotalCount).Append('/').Append(second.NextCursor is null);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())).AsSpan(0, 8));
    }

    private static ClaimsPrincipal NextCaller() => OwnerShapeHarness.Caller(Interlocked.Increment(ref s_callerNo));

    /// <summary>The owner-shaped catalog of the #1795/#1802/#1803 measurements, wired end to end behind the external catalog reader.</summary>
    internal sealed class OwnerShapeHarness
    {
        public required Func<ExternalCatalogReader> NewReader { get; init; }

        public static ClaimsPrincipal Caller(int n)
        {
            var principal = DiscoveryTestBuilder.User($"S-1-5-21-1803-{100000 + n}", Tenant.Value, scopes: "Autheris.Catalog.Read");
            ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(ClaimTypes.GroupSid, GroupSid, ClaimValueTypes.String, IdentityClaimIssuers.Pipeline));
            return principal;
        }

        public static async Task<OwnerShapeHarness> CreateAsync()
        {
            var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));
            var now = time.GetUtcNow();
            var rng = new Random(1795);
            var words = Vocabulary();
            string Sentence(int minChars, int maxChars, string? rare = null)
            {
                var target = rng.Next(minChars, maxChars + 1);
                var sb = new StringBuilder();
                if (rare is not null)
                {
                    sb.Append(rare).Append(' ');
                }

                while (sb.Length < target)
                {
                    // Zipf-like: frequent words appear far more often, like real descriptions.
                    sb.Append(words[(int)(words.Length * Math.Pow(rng.NextDouble(), 2.2))]).Append(' ');
                }

                return sb.ToString().TrimEnd() + ".";
            }

            var sources = new string?[10];
            for (var k = 0; k < sources.Length; k++)
            {
                sources[k] = k < 7 ? Sentence(800, 2000, $"quellsystem{k}") : null;
            }

            var tables = new List<TableMetadata>(Tables);
            var consents = new FakeDiscoveryConsentRepository();
            var granted = new HashSet<TableIdentifier>();
            var restricted = new HashSet<TableIdentifier>();
            for (var i = 0; i < Tables; i++)
            {
                var name = $"{words[rng.Next(words.Length)]}_{words[rng.Next(words.Length)]}_{i:D4}";
                var columns = new List<TableColumn>(Columns);
                for (var c = 0; c < Columns; c++)
                {
                    var hasDescription = rng.NextDouble() < 0.85;
                    var rare = c == Columns - 1 && i % 20 == 0 ? "lieferbedingung" : null;
                    columns.Add(new TableColumn
                    {
                        Id = Guid.NewGuid(),
                        ColumnName = c == Columns - 1 ? $"{DeniedColumnPrefix}{i}" : $"{words[rng.Next(words.Length)]}_{words[rng.Next(words.Length)]}_{c:D2}",
                        DataType = c % 3 == 0 ? "int" : "nvarchar",
                        Description = hasDescription || rare is not null ? Sentence(40, 160, rare) : null
                    });
                }

                var id = new TableIdentifier($"src_{i % sources.Length}", "dbo", name);
                tables.Add(new TableMetadata
                {
                    Identifier = id,
                    OwnerTenantId = Tenant.Value,
                    Table = new Table
                    {
                        Id = Guid.NewGuid(),
                        SourceName = id.Domain,
                        SourceType = "SqlServer",
                        SchemaName = id.Schema,
                        TableName = id.TableName,
                        DisplayName = id.TableName,
                        Description = Sentence(200, 600, i % 50 == 0 ? "rabattstaffel" : null),
                        SourceDescription = sources[i % sources.Length],
                        DataSourceType = DataSourceType.Sql,
                        IsActive = true
                    },
                    Columns = columns,
                    PrimaryKeyColumns = [columns[0].ColumnName]
                });

                if (i % 2 == 0)
                {
                    granted.Add(id);
                    consents.Active.Add(new Consent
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
                    });
                    if (i % 6 == 0)
                    {
                        restricted.Add(id);
                    }
                }
            }

            var repo = new CatalogSearchScale4500Tests.FakeTableRepo(tables);
            var pdp = new OwnerShapePdp(granted, restricted);
            var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
            var discoveryOptions = Options.Create(new CatalogDiscoveryOptions());
            var searchEngine = new CatalogSearchEngine(
                new CatalogSearchScale4500Tests.NoopEmbeddingGenerator(),
                Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None }),
                NullLogger<CatalogSearchEngine>.Instance,
                time);
            await searchEngine.RebuildIndexAsync(tables);

            var governanceEpochs = new GovernanceEpochProvider(
                new FakeContainerDomainRepository(), Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }), timeProvider: time);
            var accessViewCache = new CatalogAccessViewCache(
                discoveryOptions,
                new CatalogSearchScale4500Tests.FakeEpochService(),
                new CatalogSearchScale4500Tests.FakeCatalogVersionProvider(new CatalogVersion(1, 1)),
                null,
                time,
                gatewayOptions,
                new DenyingHookHost(hasHooks: false),
                governanceEpochs);

            // One discovery service and reader per request, as in the host (scoped); the engine and the caches are shared.
            ExternalCatalogReader NewReader() => new(
                repo,
                new DiscoveryService(
                    repo,
                    pdp,
                    consents,
                    new FakeDiscoveryApprovalRepository(),
                    new FakeDiscoveryOwnershipRepository(),
                    new FakeDiscoveryArtifactStore(),
                    new FakeAuditWriter(),
                    gatewayOptions,
                    discoveryOptions,
                    searchEngine: searchEngine,
                    timeProvider: time,
                    logger: NullLogger<DiscoveryService>.Instance,
                    accessViewCache: accessViewCache),
                consents,
                new FakeDiscoveryOwnershipRepository(),
                new InMemoryExternalWorkflowRepository(),
                new InMemoryCatalogChangeStore(),
                gatewayOptions,
                timeProvider: time,
                environment: new Autheris.Tests.Common.TestHostEnvironment());

            return new OwnerShapeHarness { NewReader = NewReader };
        }

        private static string[] Vocabulary()
        {
            var words = new List<string>(
                ("kunde auftrag rechnung artikel lager bestand lieferant bestellung position preis menge datum status konto buchung kostenstelle "
                + "werk material charge serie vertrag zahlung mahnung gutschrift steuer waehrung betrag rabatt einheit gewicht volumen versand route "
                + "fahrzeug mitarbeiter abteilung projekt aufgabe termin kalender region land stadt adresse telefon email kanal kampagne segment umsatz "
                + "marge kosten budget plan prognose ist soll abweichung quote ziel kennzahl tabelle feld schluessel referenz quelle ziel modell schicht "
                + "staging mart fakt dimension historie snapshot version gueltig von bis erstellt geaendert geloescht flag kennzeichen typ art gruppe "
                + "klasse kategorie customer order invoice item stock supplier purchase price quantity date account ledger cost center plant batch "
                + "contract payment tax currency amount discount unit weight shipping vehicle employee department project task region country city "
                + "address phone channel campaign revenue margin budget forecast actual target metric table field key reference source model staging "
                + "fact dimension history snapshot valid created updated deleted flag type group class category").Split(' '));
            for (var k = 0; k < 600; k++)
            {
                words.Add($"begriff{k}");
            }

            return [.. words];
        }
    }

    /// <summary>
    /// Granted tables are readable in full; a sixth of them deny the last column (its text names the rare word). Decisions are memoized
    /// per table (they are immutable), so the budget measures the search and its caller projection, not this fake.
    /// </summary>
    private sealed class OwnerShapePdp(HashSet<TableIdentifier> granted, HashSet<TableIdentifier> restricted) : IAccessDecisionPoint
    {
        private readonly ConcurrentDictionary<TableIdentifier, TableAccessDecision> _decisions = new();

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(DecideOne(request.Object));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(objects.Select(DecideOne).ToList());

        public ValueTask<IReadOnlyList<IReadOnlyList<TableAccessDecision>>> DecideOperationsManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, IReadOnlyList<AccessOperation> operations, AccessTransport transport, CancellationToken ct = default)
        {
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

        private TableAccessDecision DecideOne(TableMetadata table) =>
            _decisions.TryGetValue(table.Identifier, out var decision) ? decision : _decisions.GetOrAdd(table.Identifier, Decide(table));

        private TableAccessDecision Decide(TableMetadata table)
        {
            if (!granted.Contains(table.Identifier))
            {
                return TableAccessDecision.Denied(table.Identifier, "no grant");
            }

            if (!restricted.Contains(table.Identifier))
            {
                return TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
            }

            var levels = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
            foreach (var column in table.Columns)
            {
                levels[column.ColumnName] = column.ColumnName.StartsWith(DeniedColumnPrefix, StringComparison.Ordinal) ? ColumnAccessLevel.Deny : ColumnAccessLevel.Clear;
            }

            return TableAccessDecision.Allowed(table.Identifier, levels);
        }
    }
}

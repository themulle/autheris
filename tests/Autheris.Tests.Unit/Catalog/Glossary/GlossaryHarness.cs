namespace Autheris.Tests.Unit.Catalog.Glossary;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Catalog.Search;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Catalog.Discovery;
using Autheris.Tests.Unit.Governance.Classification;
using Autheris.Tests.Unit.TestDoubles;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

/// <summary>A glossary store in memory.</summary>
internal sealed class FakeGlossaryStore : IGlossaryStore
{
    private readonly Dictionary<string, StoredGlossary> _glossaries = new(StringComparer.OrdinalIgnoreCase);

    public long Generation { get; private set; } = 1;

    public int Loads { get; private set; }

    public bool Fails { get; set; }

    public Task<long> GetGenerationAsync(CancellationToken ct = default) => Fails ? throw new InvalidOperationException("unavailable") : Task.FromResult(Generation);

    public Task<GlossaryStoreSnapshot> LoadAllAsync(CancellationToken ct = default)
    {
        Loads++;
        return Task.FromResult(new GlossaryStoreSnapshot(Generation, [.. _glossaries.Values]));
    }

    public Task<bool> ReplaceAsync(GlossaryDocument document, long expectedRowVersion, string updatedBy, DateTimeOffset updatedAt, CancellationToken ct = default)
    {
        var current = _glossaries.GetValueOrDefault(document.Id)?.RowVersion ?? 0;
        if (current != expectedRowVersion)
        {
            return Task.FromResult(false);
        }

        _glossaries[document.Id] = new StoredGlossary(document, current + 1);
        Generation++;
        return Task.FromResult(true);
    }
}

/// <summary>Discovery, search and description over a small catalog with glossary bindings, for a caller with denied, masked or invisible parts.</summary>
internal sealed class GlossaryHarness
{
    private const string UserSid = "S-1-5-21-1971-1";

    // The services live for one request, like in the host.
    private readonly Func<(DiscoveryService Discovery, CatalogDiscoveryService Search, McpDatasetCatalog Mcp)> _request;

    private GlossaryHarness(Func<(DiscoveryService, CatalogDiscoveryService, McpDatasetCatalog)> request, GlossaryProvider provider, FakeGlossaryStore store) =>
        (_request, Provider, Store) = (request, provider, store);

    public GlossaryProvider Provider { get; }

    public FakeGlossaryStore Store { get; }

    private static ClaimsPrincipal Principal => DiscoveryTestBuilder.User(UserSid);

    /// <summary>What the caller may not see. Columns are named <c>table.column</c>.</summary>
    public sealed record Limits
    {
        public string[] Denied { get; init; } = [];

        public string[] TextWithheld { get; init; } = [];

        public string[] InvisibleTables { get; init; } = [];
    }

    public static GlossaryConcept Term(string id, string label, GlossaryTermStatus status = GlossaryTermStatus.Proposed, string[]? alt = null, string[]? hidden = null, string? definition = null) =>
        new(id, status, new Dictionary<string, string> { ["en"] = label })
        {
            AltLabel = alt ?? [],
            HiddenLabel = hidden ?? [],
            Definition = definition is null ? new Dictionary<string, string>() : new Dictionary<string, string> { ["en"] = definition },
        };

    public static TableColumn Column(string name, params string[] terms) => new()
    {
        Id = Guid.NewGuid(),
        ColumnName = name,
        DataType = "varchar",
        Meta = Meta((ReviewedText.Terms, "autheris.terms", GlossaryRules.SerializeTerms(terms))),
    };

    public static TableMetadata Table(
        string name, TableColumn[] columns, string[]? terms = null, string? logical = null, string? role = null, string? main = null, string? granularity = null)
    {
        var meta = Meta(
            (ReviewedText.Terms, "autheris.terms", GlossaryRules.SerializeTerms(terms ?? [])),
            (ReviewedText.LogicalTable, "autheris.logical_table", logical),
            (ReviewedText.TableRole, "autheris.table_role", role),
            (ReviewedText.MainTable, "autheris.main_table", main),
            (ReviewedText.Granularity, "autheris.granularity", granularity));
        return new TableMetadata
        {
            Identifier = new TableIdentifier("warehouse", "erp", name),
            Table = new Table { Id = Guid.NewGuid(), SourceName = "warehouse", SchemaName = "erp", TableName = name, DisplayName = name, SourceMeta = meta, IsActive = true },
            Columns = columns,
        };
    }

    public static async Task<GlossaryHarness> CreateAsync(IReadOnlyList<TableMetadata> tables, IReadOnlyList<GlossaryConcept> concepts, Limits? limits = null)
    {
        limits ??= new Limits();
        var store = new FakeGlossaryStore();
        await store.ReplaceAsync(new GlossaryDocument("main", "1", concepts), 0, "S-1", DateTimeOffset.UnixEpoch);
        var provider = new GlossaryProvider(store, NullLogger<GlossaryProvider>.Instance, TimeProvider.System);
        var repository = new FakeDiscoveryTableRepository();
        repository.Tables.AddRange(tables);
        var engine = new CatalogSearchEngine(new WordVectors(), Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.LocalOnnx }), NullLogger<CatalogSearchEngine>.Instance);
        await engine.RebuildIndexAsync((await provider.GetAsync()).Attach(tables));
        var gateway = Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } });
        return new GlossaryHarness(Request, provider, store);

        (DiscoveryService, CatalogDiscoveryService, McpDatasetCatalog) Request()
        {
            var discovery = new DiscoveryService(
                repository,
                new FakeAccessDecisionPoint(r => Decide(r.Object, limits)),
                new FakeDiscoveryConsentRepository(),
                new FakeDiscoveryApprovalRepository(),
                new FakeDiscoveryOwnershipRepository(),
                new FakeDiscoveryArtifactStore(),
                new FakeAuditWriter(),
                gateway,
                searchEngine: engine,
                snapshotProvider: new Snapshots(provider, tables),
                visibilityEvaluator: new Evaluator(gateway, limits.InvisibleTables));
            var consents = new TestInMemoryConsentRepository([], filterWindow: false);
            var search = new CatalogDiscoveryService(
                repository, new FakeAuditWriter(), gateway,
                Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.Create(repository, consents, gateway.Value),
                consentRepository: consents, discoveryService: discovery);
            var mcp = new McpDatasetCatalog(repository, consents, new StubGatewayExecutionService(), InertDependency.Of<IAuditLogRepository>(), Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(), options: gateway, discoveryService: discovery);
            return (discovery, search, mcp);
        }
    }

    public Task<IReadOnlyList<CatalogSearchHit>> SearchAsync(string query, CatalogSearchMode mode = CatalogSearchMode.KeywordBm25, int limit = 20) =>
        _request().Search.SearchCatalogDetailedAsync(new CatalogSearchQuery(query, Limit: limit, Mode: mode), new RequestContext(new Sid(UserSid), User: Principal));

    public Task<McpDatasetDescription> DescribeAsync(string table, string? language = null, bool brief = false) => _request().Mcp.DescribeDatasetAsync(Principal, $"warehouse.erp.{table}", language, brief);

    /// <summary>Every answer the caller can get for the queries and tables, as text: search in all modes, listing with total, facets and description.</summary>
    public async Task<List<string>> AnswersAsync(string[] queries, string[] tables)
    {
        var answers = new List<object?>();
        var caller = DiscoveryTestBuilder.Caller(Principal);
        foreach (var query in queries)
        {
            foreach (var mode in Enum.GetValues<CatalogSearchMode>())
            {
                answers.Add(await SearchAsync(query, mode));
                answers.Add(await SearchAsync(query, mode, limit: 1));
            }

            answers.Add(await _request().Mcp.ListDatasetsAsync(Principal, query, null, CancellationToken.None));
            answers.Add(await _request().Discovery.FacetsAsync(null, query, null, null, caller));
        }

        answers.Add(await _request().Discovery.FacetsAsync(null, caller));
        foreach (var table in tables)
        {
            answers.Add(await DescribeAsync(table));
        }

        return answers.ConvertAll(a => JsonSerializer.Serialize(a));
    }

    private static Dictionary<string, string> Meta(params (ReviewedText Field, string Key, string? Value)[] values)
    {
        var set = values.Where(v => v.Value is not null).ToList();
        var meta = set.ToDictionary(v => v.Key, v => v.Value!);
        if (set.Count > 0)
        {
            meta[ReviewedCatalogTexts.MarkerKey] = JsonSerializer.Serialize(set.ToDictionary(v => v.Field.ToString(), _ => "p1"));
        }

        return meta;
    }

    private static TableAccessDecision Decide(TableMetadata table, Limits limits)
    {
        string Key(TableColumn c) => table.Identifier.TableName + "." + c.ColumnName;
        var withheld = table.Columns.Where(c => limits.TextWithheld.Contains(Key(c))).Select(c => c.ColumnName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var decision = TableAccessDecision.Allowed(
            table.Identifier,
            table.Columns.ToDictionary(c => c.ColumnName, c => limits.Denied.Contains(Key(c)) ? ColumnAccessLevel.Deny : withheld.Contains(c.ColumnName) ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear));
        return withheld.Count == 0 ? decision : decision with { HiddenCatalogTextColumns = withheld };
    }

    internal sealed class Snapshots(GlossaryProvider provider, IReadOnlyList<TableMetadata> tables) : ICatalogSnapshotProvider
    {
        private readonly CatalogSnapshot _snapshot = CatalogSnapshot.Create(new CatalogVersion(1, 1), tables, [], capturedAt: DateTimeOffset.UnixEpoch);

        public CatalogSnapshot CurrentSnapshot => _snapshot;

        public bool IsInitialized => true;

        public ValueTask<CatalogSnapshot> GetSnapshotAsync(CancellationToken ct = default) => provider.AttachAsync(_snapshot, ct);

        public ValueTask<CatalogGlossary> GetGlossaryAsync(CancellationToken ct = default) => provider.GetAsync(ct);

        public Task RefreshAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    /// <summary>The host's rules, with some tables outside the scope of the caller.</summary>
    private sealed class Evaluator(IOptions<GatewayOptions> options, string[] invisible) : ICatalogVisibilityEvaluator
    {
        private readonly CatalogVisibilityEvaluator _inner = new(options);

        public ValueTask<IReadOnlySet<TableIdentifier>> GetTenantConsentTablesAsync(IConsentRepository? consentRepository, CancellationToken ct = default) =>
            _inner.GetTenantConsentTablesAsync(consentRepository, ct);

        public ValueTask<IReadOnlyList<TableMetadata>> FilterInScopeAsync(IReadOnlyList<TableMetadata> candidates, IConsentRepository? consentRepository, CancellationToken ct = default) =>
            _inner.FilterInScopeAsync([.. candidates.Where(t => !invisible.Contains(t.Identifier.TableName))], consentRepository, ct);

        public ValueTask<bool> IsInScopeAsync(TableMetadata table, IConsentRepository? consentRepository, CancellationToken ct = default) =>
            ValueTask.FromResult(!invisible.Contains(table.Identifier.TableName));

        public ValueTask<UserHiddenVisibility> EvaluateUserHiddenVisibilityAsync(
            ClaimsPrincipal user, IReadOnlyList<TableMetadata> candidates, bool includeHiddenColumns, Autheris.Application.Governance.Ownership.IContainerOwnership? ownershipRepository, CancellationToken ct = default) =>
            _inner.EvaluateUserHiddenVisibilityAsync(user, candidates, includeHiddenColumns, ownershipRepository, ct);

        public Task<IReadOnlyList<TableMetadata>> LoadActiveTablesAsync(
            ITableMetadataRepository metadataRepository, ICatalogSnapshotProvider? snapshotProvider, string? domainFilter = null, string? schemaFilter = null, CancellationToken ct = default) =>
            _inner.LoadActiveTablesAsync(metadataRepository, snapshotProvider, domainFilter, schemaFilter, ct);
    }

    /// <summary>One dimension per word group, so that vector and keyword ranks differ and both take part in the ranking.</summary>
    private sealed class WordVectors : ILocalEmbeddingGenerator
    {
        public int EmbeddingDimensions => 16;

        public string ModelIdentifier => "words";

        public ReadOnlyMemory<float> GenerateNormalizedEmbedding(string text)
        {
            var vector = new float[16];
            foreach (var word in SmartSchemaTokenizer.Tokenize(text, expandAbbreviations: false))
            {
                vector[word.Aggregate(7, (h, c) => (h * 31 + c) & 0xFFFF) % 16] += 1;
            }

            var length = MathF.Sqrt(vector.Sum(v => v * v));
            return length == 0 ? vector : vector.Select(v => v / length).ToArray();
        }

        public Task<IReadOnlyList<ReadOnlyMemory<float>>> GenerateNormalizedEmbeddingsAsync(IReadOnlyList<string> texts, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ReadOnlyMemory<float>>>([.. texts.Select(GenerateNormalizedEmbedding)]);
    }
}

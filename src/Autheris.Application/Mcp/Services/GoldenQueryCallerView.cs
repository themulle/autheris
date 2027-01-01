namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using HotChocolate.Language;

/// <summary>
/// The caller's view of the datasets that golden queries can reach: which datasets are visible, which identifiers of each dataset are
/// hidden (Deny, discovery-hidden or hidden catalog text, including GraphQL field aliases) and the GraphQL relation mappings.
/// One builder serves every golden query consumer (<c>describe_dataset</c> and <c>get_golden_queries</c>), so both apply the same rules.
/// At read time every selection of an entry is walked transitively over the relation mappings: every reached dataset must be visible, no
/// selected field may be a hidden identifier of the dataset it belongs to and a field that cannot be resolved drops the entry.
/// </summary>
public sealed class GoldenQueryCallerView
{
    /// <summary>Upper bound of datasets loaded per view; the walk depth is bounded likewise.</summary>
    public const int MaxDatasets = 500;
    public const int MaxDepth = 12;

    private readonly HashSet<(string, string)> _visible;
    private readonly Dictionary<(string, string), GraphQlTableMapping> _mappings;
    private readonly Dictionary<(string, string), IReadOnlySet<string>> _hidden;
    private readonly IReadOnlyDictionary<string, DocumentNode>? _parsedDocuments;

    /// <summary>SQL examples whose tables are all visible, with the hidden columns of those tables.</summary>
    private IReadOnlyDictionary<string, IReadOnlySet<string>> _sqlHidden = new Dictionary<string, IReadOnlySet<string>>();

    private GoldenQueryCallerView(
        HashSet<(string, string)> visible,
        Dictionary<(string, string), GraphQlTableMapping> mappings,
        Dictionary<(string, string), IReadOnlySet<string>> hidden,
        IReadOnlyDictionary<string, DocumentNode>? parsedDocuments = null)
    {
        _visible = visible;
        _mappings = mappings;
        _hidden = hidden;
        _parsedDocuments = parsedDocuments;
    }

    /// <summary>A dataset to start from; <paramref name="Mapping"/> is optional and loaded through the catalog map when null.</summary>
    public readonly record struct Seed(string Domain, string Table, TableIdentifier? Id = null, GraphQlTableMapping? Mapping = null);

    /// <summary>Number of datasets resolved into this caller view (diagnostics only).</summary>
    internal int ResolvedDatasetCount => _visible.Count;

    /// <param name="seeds">Datasets that are visible to the caller and may own golden queries.</param>
    /// <param name="map">GraphQL catalog map; without it no relation can be resolved and only the owning dataset is checked.</param>
    /// <param name="filterVisible">The subset of relation targets that is visible to the caller.</param>
    /// <param name="hiddenColumnsOf">Column names of a dataset that the caller must not see; <c>null</c> marks the dataset unusable (not visible).</param>
    /// <param name="ct">Cancellation token.</param>
    public static Task<GoldenQueryCallerView> BuildAsync(
        IEnumerable<Seed> seeds,
        IGraphQlCatalogMap? map,
        Func<IReadOnlyList<TableIdentifier>, CancellationToken, Task<IReadOnlySet<TableIdentifier>>> filterVisible,
        Func<TableIdentifier?, string, string, GraphQlTableMapping?, CancellationToken, Task<IReadOnlySet<string>?>> hiddenColumnsOf,
        CancellationToken ct) =>
        BuildAsync(seeds, map, filterVisible, hiddenColumnsOf, candidateQueries: null, defaultDataSource: null, ct);

    /// <summary>
    /// Builds a caller view scoped to relation paths referenced by <paramref name="candidateQueries"/> when non-null, avoiding
    /// blind graph walks over unrelated relations in densely connected schemas while keeping full closure verification fail-closed.
    /// </summary>
    public static async Task<GoldenQueryCallerView> BuildAsync(
        IEnumerable<Seed> seeds,
        IGraphQlCatalogMap? map,
        Func<IReadOnlyList<TableIdentifier>, CancellationToken, Task<IReadOnlySet<TableIdentifier>>> filterVisible,
        Func<TableIdentifier?, string, string, GraphQlTableMapping?, CancellationToken, Task<IReadOnlySet<string>?>> hiddenColumnsOf,
        IReadOnlyCollection<GoldenQuery>? candidateQueries,
        string? defaultDataSource,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(seeds);
        ArgumentNullException.ThrowIfNull(filterVisible);
        ArgumentNullException.ThrowIfNull(hiddenColumnsOf);

        if (candidateQueries is null)
        {
            return await BuildUnscopedAsync(seeds, map, filterVisible, hiddenColumnsOf, ct).ConfigureAwait(false);
        }

        var seedList = seeds.ToList();
        var seedIds = seedList.Where(s => s.Id is not null).Select(s => s.Id!.Value).ToHashSet();
        var view = await BuildForCandidatesAsync(seedList, map, filterVisible, hiddenColumnsOf, candidateQueries, ct).ConfigureAwait(false);
        view._sqlHidden = await SqlExampleTables.HiddenColumnsAsync(
            candidateQueries.Where(q => !q.FromStore && view.Datasets(q.Domain, q.DatasetName).Count > 0 && view._parsedDocuments?.ContainsKey(q.QueryText) != true),
            defaultDataSource,
            seedIds,
            filterVisible,
            (id, token) => hiddenColumnsOf(id, id.Domain, id.TableName, null, token),
            ct).ConfigureAwait(false);
        return view;
    }

    private static async Task<GoldenQueryCallerView> BuildUnscopedAsync(
        IEnumerable<Seed> seeds,
        IGraphQlCatalogMap? map,
        Func<IReadOnlyList<TableIdentifier>, CancellationToken, Task<IReadOnlySet<TableIdentifier>>> filterVisible,
        Func<TableIdentifier?, string, string, GraphQlTableMapping?, CancellationToken, Task<IReadOnlySet<string>?>> hiddenColumnsOf,
        CancellationToken ct)
    {
        var visible = new HashSet<(string, string)>();
        var mappings = new Dictionary<(string, string), GraphQlTableMapping>();
        var hidden = new Dictionary<(string, string), IReadOnlySet<string>>();

        var frontier = new List<Seed>(seeds);
        var seen = new HashSet<(string, string)>(frontier.Select(s => Key(s)));
        for (var depth = 0; frontier.Count > 0 && depth <= MaxDepth && mappings.Count + visible.Count < MaxDatasets * 2; depth++)
        {
            var next = new List<TableIdentifier>();
            foreach (var seed in frontier)
            {
                if (visible.Count >= MaxDatasets)
                {
                    // Beyond the cap a dataset stays unresolved and invisible: stored entries of it are dropped (fail closed).
                    break;
                }

                var key = Key(seed);
                var mapping = await ResolveSeedAsync(seed, key, map, hiddenColumnsOf, visible, mappings, hidden, ct).ConfigureAwait(false);
                if (mapping is null)
                {
                    continue;
                }

                foreach (var relation in mapping.Relations)
                {
                    if (seen.Add(Key(relation.Target)))
                    {
                        next.Add(relation.Target);
                    }
                }
            }

            if (next.Count == 0)
            {
                break;
            }

            var visibleTargets = await filterVisible(next, ct).ConfigureAwait(false);
            frontier = next.Where(visibleTargets.Contains).Select(t => new Seed(t.Domain, t.TableName, t)).ToList();
        }

        return new GoldenQueryCallerView(visible, mappings, hidden);
    }

    private static async Task<GoldenQueryCallerView> BuildForCandidatesAsync(
        IEnumerable<Seed> seeds,
        IGraphQlCatalogMap? map,
        Func<IReadOnlyList<TableIdentifier>, CancellationToken, Task<IReadOnlySet<TableIdentifier>>> filterVisible,
        Func<TableIdentifier?, string, string, GraphQlTableMapping?, CancellationToken, Task<IReadOnlySet<string>?>> hiddenColumnsOf,
        IReadOnlyCollection<GoldenQuery> candidateQueries,
        CancellationToken ct)
    {
        if (candidateQueries.Count == 0)
        {
            return new GoldenQueryCallerView([], [], []);
        }

        var queriesByOwner = new Dictionary<(string, string), List<GoldenQuery>>();
        var parsedDocuments = new Dictionary<string, DocumentNode>(StringComparer.Ordinal);
        foreach (var q in candidateQueries)
        {
            var ownerKey = Key(q.Domain, q.DatasetName);
            if (!queriesByOwner.TryGetValue(ownerKey, out var list))
            {
                list = [];
                queriesByOwner[ownerKey] = list;
            }

            list.Add(q);
            if (!parsedDocuments.ContainsKey(q.QueryText) && ParseDocument(q) is { } parsed)
            {
                // Non-parseable queries are handled identically by Referenced(GoldenQuery).
                parsedDocuments[q.QueryText] = parsed;
            }
        }

        // The entries that name the dataset with its schema, and those that name it by domain and table only.
        List<GoldenQuery> QueriesOf(Seed s) =>
            [.. queriesByOwner.GetValueOrDefault(Key(s)) ?? [], .. s.Id is null ? [] : queriesByOwner.GetValueOrDefault(Key(s.Domain, s.Table)) ?? []];

        var seedList = seeds.Where(s => QueriesOf(s).Count > 0).ToList();
        if (seedList.Count == 0)
        {
            return new GoldenQueryCallerView([], [], [], parsedDocuments);
        }

        var visible = new HashSet<(string, string)>();
        var mappings = new Dictionary<(string, string), GraphQlTableMapping>();
        var hidden = new Dictionary<(string, string), IReadOnlySet<string>>();

        var pendingWork = new Queue<((string Domain, string Table) DatasetKey, SelectionSetNode Set, int Depth)>();
        var deferredWork = new Dictionary<(string, string), List<(SelectionSetNode Set, int Depth)>>();
        var expandedSelections = new HashSet<((string Domain, string Table) Key, SelectionSetNode Set)>(SelectionWorkComparer.Instance);
        var attemptedTargets = new HashSet<(string, string)>(seedList.Select(s => Key(s)));

        foreach (var seed in seedList)
        {
            if (visible.Count >= MaxDatasets)
            {
                break;
            }

            var ownerKey = Key(seed);
            var mapping = await ResolveSeedAsync(seed, ownerKey, map, hiddenColumnsOf, visible, mappings, hidden, ct).ConfigureAwait(false);
            if (mapping is null)
            {
                continue;
            }

            EnqueueOwnerRootSelections(QueriesOf(seed), parsedDocuments, ownerKey, mapping, seed.Table, pendingWork);
        }

        while (pendingWork.Count > 0)
        {
            var nextTargets = new List<TableIdentifier>();
            var queuedTargetKeys = new HashSet<(string, string)>();

            while (pendingWork.Count > 0)
            {
                var (datasetKey, set, depth) = pendingWork.Dequeue();
                if (depth > MaxDepth || !mappings.TryGetValue(datasetKey, out var dsMap))
                {
                    continue;
                }

                if (!expandedSelections.Add((datasetKey, set)))
                {
                    continue;
                }

                var relations = dsMap.Relations;
                if (relations.Count == 0)
                {
                    continue;
                }

                foreach (var selection in set.Selections)
                {
                    if (selection is not FieldNode field)
                    {
                        continue;
                    }

                    var name = field.Name.Value;
                    if (string.Equals(name, "__typename", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (dsMap.Columns.Any(c =>
                            string.Equals(c.Field, name, StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    var relation = relations.FirstOrDefault(r => string.Equals(r.Field, name, StringComparison.OrdinalIgnoreCase));
                    if (relation is null)
                    {
                        continue;
                    }

                    var targetKey = Key(relation.Target);
                    if (attemptedTargets.Add(targetKey) && queuedTargetKeys.Add(targetKey))
                    {
                        nextTargets.Add(relation.Target);
                    }

                    if (field.SelectionSet is not null && depth + 1 <= MaxDepth)
                    {
                        if (mappings.ContainsKey(targetKey))
                        {
                            pendingWork.Enqueue((targetKey, field.SelectionSet, depth + 1));
                        }
                        else if (visible.Count < MaxDatasets)
                        {
                            if (!deferredWork.TryGetValue(targetKey, out var deferredList))
                            {
                                deferredList = [];
                                deferredWork[targetKey] = deferredList;
                            }

                            deferredList.Add((field.SelectionSet, depth + 1));
                        }
                    }
                }
            }

            if (nextTargets.Count == 0 || visible.Count >= MaxDatasets)
            {
                break;
            }

            var visibleTargets = await filterVisible(nextTargets, ct).ConfigureAwait(false);
            foreach (var target in nextTargets)
            {
                if (!visibleTargets.Contains(target))
                {
                    continue;
                }

                if (visible.Count >= MaxDatasets)
                {
                    break;
                }

                var targetKey = Key(target);
                var resolvedMapping = await ResolveSeedAsync(
                    new Seed(target.Domain, target.TableName, target),
                    targetKey,
                    map,
                    hiddenColumnsOf,
                    visible,
                    mappings,
                    hidden,
                    ct).ConfigureAwait(false);

                if (resolvedMapping is not null && deferredWork.Remove(targetKey, out var readySelections))
                {
                    foreach (var (childSet, childDepth) in readySelections)
                    {
                        pendingWork.Enqueue((targetKey, childSet, childDepth));
                    }
                }
            }
        }

        return new GoldenQueryCallerView(visible, mappings, hidden, parsedDocuments);
    }

    private static async Task<GraphQlTableMapping?> ResolveSeedAsync(
        Seed seed,
        (string, string) key,
        IGraphQlCatalogMap? map,
        Func<TableIdentifier?, string, string, GraphQlTableMapping?, CancellationToken, Task<IReadOnlySet<string>?>> hiddenColumnsOf,
        HashSet<(string, string)> visible,
        Dictionary<(string, string), GraphQlTableMapping> mappings,
        Dictionary<(string, string), IReadOnlySet<string>> hidden,
        CancellationToken ct)
    {
        var mapping = seed.Mapping;
        if (mapping is null && map is not null && seed.Id is { } id)
        {
            mapping = await map.GetTableAsync(id, ct).ConfigureAwait(false);
        }

        var hiddenColumns = await hiddenColumnsOf(seed.Id, seed.Domain, seed.Table, mapping, ct).ConfigureAwait(false);
        if (hiddenColumns is null)
        {
            return null;
        }

        visible.Add(key);
        var byColumn = mapping?.Columns.ToDictionary(c => c.ColumnName, c => c, StringComparer.OrdinalIgnoreCase);
        hidden[key] = GoldenQueryService.BuildHiddenIdentifierSet(hiddenColumns, byColumn);
        if (mapping is not null)
        {
            mappings[key] = mapping;
        }

        return mapping;
    }

    private static void EnqueueOwnerRootSelections(
        List<GoldenQuery> ownerQueries,
        Dictionary<string, DocumentNode> parsedDocuments,
        (string, string) ownerKey,
        GraphQlTableMapping ownerMapping,
        string ownerTableName,
        Queue<((string Domain, string Table) DatasetKey, SelectionSetNode Set, int Depth)> pendingWork)
    {
        foreach (var query in ownerQueries)
        {
            if (!parsedDocuments.TryGetValue(query.QueryText, out var document))
            {
                continue;
            }

            foreach (var definition in document.Definitions)
            {
                if (definition is not OperationDefinitionNode { Operation: OperationType.Query } operation)
                {
                    continue;
                }

                foreach (var selection in operation.SelectionSet.Selections)
                {
                    if (selection is FieldNode { SelectionSet: { } rootSet } root &&
                        (string.Equals(root.Name.Value, ownerMapping.QueryField, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(root.Name.Value, query.TableName, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(root.Name.Value, ownerTableName, StringComparison.OrdinalIgnoreCase)))
                    {
                        pendingWork.Enqueue((ownerKey, rootSet, 1));
                    }
                }
            }
        }
    }

    /// <summary>The read context of this caller view.</summary>
    public GoldenQueryReadContext ToContext() => new(
        IsDatasetVisible: (d, t) => Datasets(d, t).Count > 0,
        HiddenIdentifiers: (d, t) => Datasets(d, t) is { Count: > 0 } datasets
            ? datasets.SelectMany(k => _hidden.GetValueOrDefault(k) ?? new HashSet<string>()).ToHashSet(StringComparer.OrdinalIgnoreCase)
            : null,
        ReferencedDatasets: Referenced);

    /// <summary>
    /// The datasets other than the owner that <paramref name="query"/> reaches; <c>null</c> when the entry cannot be proven safe (it does not parse,
    /// has fragments, selects a hidden field or reaches an invisible or unresolvable dataset). Stored entries are always verified: with a mapping of the owner by the full walk, without one only a flat selection is served.
    /// </summary>
    private IEnumerable<(string Domain, string Table)>? Referenced(GoldenQuery query)
    {
        // An entry without a schema that fits more than one dataset has no owner to resolve its relations with.
        var ownerKey = Datasets(query.Domain, query.DatasetName) is [var only] ? only : default;

        DocumentNode? document;
        if (_parsedDocuments is not null && _parsedDocuments.TryGetValue(query.QueryText, out var cachedDocument))
        {
            document = cachedDocument;
        }
        else
        {
            document = ParseDocument(query);
            if (document is null)
            {
                // Configured entries may be administrator-authored SQL: every table must be known and no hidden column named. Stored entries fail closed.
                return !query.FromStore && _sqlHidden.TryGetValue(query.QueryText, out var hiddenOfTables) && !GoldenQueryService.MentionsHiddenIdentifier(query, hiddenOfTables)
                    ? []
                    : null;
            }
        }

        if (!_mappings.TryGetValue(ownerKey, out var owner))
        {
            // Without a mapping of the owner no relation can be resolved: stored entries only allow flat selections.
            return !query.FromStore || IsFlatQuery(document) ? [] : null;
        }

        var reached = new Dictionary<(string, string), (string Domain, string Table)>();
        foreach (var definition in document.Definitions)
        {
            if (definition is not OperationDefinitionNode { Operation: OperationType.Query } operation)
            {
                return query.FromStore ? null : [];
            }

            foreach (var selection in operation.SelectionSet.Selections)
            {
                if (selection is not FieldNode root ||
                    !(string.Equals(root.Name.Value, owner.QueryField, StringComparison.OrdinalIgnoreCase) ||
                      string.Equals(root.Name.Value, query.TableName, StringComparison.OrdinalIgnoreCase)))
                {
                    return query.FromStore ? null : [];
                }

                var outcome = WalkArguments(ownerKey, root.Arguments, 1, reached);
                if (outcome == WalkOutcome.Ok)
                {
                    outcome = Walk(ownerKey, root.SelectionSet, 1, reached);
                }

                if (outcome == WalkOutcome.PolicyDenied)
                {
                    return null;
                }

                if (outcome == WalkOutcome.Unresolved)
                {
                    return query.FromStore ? null : [];
                }
            }
        }

        return reached.Values.ToList();
    }

    /// <summary>
    /// The entry as a GraphQL document, or null. A configured text with control or invisible characters is read in the cleaned form in which it
    /// is served; a stored entry is never repaired.
    /// </summary>
    private static DocumentNode? ParseDocument(GoldenQuery query)
    {
        return TryParse(query.QueryText) ?? (query.FromStore ? null : TryParse(GoldenQueryService.CleanedText(query.QueryText)));

        static DocumentNode? TryParse(string? text)
        {
            try
            {
                return string.IsNullOrWhiteSpace(text) ? null : Utf8GraphQLParser.Parse(text);
            }
            catch (Exception ex) when (ex is SyntaxException or ArgumentException or InvalidOperationException)
            {
                return null;
            }
        }
    }

    private static bool IsFlatQuery(DocumentNode document)
    {
        foreach (var definition in document.Definitions)
        {
            if (definition is not OperationDefinitionNode { Operation: OperationType.Query } operation)
            {
                return false;
            }

            foreach (var selection in operation.SelectionSet.Selections)
            {
                if (selection is not FieldNode { SelectionSet: { } fields } ||
                    fields.Selections.Any(f => f is not FieldNode { SelectionSet: null }))
                {
                    return false;
                }
            }
        }

        return true;
    }

    private enum WalkOutcome
    {
        Ok,
        Unresolved,
        PolicyDenied
    }

    private WalkOutcome Walk(
        (string, string) datasetKey,
        SelectionSetNode? set,
        int depth,
        Dictionary<(string, string), (string Domain, string Table)> reached)
    {
        if (set is null)
        {
            return WalkOutcome.Ok;
        }

        if (depth > MaxDepth || !_mappings.TryGetValue(datasetKey, out var mapping))
        {
            return WalkOutcome.Unresolved;
        }

        _hidden.TryGetValue(datasetKey, out var hiddenIds);
        foreach (var selection in set.Selections)
        {
            if (selection is not FieldNode field)
            {
                return WalkOutcome.Unresolved;
            }

            var name = field.Name.Value;
            if (string.Equals(name, "__typename", StringComparison.Ordinal))
            {
                continue;
            }

            var column = mapping.Columns.FirstOrDefault(c =>
                string.Equals(c.Field, name, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));
            if (column is not null)
            {
                if (hiddenIds is not null && (hiddenIds.Contains(name) || hiddenIds.Contains(column.ColumnName) || hiddenIds.Contains(column.Field)))
                {
                    return WalkOutcome.PolicyDenied;
                }

                continue;
            }

            var relation = mapping.Relations.FirstOrDefault(r => string.Equals(r.Field, name, StringComparison.OrdinalIgnoreCase));
            if (relation is null)
            {
                return WalkOutcome.Unresolved;
            }

            var targetKey = Key(relation.Target);
            if (!_visible.Contains(targetKey))
            {
                return WalkOutcome.PolicyDenied;
            }

            if (!_mappings.ContainsKey(targetKey))
            {
                return WalkOutcome.Unresolved;
            }

            reached[targetKey] = (relation.Target.Domain, relation.Target.TableName);
            var childOutcome = WalkArguments(targetKey, field.Arguments, depth + 1, reached);
            if (childOutcome == WalkOutcome.Ok)
            {
                childOutcome = Walk(targetKey, field.SelectionSet, depth + 1, reached);
            }

            if (childOutcome != WalkOutcome.Ok)
            {
                return childOutcome;
            }
        }

        return WalkOutcome.Ok;
    }

    private WalkOutcome WalkArguments(
        (string, string) datasetKey,
        IReadOnlyList<ArgumentNode> arguments,
        int depth,
        Dictionary<(string, string), (string Domain, string Table)> reached)
    {
        foreach (var argument in arguments)
        {
            var outcome = WalkValue(datasetKey, argument.Value, depth, reached);
            if (outcome != WalkOutcome.Ok)
            {
                return outcome;
            }
        }

        return WalkOutcome.Ok;
    }

    /// <summary>
    /// Walks an inline argument value (filter, order) over the relation mapping: a name that is a column is checked against the hidden identifiers,
    /// a relation name reaches its target dataset, any other name (and, or, not, operators) is followed in the same dataset.
    /// </summary>
    private WalkOutcome WalkValue(
        (string, string) datasetKey,
        IValueNode value,
        int depth,
        Dictionary<(string, string), (string Domain, string Table)> reached)
    {
        if (value is ListValueNode list)
        {
            foreach (var item in list.Items)
            {
                var itemOutcome = WalkValue(datasetKey, item, depth, reached);
                if (itemOutcome != WalkOutcome.Ok)
                {
                    return itemOutcome;
                }
            }

            return WalkOutcome.Ok;
        }

        if (value is not ObjectValueNode obj)
        {
            return WalkOutcome.Ok;
        }

        if (depth > MaxDepth || !_mappings.TryGetValue(datasetKey, out var mapping))
        {
            return WalkOutcome.Unresolved;
        }

        _hidden.TryGetValue(datasetKey, out var hiddenIds);
        foreach (var member in obj.Fields)
        {
            var name = member.Name.Value;
            var targetKey = datasetKey;
            var column = mapping.Columns.FirstOrDefault(c =>
                string.Equals(c.Field, name, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c.ColumnName, name, StringComparison.OrdinalIgnoreCase));
            if (column is not null)
            {
                if (hiddenIds is not null && (hiddenIds.Contains(name) || hiddenIds.Contains(column.ColumnName) || hiddenIds.Contains(column.Field)))
                {
                    return WalkOutcome.PolicyDenied;
                }
            }
            else if (mapping.Relations.FirstOrDefault(r => string.Equals(r.Field, name, StringComparison.OrdinalIgnoreCase)) is { } relation)
            {
                targetKey = Key(relation.Target);
                if (!_visible.Contains(targetKey))
                {
                    return WalkOutcome.PolicyDenied;
                }

                if (!_mappings.ContainsKey(targetKey))
                {
                    return WalkOutcome.Unresolved;
                }

                reached[targetKey] = (relation.Target.Domain, relation.Target.TableName);
            }

            var memberOutcome = WalkValue(targetKey, member.Value, depth + 1, reached);
            if (memberOutcome != WalkOutcome.Ok)
            {
                return memberOutcome;
            }
        }

        return WalkOutcome.Ok;
    }

    /// <summary>The visible datasets that a name stands for: the one of <c>schema.table</c>, or every one with the table name.</summary>
    private List<(string Domain, string Name)> Datasets(string domain, string name)
    {
        var key = Key(domain, name);
        return _visible.Contains(key) ? [key]
            : name.Contains('.', StringComparison.Ordinal) ? []
            : [.. _visible.Where(k => k.Item1 == key.Item1 && k.Item2.EndsWith("." + key.Item2, StringComparison.Ordinal)).OrderBy(static k => k.Item2, StringComparer.Ordinal)];
    }

    private static (string, string) Key(Seed seed) => seed.Id is { } id ? Key(id) : Key(seed.Domain, seed.Table);

    private static (string, string) Key(TableIdentifier table) => Key(table.Domain, $"{table.Schema}.{table.TableName}");

    private static (string, string) Key(string domain, string name) => (domain.ToLowerInvariant(), name.ToLowerInvariant());

    private sealed class SelectionWorkComparer : IEqualityComparer<((string Domain, string Table) Key, SelectionSetNode Set)>
    {
        public static SelectionWorkComparer Instance { get; } = new();

        public bool Equals(((string Domain, string Table) Key, SelectionSetNode Set) x, ((string Domain, string Table) Key, SelectionSetNode Set) y) =>
            string.Equals(x.Key.Domain, y.Key.Domain, StringComparison.Ordinal) &&
            string.Equals(x.Key.Table, y.Key.Table, StringComparison.Ordinal) &&
            ReferenceEquals(x.Set, y.Set);

        public int GetHashCode(((string Domain, string Table) Key, SelectionSetNode Set) obj) =>
            HashCode.Combine(
                StringComparer.Ordinal.GetHashCode(obj.Key.Domain),
                StringComparer.Ordinal.GetHashCode(obj.Key.Table),
                RuntimeHelpers.GetHashCode(obj.Set));
    }
}

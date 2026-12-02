namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

[Collection("CatalogRelation")]
public sealed class CatalogGraphQlScale4500StabilityTests
{
    public sealed class Query
    {
        public string Ping() => "pong";
    }

    private const int ScaleTableCount = 4516;
    private const int ScaleRelationCount = 11815;

    [Fact]
    public async Task UnchangedCatalog_At4516TablesAnd11815Relations_ReportsChangedFalseAcrossChecks_AndUsesMaxPageSize()
    {
        var (tables, relations) = BuildLargeCatalog(ScaleTableCount, ScaleRelationCount);
        var store = new ScaleCatalogStore(tables, relations, new CatalogVersion(13345, 44726));
        var time = new FakeTimeProvider();
        var versionProvider = new FakeVersionProvider(store);
        using var snapshotProvider = new CatalogSnapshotProvider(store.GovernanceRepo, versionProvider, timeProvider: time);
        await snapshotProvider.RefreshAsync();

        // Snapshot refresh should page at MaxLimit (500 -> 10 queries for 4,516 tables, not 46).
        store.QueryTablesCallCount.ShouldBe(10);
        store.ObservedQueryLimits.ShouldAllBe(l => l == CatalogTableQuery.MaxLimit);

        using var module = new CatalogGraphQlTypeModule(
            store,
            store,
            versionProvider: versionProvider,
            snapshotProvider: snapshotProvider,
            timeProvider: time);

        var executorProvider = new ServiceCollection()
            .AddGraphQLServer()
            .AddQueryType<Query>()
            .AddTypeModule(_ => module)
            .Services
            .BuildServiceProvider()
            .GetRequiredService<IRequestExecutorProvider>();

        var rebuildEvents = 0;
        module.TypesChanged += (_, _) => Interlocked.Increment(ref rebuildEvents);

        var executor = await executorProvider.GetExecutorAsync();
        executor.Schema.Types.ContainsName("erp_dbo_t0000").ShouldBeTrue();
        var baselineQueries = store.QueryTablesCallCount;

        // Advance minute-by-minute across 15 minutes (spanning FullCheckBackstopInterval of 10 minutes).
        for (var minute = 1; minute <= 15; minute++)
        {
            time.Advance(TimeSpan.FromMinutes(1));
            var changed = await module.CheckForCatalogChangesAsync(fromTimer: true, forceFull: false);
            changed.ShouldBeFalse($"Unchanged catalog must report changed=False at minute {minute}.");
        }

        rebuildEvents.ShouldBe(0);
        // Backstop triggered once after 10 minutes using MaxLimit (10 pages for 4,516 tables).
        (store.QueryTablesCallCount - baselineQueries).ShouldBe(10);
        store.ObservedQueryLimits.ShouldAllBe(l => l == CatalogTableQuery.MaxLimit);
    }

    [Fact]
    public async Task GenuineCatalogChange_At4516Tables_ReportsChangedTrue_AndRebuildsUsingSnapshot()
    {
        var (tables, relations) = BuildLargeCatalog(ScaleTableCount, ScaleRelationCount);
        var store = new ScaleCatalogStore(tables, relations, new CatalogVersion(13345, 44726));
        var time = new FakeTimeProvider();
        var versionProvider = new FakeVersionProvider(store);
        using var snapshotProvider = new CatalogSnapshotProvider(store.GovernanceRepo, versionProvider, timeProvider: time);
        await snapshotProvider.RefreshAsync();

        using var module = new CatalogGraphQlTypeModule(
            store,
            store,
            versionProvider: versionProvider,
            snapshotProvider: snapshotProvider,
            timeProvider: time);

        var typesChangedCount = 0;
        module.TypesChanged += (_, _) => Interlocked.Increment(ref typesChangedCount);

        await module.CreateTypesAsync(null!, CancellationToken.None);

        // Add one table and bump the catalog version -> change check should use snapshot and report changed=True.
        var added = MakeTable(ScaleTableCount);
        store.AddTable(added, new CatalogVersion(13346, 44727));
        await snapshotProvider.RefreshAsync();
        var queryCountBeforeCheck = store.QueryTablesCallCount;

        time.Advance(TimeSpan.FromMinutes(1));
        var changed = await module.CheckForCatalogChangesAsync(fromTimer: true, forceFull: false);
        changed.ShouldBeTrue();
        typesChangedCount.ShouldBe(1);

        // Snapshot-backed change check must not perform a 46-page DB scan.
        store.QueryTablesCallCount.ShouldBe(queryCountBeforeCheck);

        var rebuiltMembers = await module.CreateTypesAsync(null!, CancellationToken.None);
        rebuiltMembers.ShouldNotBeEmpty();
        module.GetTableMetadataForField($"erp_dbo_t{ScaleTableCount:D4}").ShouldNotBeNull();

        // Subsequent checks at the new version must report changed=False.
        time.Advance(TimeSpan.FromMinutes(1));
        (await module.CheckForCatalogChangesAsync(fromTimer: true, forceFull: false)).ShouldBeFalse();
    }

    private static (List<TableMetadata> Tables, List<TableRelation> Relations) BuildLargeCatalog(int tableCount, int relationCount)
    {
        var tables = new List<TableMetadata>(tableCount);
        for (var i = 0; i < tableCount; i++)
        {
            tables.Add(MakeTable(i));
        }

        var relations = new List<TableRelation>(relationCount);
        for (var i = 0; i < relationCount; i++)
        {
            var parentIdx = i % (tableCount - 1);
            var childIdx = (parentIdx + 1 + (i / (tableCount - 1))) % tableCount;
            if (childIdx == parentIdx)
            {
                childIdx = (parentIdx + 1) % tableCount;
            }

            relations.Add(new TableRelation
            {
                Id = new Guid(i + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1),
                ParentTableIdentifier = tables[parentIdx].Identifier,
                ChildTableIdentifier = tables[childIdx].Identifier,
                RelationName = $"rel_{i}",
                Cardinality = RelationCardinality.OneToMany,
                JoinKeysParent = ["id"],
                JoinKeysChild = ["parent_id"]
            });
        }

        return (tables, relations);
    }

    private static TableMetadata MakeTable(int index)
    {
        var name = $"t{index:D4}";
        return new TableMetadata
        {
            Identifier = new TableIdentifier("erp", "dbo", name),
            Table = new Table
            {
                Id = new Guid(index + 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                SourceName = "erp",
                SourceType = "PostgreSql",
                SchemaName = "dbo",
                TableName = name,
                IsActive = true,
                DataSourceType = DataSourceType.Sql
            },
            Columns =
            [
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "id", DataType = "integer" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "parent_id", DataType = "integer" },
                new TableColumn { Id = Guid.NewGuid(), ColumnName = "amount", DataType = "decimal" }
            ],
            PrimaryKeyColumns = ["id"]
        };
    }

    private sealed class FakeVersionProvider(ScaleCatalogStore store) : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) =>
            ValueTask.FromResult(store.Version);

        public Task<string> GetVersionAsync(CancellationToken ct = default) =>
            Task.FromResult(store.Version.Formatted);
    }

    private sealed class ScaleCatalogStore : ITableMetadataRepository, ITableRelationRepository
    {
        private readonly List<TableMetadata> _tables;
        private readonly List<TableRelation> _relations;
        private readonly List<int> _observedLimits = [];
        private int _queryTablesCalls;

        public ScaleCatalogStore(List<TableMetadata> tables, List<TableRelation> relations, CatalogVersion version)
        {
            _tables = tables.OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
                .ToList();
            _relations = relations;
            Version = version;
            GovernanceRepo = GovernanceProxy.Create(this);
        }

        public CatalogVersion Version { get; private set; }
        public IGovernanceRepository GovernanceRepo { get; }
        public int QueryTablesCallCount => Volatile.Read(ref _queryTablesCalls);
        public IReadOnlyList<int> ObservedQueryLimits { get { lock (_observedLimits) return _observedLimits.ToArray(); } }
        public bool BulkRelationsAuthoritative => true;

        public void AddTable(TableMetadata table, CatalogVersion nextVersion)
        {
            _tables.Add(table);
            _tables.Sort(static (a, b) => CatalogTableCursor.Compare(a.Identifier, b.Identifier));
            Version = nextVersion;
        }

        public Task<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) =>
            Task.FromResult(Version);

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            Interlocked.Increment(ref _queryTablesCalls);
            var limit = query.EffectiveLimit;
            lock (_observedLimits)
            {
                _observedLimits.Add(limit);
            }

            query.EnsureValid(out _, out _, out _, out var after);
            var start = 0;
            if (after is { } afterId)
            {
                while (start < _tables.Count && CatalogTableCursor.Compare(_tables[start].Identifier, afterId) <= 0)
                {
                    start++;
                }
            }

            var take = Math.Min(limit, _tables.Count - start);
            var items = _tables.GetRange(start, take);
            var nextAfter = start + take < _tables.Count && items.Count > 0
                ? CatalogTableCursor.Encode(items[^1].Identifier)
                : null;
            return Task.FromResult(new CatalogTablePage(items, nextAfter));
        }

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_tables);

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_tables.FirstOrDefault(t => t.Identifier.Equals(table)));

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            Task.FromResult(metadata);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<TableRelation>> GetAllRelationsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableRelation>>(_relations);

        public Task<IReadOnlyList<TableRelation>> GetRelationsForTableAsync(TableIdentifier parentTable, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableRelation>>([]);

        public Task<RelationWriteResult> CreateRelationAsync(TableRelation relation, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> SetRelationCrossDataSourceOptInAsync(Guid relationId, bool allowCrossDataSource, CancellationToken ct = default) =>
            throw new NotSupportedException();

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1852:Seal internal types", Justification = "DispatchProxy base type must be unsealed.")]
        public class GovernanceProxy : DispatchProxy
        {
            private ScaleCatalogStore? _target;

            public static IGovernanceRepository Create(ScaleCatalogStore target)
            {
                var proxy = Create<IGovernanceRepository, GovernanceProxy>();
                ((GovernanceProxy)(object)proxy)._target = target;
                return proxy;
            }

            protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) =>
                targetMethod?.Name switch
                {
                    nameof(IGovernanceRepository.QueryTablesAsync) => _target!.QueryTablesAsync((CatalogTableQuery)args![0]!, (CancellationToken)args[1]!),
                    nameof(IGovernanceRepository.GetAllRelationsAsync) => _target!.GetAllRelationsAsync((CancellationToken)args![0]!),
                    nameof(IGovernanceRepository.GetCatalogVersionAsync) => _target!.GetCatalogVersionAsync((CancellationToken)args![0]!),
                    _ => throw new NotSupportedException(targetMethod?.Name)
                };
        }
    }
}

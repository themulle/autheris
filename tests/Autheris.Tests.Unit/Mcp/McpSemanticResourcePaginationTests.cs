namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Keyset-paged semantic resource listing: each page queries only a bounded slice of catalog tables and invokes
/// <see cref="IAccessDecisionPoint.DecideManyAsync"/> only for the tables needed for that page, avoiding O(N^2) work.
/// </summary>
[Trait("Category", "Security")]
public sealed class McpSemanticResourcePaginationTests
{
    private const string UserSid = "S-1-5-21-MCP-PAGER";

    private static ClaimsPrincipal User() =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, UserSid)], "MCP"));

    private static TableMetadata MakeTable(string domain, string schema, string name, int documentedColumns)
    {
        var id = new TableIdentifier(domain, schema, name);
        var cols = Enumerable.Range(0, documentedColumns)
            .Select(i => new TableColumn { ColumnName = $"col_{i:D2}", DataType = "varchar", Description = $"Desc {i}" })
            .ToList();
        return new TableMetadata
        {
            Identifier = id,
            Table = new Table { TableName = name, SchemaName = schema, SourceName = domain, SourceType = "PostgreSQL", IsActive = true },
            Columns = cols
        };
    }

    private static Consent Allow(TableIdentifier id) => new()
    {
        TableIdentifier = id,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(UserSid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(1)
    };

    private static SemanticMcpCompiler CreateCompiler(
        MutableMetadataRepository repo,
        CountingDecisionPoint pdp,
        IConsentRepository consents,
        ICatalogVisibilityService? visibility = null) =>
        new(
            repo,
            NullLogger<SemanticMcpCompiler>.Instance,
            consentRepo: consents,
            options: Options.Create(new GatewayOptions()),
            catalogVisibility: visibility ?? new AllowListedVisibilityService(repo),
            decisionPoint: pdp);

    [Fact]
    public async Task ResourcesList_DoesNotEvaluatePdpForWholeCatalog_OnEachPage()
    {
        // 120 tables * (1 glossary + 5 column docs) = 720 semantic resources.
        var tables = Enumerable.Range(0, 120)
            .Select(i => MakeTable("sales", "public", $"t_{i:D3}", documentedColumns: 5))
            .ToList();
        var repo = new MutableMetadataRepository(tables);
        var consents = new StaticConsentRepository(tables.Select(t => Allow(t.Identifier)).ToList());
        var pdp = new CountingDecisionPoint();
        var compiler = CreateCompiler(repo, pdp, consents);

        const int pageSize = 10;
        var first = await compiler.ListSemanticResourceUrisAsync(User(), pageSize: pageSize);

        first.Items.Count.ShouldBe(pageSize);
        first.NextCursor.ShouldNotBeNull();
        // With 6 items/table, 2 tables yield 12 items >= 10; PDP is evaluated only on that slice, never 120 tables.
        pdp.TotalObjectsEvaluated.ShouldBeLessThanOrEqualTo(pageSize);
        pdp.TotalObjectsEvaluated.ShouldBe(2);
        repo.GetAllCalls.ShouldBe(0);
    }

    [Fact]
    public async Task ResourcesList_FullTraversal_IsLinearInCatalogSize_NotQuadratic()
    {
        const int tableCount = 80;
        const int docsPerTable = 4; // 5 items/table -> 400 items total
        var tables = Enumerable.Range(0, tableCount)
            .Select(i => MakeTable("sales", "public", $"t_{i:D3}", documentedColumns: docsPerTable))
            .ToList();
        var repo = new MutableMetadataRepository(tables);
        var consents = new StaticConsentRepository(tables.Select(t => Allow(t.Identifier)).ToList());
        var pdp = new CountingDecisionPoint();
        var compiler = CreateCompiler(repo, pdp, consents);

        const int pageSize = 15; // 3 tables per page cleanly
        var collected = new List<string>();
        string? cursor = null;
        var pageCount = 0;

        do
        {
            var before = pdp.TotalObjectsEvaluated;
            var page = await compiler.ListSemanticResourceUrisAsync(User(), cursor, pageSize);
            var evaluatedThisPage = pdp.TotalObjectsEvaluated - before;

            evaluatedThisPage.ShouldBeLessThanOrEqualTo(pageSize);
            collected.AddRange(page.Items.Select(i => i.Uri));
            cursor = page.NextCursor;
            pageCount++;
        }
        while (cursor is not null);

        pageCount.ShouldBe((tableCount * (1 + docsPerTable) + pageSize - 1) / pageSize);
        collected.Count.ShouldBe(tableCount * (1 + docsPerTable));
        collected.Distinct(StringComparer.Ordinal).Count().ShouldBe(collected.Count);
        pdp.TotalObjectsEvaluated.ShouldBe(tableCount);
        repo.GetAllCalls.ShouldBe(0);
    }

    [Fact]
    public async Task ResourcesList_SingleLargeTable_SplitsAcrossMultiplePages_WithExactSlices()
    {
        // 1 table with 15 documented columns = 16 items total.
        var table = MakeTable("sales", "public", "wide_orders", documentedColumns: 15);
        var repo = new MutableMetadataRepository([table]);
        var consents = new StaticConsentRepository([Allow(table.Identifier)]);
        var pdp = new CountingDecisionPoint();
        var compiler = CreateCompiler(repo, pdp, consents);

        var collected = new List<string>();
        string? cursor = null;
        var sizes = new List<int>();
        do
        {
            var page = await compiler.ListSemanticResourceUrisAsync(User(), cursor, pageSize: 5);
            sizes.Add(page.Items.Count);
            collected.AddRange(page.Items.Select(i => i.Uri));
            cursor = page.NextCursor;
        }
        while (cursor is not null);

        sizes.ShouldBe([5, 5, 5, 1]);
        collected.Count.ShouldBe(16);
        collected.Distinct(StringComparer.Ordinal).Count().ShouldBe(16);
        pdp.TotalObjectsEvaluated.ShouldBe(4); // 1 table per page slice
    }

    [Fact]
    public async Task ResourcesList_KeysetCursor_RemainsStableAcrossCatalogInsertionsAndDeletions()
    {
        var initial = Enumerable.Range(0, 6)
            .Select(i => MakeTable("sales", "public", $"t_{i:D2}0", documentedColumns: 1)) // 2 items each -> 12 items
            .ToList();
        var repo = new MutableMetadataRepository(initial);
        var consents = new StaticConsentRepository(initial.Select(t => Allow(t.Identifier)).ToList());
        var pdp = new CountingDecisionPoint();
        var compiler = CreateCompiler(repo, pdp, consents);

        // Page 1 returns t_000 (2) + t_010 (2) = 4 items; cursor points to t_010 (skip=0).
        var page1 = await compiler.ListSemanticResourceUrisAsync(User(), pageSize: 4);
        page1.Items.Select(i => i.Uri).ShouldBe(
        [
            "glossary://sales/public/t_000",
            "dbt://models/sales/public/t_000/columns/col_00/docs",
            "glossary://sales/public/t_010",
            "dbt://models/sales/public/t_010/columns/col_00/docs"
        ]);
        page1.NextCursor.ShouldNotBeNull();

        // Mutate catalog before the cursor: remove t_000 and insert t_005 (sorts before t_010).
        repo.Remove(initial[0].Identifier);
        var insertedBefore = MakeTable("sales", "public", "t_005", documentedColumns: 1);
        repo.Add(insertedBefore);
        consents.Add(Allow(insertedBefore.Identifier));

        // Page 2 resumes strictly after t_010: t_010 is NOT repeated, and t_020 is NOT skipped.
        var page2 = await compiler.ListSemanticResourceUrisAsync(User(), page1.NextCursor, pageSize: 4);
        page2.Items.Select(i => i.Uri).ShouldBe(
        [
            "glossary://sales/public/t_020",
            "dbt://models/sales/public/t_020/columns/col_00/docs",
            "glossary://sales/public/t_030",
            "dbt://models/sales/public/t_030/columns/col_00/docs"
        ]);
    }

    [Fact]
    public async Task ResourcesList_HiddenColumnsInFirstSlice_StillFillsPageWithinBudget()
    {
        var tables = Enumerable.Range(0, 20)
            .Select(i => MakeTable("sales", "public", $"t_{i:D2}", documentedColumns: 4))
            .ToList();
        var repo = new MutableMetadataRepository(tables);
        var consents = new StaticConsentRepository(tables.Select(t => Allow(t.Identifier)).ToList());
        // Hide all columns on every table -> each table yields only 1 glossary item.
        var pdp = new CountingDecisionPoint(hideAllColumns: true);
        var compiler = CreateCompiler(repo, pdp, consents);

        const int pageSize = 5;
        var page = await compiler.ListSemanticResourceUrisAsync(User(), pageSize: pageSize);

        page.Items.Count.ShouldBe(pageSize);
        page.NextCursor.ShouldNotBeNull();
        pdp.TotalObjectsEvaluated.ShouldBe(pageSize);
    }

    private sealed class CountingDecisionPoint(bool hideAllColumns = false) : IAccessDecisionPoint
    {
        private int _totalObjects;
        public int TotalObjectsEvaluated => Volatile.Read(ref _totalObjects);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            AccessOperation operation,
            AccessTransport transport,
            CancellationToken ct = default)
        {
            Interlocked.Add(ref _totalObjects, objects.Count);
            IReadOnlyList<TableAccessDecision> decisions = objects
                .Select(t => new TableAccessDecision(
                    t.Identifier,
                    true,
                    t.Columns.ToDictionary(c => c.ColumnName, _ => hideAllColumns ? ColumnAccessLevel.Mask : ColumnAccessLevel.Clear, StringComparer.OrdinalIgnoreCase),
                    null,
                    [],
                    false)
                {
                    HiddenCatalogTextColumns = hideAllColumns
                        ? new HashSet<string>(t.Columns.Select(c => c.ColumnName), StringComparer.OrdinalIgnoreCase)
                        : null
                })
                .ToList();
            return ValueTask.FromResult(decisions);
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class MutableMetadataRepository(IEnumerable<TableMetadata> initial) : ITableMetadataRepository
    {
        private readonly List<TableMetadata> _tables = [.. initial];
        private int _getAllCalls;
        public int GetAllCalls => Volatile.Read(ref _getAllCalls);

        public void Add(TableMetadata table) => _tables.Add(table);
        public void Remove(TableIdentifier id) => _tables.RemoveAll(t => t.Identifier == id);

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_tables.FirstOrDefault(t => t.Identifier == table));

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default)
        {
            Interlocked.Increment(ref _getAllCalls);
            throw new InvalidOperationException("ListSemanticResourceUrisAsync must not read the whole catalog.");
        }

        public Task<IReadOnlyList<TableMetadata>> GetTablesAsync(IReadOnlyCollection<TableIdentifier> identifiers, CancellationToken ct = default)
        {
            var wanted = identifiers.ToHashSet();
            return Task.FromResult<IReadOnlyList<TableMetadata>>(_tables.Where(t => wanted.Contains(t.Identifier)).ToList());
        }

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            query.EnsureValid(out var domain, out var schema, out var namePrefix, out var after);
            var limit = query.EffectiveLimit;
            var matched = _tables
                .Where(t => query.IncludeInactive || t.Table.IsActive)
                .Where(t => domain is null || string.Equals(t.Identifier.Domain, domain, StringComparison.OrdinalIgnoreCase))
                .Where(t => schema is null || string.Equals(t.Identifier.Schema, schema, StringComparison.OrdinalIgnoreCase))
                .Where(t => namePrefix is null || t.Identifier.TableName.StartsWith(namePrefix, StringComparison.OrdinalIgnoreCase))
                .Where(t => after is null || CatalogTableCursor.Compare(t.Identifier, after.Value) > 0)
                .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
                .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
                .Take(limit + 1)
                .ToList();

            var hasMore = matched.Count > limit;
            var items = hasMore ? matched.Take(limit).ToList() : matched;
            var nextAfter = hasMore ? CatalogTableCursor.Encode(items[^1].Identifier) : null;
            return Task.FromResult(new CatalogTablePage(items, nextAfter));
        }

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            Task.FromResult(metadata);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table,
            IReadOnlyList<string> primaryKey,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class StaticConsentRepository(IEnumerable<Consent> initial) : IConsentRepository
    {
        private readonly List<Consent> _consents = [.. initial];
        public void Add(Consent consent) => _consents.Add(consent);

        public Task<IReadOnlyList<Consent>> GetActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, TableIdentifier table, DateTimeOffset atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>(_consents.Where(c => c.TableIdentifier == table).ToList());

        public Task<IReadOnlyList<Consent>> GetAllActiveConsentsForSubjectsAsync(IEnumerable<Sid> subjects, IEnumerable<string>? roles, DateTimeOffset? atTime, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<Consent>>(_consents.ToList());

        public Task<Consent> CreateConsentAsync(Consent consent, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<Consent?> GetConsentByIdAsync(Guid consentId, CancellationToken ct = default) => throw new NotSupportedException();
        public Task RevokeConsentAsync(Guid consentId, Sid revokedBySid, string reason, ConsentRevocationAuthority authority, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<Consent>> GetExpiringConsentsAsync(DateTimeOffset threshold, int maxResults = 1000, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<IReadOnlyList<Consent>> GetActiveSystemConsentsAsync(SystemConsentOwner owner, DateTimeOffset atTime, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<Consent>>([]);
        public Task<bool> RevokeSystemConsentAsync(Guid consentId, SystemConsentOwner owner, Sid revokedBySid, string reason, CancellationToken ct = default) => Task.FromResult(false);
        public Task<Autheris.Application.Governance.Paging.ConsentPage> GetConsentPageAsync(Autheris.Application.Governance.Paging.ConsentPageQuery query, CancellationToken ct = default) => throw new NotSupportedException();
        public Task ReplaceConsentsAsync(IReadOnlyList<Guid> revokeConsentIds, IReadOnlyList<Consent> create, Sid actor, string reason, ConsentRevocationAuthority authority, IReadOnlyList<AuditLogEntry>? auditEntries = null, CancellationToken ct = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<Consent>> GetActiveGrantsForSubjectsAsync(IReadOnlyCollection<Sid> subjects, DateTimeOffset atTime, int maxResults, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<bool> RevokeSystemConsentByIdAsync(Guid consentId, Sid revokedBySid, string reason, SystemRevocationKind kind = SystemRevocationKind.Revoked, Guid? renewedConsentId = null, CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class AllowListedVisibilityService(MutableMetadataRepository repo) : ICatalogVisibilityService
    {
        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public async ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default)
        {
            var found = await repo.GetTablesAsync(candidates, ct).ConfigureAwait(false);
            return found.Select(t => t.Identifier).ToHashSet();
        }

        public ValueTask<CatalogVisibleBatch> FindVisibleManyAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

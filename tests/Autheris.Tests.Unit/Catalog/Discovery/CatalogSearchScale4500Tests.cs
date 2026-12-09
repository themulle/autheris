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
using Autheris.Application.Catalog.Visibility;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Policy.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Catalog;
using Autheris.Tests.Unit.Policy.Pdp;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

public sealed class CatalogSearchScale4500Tests
{
    private static readonly TenantId Tenant = new("tenant-a");
    private const string UserSid = "S-1-5-21-1411-1001";
    private const string GroupSid = "S-1-5-21-1411-2001";

    private static readonly string Shared2100CharSourceDescription =
        "ERP SQL Server source description: tables follow the pattern ttdsls400184 for table tdsls400 "
        + "of company 184 and tccom100184 for table tccom100. Shared narrative keyword: company_shared_narrative. "
        + new string('x', 1900);

    [Fact]
    [Trait("Category", "Security")]
    public async Task ListObjects_WithSearchAndAccessStatusGranted_At5000TablesAnd4100GroupGrants_ReturnsDirectHitsFast_AndEnforcesVisibility()
    {
        var harness = await ScaleHarness.CreateAsync(tableCount: 5000, sharedSourceCount: 4040, directMatchCount: 6);
        var caller = BuildCallerPrincipal();

        // Warm the #1044 access view cache with an initial granted search.
        var warmupResult = await harness.Reader.ListObjectsAsync(
            caller,
            Tenant,
            new ExternalCatalogListQuery(Q: "tdsls400", AccessStatus: "granted", PageSize: 50));
        warmupResult.IsSuccess.ShouldBeTrue();
        warmupResult.Value!.TotalCount.ShouldBe(6);
        warmupResult.Value.Items.Count.ShouldBe(6);
        warmupResult.Value.Items.Select(static i => i.Name).ShouldAllBe(n => n.StartsWith("ttdsls400", StringComparison.OrdinalIgnoreCase));
        var decisionsAfterWarmup = harness.Pdp.AllowCheckCalls;
        var projectionsAfterWarmup = harness.Pdp.FullOperationBatchCalls;

        // Second request reuses #1044 cached access view and excludes the 4,034 shared-source-text hits.
        var swDirect = Stopwatch.StartNew();
        var directResult = await harness.Reader.ListObjectsAsync(
            caller,
            Tenant,
            new ExternalCatalogListQuery(Q: "tdsls400", AccessStatus: "granted", PageSize: 50));
        swDirect.Stop();

        directResult.IsSuccess.ShouldBeTrue();
        directResult.Value!.TotalCount.ShouldBe(6);
        directResult.Value.Items.Count.ShouldBe(6);
        harness.Pdp.AllowCheckCalls.ShouldBe(decisionsAfterWarmup, "cached #1044 access view must avoid re-deciding 4,100+ grants");
        swDirect.ElapsedMilliseconds.ShouldBeLessThan(2000);

        // Source-only query (0 direct matches, 4,040 tables sharing source_description) still returns granted hits
        // and only projects the returned 50-item page (never all 4,040 matches).
        var swSourceOnly = Stopwatch.StartNew();
        var sourceOnlyResult = await harness.Reader.ListObjectsAsync(
            caller,
            Tenant,
            new ExternalCatalogListQuery(Q: "company_shared_narrative", AccessStatus: "granted", PageSize: 50));
        swSourceOnly.Stop();

        sourceOnlyResult.IsSuccess.ShouldBeTrue();
        sourceOnlyResult.Value!.TotalCount.ShouldBe(4040);
        sourceOnlyResult.Value.Items.Count.ShouldBe(50);
        harness.Pdp.AllowCheckCalls.ShouldBe(decisionsAfterWarmup);
        (harness.Pdp.FullOperationBatchCalls - projectionsAfterWarmup).ShouldBeLessThanOrEqualTo(50);
        swSourceOnly.ElapsedMilliseconds.ShouldBeLessThan(2000);

        // Security: a hidden/denied column ("secret_salary") on a granted column-restricted table must NOT match.
        var restrictedResult = await harness.Reader.ListObjectsAsync(
            caller,
            Tenant,
            new ExternalCatalogListQuery(Q: "secret_salary", AccessStatus: "granted", PageSize: 50));
        restrictedResult.IsSuccess.ShouldBeTrue();
        restrictedResult.Value!.TotalCount.ShouldBe(0);
        restrictedResult.Value.Items.ShouldBeEmpty();

        // Security: ungranted table ("isolated_ungranted_xyz") must NOT appear under accessStatus=granted.
        var ungrantedResult = await harness.Reader.ListObjectsAsync(
            caller,
            Tenant,
            new ExternalCatalogListQuery(Q: "isolated_ungranted_xyz", AccessStatus: "granted", PageSize: 50));
        ungrantedResult.IsSuccess.ShouldBeTrue();
        ungrantedResult.Value!.TotalCount.ShouldBe(0);
        ungrantedResult.Value.Items.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ContainerVisibilitySnapshot_With1000DistinctAndDuplicates_DoesNotWarnPrematurely_AndCapsAtBound()
    {
        var domains = new FakeContainerDomainRepository();
        using var epochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }));
        var consents = new FakeDiscoveryConsentRepository();
        var now = DateTimeOffset.UtcNow;

        for (var i = 0; i < 1000; i++)
        {
            var id = new TableIdentifier("erp", "dbo", $"t{i:D4}");
            consents.Active.Add(AllowConsent(id, GroupSid, now));
        }

        // Duplicate grant on an already-recorded table + denied consent must not trigger a false truncation warning.
        consents.Active.Add(AllowConsent(new TableIdentifier("erp", "dbo", "t0000"), UserSid, now));
        consents.Active.Add(new Consent
        {
            Id = Guid.NewGuid(),
            GranteeSid = new Sid(GroupSid),
            TenantId = Tenant,
            TableIdentifier = new TableIdentifier("erp", "dbo", "t9999"),
            GrantKind = PermissionGrantKind.Data,
            Effect = ConsentEffect.Deny,
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(30)
        });

        var logger = new ListLogger<ContainerVisibilitySnapshotProvider>();
        using var provider = new ContainerVisibilitySnapshotProvider(
            domains,
            new FakeCatalogGrantRepository(),
            consents,
            new FakeGovernanceCapabilities(),
            epochs,
            accessPolicy: Options.Create(new AccessPolicyOptions { MaxTablesPerAssignment = 1000 }),
            logger: logger);

        var caller = BuildCallerPrincipal();
        var snapshot = await provider.GetAsync(Tenant, caller);
        snapshot.DataGrantedTables.Count.ShouldBe(1000);
        logger.Warnings.ShouldBeEmpty();

        // Adding a 1001st distinct active Allow data grant triggers the fail-closed bound and warning.
        consents.Active.Add(AllowConsent(new TableIdentifier("erp", "dbo", "t1000"), GroupSid, now));
        provider.InvalidateAll();

        var boundedSnapshot = await provider.GetAsync(Tenant, caller);
        boundedSnapshot.DataGrantedTables.Count.ShouldBe(1000);
        logger.Warnings.Count.ShouldBe(1);
    }

    internal static ClaimsPrincipal BuildCallerPrincipal()
    {
        var principal = DiscoveryTestBuilder.User(UserSid, Tenant.Value, scopes: "Autheris.Catalog.Read");
        ((ClaimsIdentity)principal.Identity!).AddClaim(new Claim(ClaimTypes.GroupSid, GroupSid, ClaimValueTypes.String, IdentityClaimIssuers.Pipeline));
        return principal;
    }

    private static Consent AllowConsent(TableIdentifier id, string granteeSid, DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        GranteeSid = new Sid(granteeSid),
        TenantId = Tenant,
        TableIdentifier = id,
        GrantKind = PermissionGrantKind.Data,
        Effect = ConsentEffect.Allow,
        ValidFrom = now.AddDays(-1),
        ValidTo = now.AddDays(30),
        ColumnRules = [new ConsentColumnRule { ColumnName = "*", AccessLevel = ColumnAccessLevel.Clear }]
    };

    internal sealed class ScaleHarness
    {
        public required ExternalCatalogReader Reader { get; init; }
        public required ScalePdp Pdp { get; init; }

        public static async Task<ScaleHarness> CreateAsync(int tableCount, int sharedSourceCount, int directMatchCount, int describedColumns = 0)
        {
            var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));
            var now = time.GetUtcNow();
            var tables = new List<TableMetadata>(tableCount);
            var consents = new FakeDiscoveryConsentRepository();
            var grantedSet = new HashSet<TableIdentifier>();
            var restrictedHiddenColTables = new HashSet<TableIdentifier>();

            for (var i = 0; i < tableCount; i++)
            {
                var inSharedSource = i < sharedSourceCount;
                var isDirectTtdsls = i < directMatchCount;
                var name = isDirectTtdsls
                    ? $"ttdsls400{100 + i}"
                    : i == tableCount - 2
                        ? "restricted_col_tbl"
                        : i == tableCount - 1
                            ? "isolated_ungranted_xyz"
                            : $"tbl_{i:D4}";

                var cols = new List<TableColumn>
                {
                    new() { Id = Guid.NewGuid(), ColumnName = "id", DataType = "int" },
                    new() { Id = Guid.NewGuid(), ColumnName = "amount", DataType = "decimal" }
                };
                if (i == tableCount - 2)
                {
                    cols.Add(new TableColumn { Id = Guid.NewGuid(), ColumnName = "secret_salary", DataType = "decimal" });
                }

                // Issue #1795: described columns like an ERP data dictionary; every 200th table names a delivery term in one of them.
                for (var c = 0; c < describedColumns; c++)
                {
                    cols.Add(new TableColumn
                    {
                        Id = Guid.NewGuid(),
                        ColumnName = $"t_col{c:D2}_{i}",
                        DataType = "nvarchar",
                        Description = c == describedColumns - 1 && i % 200 == 0
                            ? $"Lieferbedingung des Auftrags {i}"
                            : $"Infor LN Feld {c} der Tabelle {name}, Beschreibung aus dem Data Dictionary"
                    });
                }

                var id = new TableIdentifier(inSharedSource ? "sql_erp" : "other_db", "dbo", name);
                var meta = new TableMetadata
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
                        Description = $"Catalog table {id.TableName}",
                        SourceDescription = inSharedSource ? Shared2100CharSourceDescription : null,
                        DataSourceType = DataSourceType.Sql,
                        IsActive = true
                    },
                    Columns = cols,
                    PrimaryKeyColumns = ["id"]
                };

                tables.Add(meta);

                // Grant the caller's group on all 4,040 shared-source tables plus additional tables (>4,100 grants total),
                // leaving the last table ungranted.
                if (i < 4100 || i == tableCount - 2)
                {
                    grantedSet.Add(id);
                    consents.Active.Add(AllowConsent(id, GroupSid, now));
                }

                if (i == tableCount - 2)
                {
                    restrictedHiddenColTables.Add(id);
                }
            }

            var repo = new FakeTableRepo(tables);
            var pdp = new ScalePdp(grantedSet, restrictedHiddenColTables);
            var gatewayOptions = Options.Create(new GatewayOptions { Tenancy = TenancyShape.Multi.Options() });
            var discoveryOptions = Options.Create(new CatalogDiscoveryOptions());
            var searchEngine = new CatalogSearchEngine(
                new NoopEmbeddingGenerator(),
                Options.Create(new CatalogSearchOptions { EmbeddingProvider = CatalogEmbeddingProvider.None }),
                NullLogger<CatalogSearchEngine>.Instance,
                time);
            await searchEngine.RebuildIndexAsync(tables);

            var domains = new FakeContainerDomainRepository();
            var governanceEpochs = new GovernanceEpochProvider(domains, Options.Create(new GovernanceCacheSettings { EpochPollSeconds = 60 }), timeProvider: time);
            var catalogVersion = new FakeCatalogVersionProvider(new CatalogVersion(1, 1));
            var epochs = new FakeEpochService();
            var accessViewCache = new CatalogAccessViewCache(
                discoveryOptions,
                epochs,
                catalogVersion,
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
                new FakeDiscoveryOwnershipRepository(),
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
                new FakeDiscoveryOwnershipRepository(),
                new InMemoryExternalWorkflowRepository(),
                new InMemoryCatalogChangeStore(),
                gatewayOptions,
                timeProvider: time,
                environment: new Autheris.Tests.Common.TestHostEnvironment());

            return new ScaleHarness { Reader = reader, Pdp = pdp };
        }
    }

    internal sealed class ScalePdp(HashSet<TableIdentifier> granted, HashSet<TableIdentifier> restrictedHiddenColTables) : IAccessDecisionPoint
    {
        private int _allowCheckCalls;
        private int _fullOperationBatchCalls;

        public int AllowCheckCalls => Volatile.Read(ref _allowCheckCalls);
        public int FullOperationBatchCalls => Volatile.Read(ref _fullOperationBatchCalls);

        public ValueTask<TableAccessDecision> DecideAsync(AccessRequest request, CancellationToken ct = default) =>
            ValueTask.FromResult(DecideOne(request.Object));

        public ValueTask<IReadOnlyList<TableAccessDecision>> DecideManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, AccessOperation operation, AccessTransport transport, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyList<TableAccessDecision>>(objects.Select(DecideOne).ToList());

        public ValueTask<IReadOnlyList<IReadOnlyList<TableAccessDecision>>> DecideOperationsManyAsync(
            SecurityPrincipalContext subject,
            IReadOnlyList<TableMetadata> objects,
            IReadOnlyList<AccessOperation> operations,
            AccessTransport transport,
            CancellationToken ct = default)
        {
            Interlocked.Add(ref _fullOperationBatchCalls, objects.Count);
            var results = new List<IReadOnlyList<TableAccessDecision>>(operations.Count);
            foreach (var op in operations)
            {
                results.Add(objects.Select(o => op == AccessOperation.Discover ? DecideOne(o) : TableAccessDecision.Denied(o.Identifier, "read-only")).ToList());
            }

            return ValueTask.FromResult<IReadOnlyList<IReadOnlyList<TableAccessDecision>>>(results);
        }

        public ValueTask<IReadOnlyList<AllowOnlyDecision>> DecideAllowedManyWithTransientAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, CancellationToken ct = default)
        {
            Interlocked.Add(ref _allowCheckCalls, objects.Count);
            return ValueTask.FromResult<IReadOnlyList<AllowOnlyDecision>>(
                objects.Select(o => new AllowOnlyDecision(granted.Contains(o.Identifier), false)).ToList());
        }

        public ValueTask<IReadOnlyList<bool>> DecideAllowedManyAsync(
            SecurityPrincipalContext subject, IReadOnlyList<TableMetadata> objects, CancellationToken ct = default)
        {
            Interlocked.Add(ref _allowCheckCalls, objects.Count);
            return ValueTask.FromResult<IReadOnlyList<bool>>(objects.Select(o => granted.Contains(o.Identifier)).ToList());
        }

        public ValueTask<AccessExplanation> ExplainAsync(AccessRequest request, CancellationToken ct = default) =>
            throw new NotSupportedException();

        private TableAccessDecision DecideOne(TableMetadata table)
        {
            if (!granted.Contains(table.Identifier))
            {
                return TableAccessDecision.Denied(table.Identifier, "no grant");
            }

            if (!restrictedHiddenColTables.Contains(table.Identifier))
            {
                return TableAccessDecision.Allowed(table.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
            }

            return TableAccessDecision.Allowed(
                table.Identifier,
                new Dictionary<string, ColumnAccessLevel>
                {
                    ["id"] = ColumnAccessLevel.Clear,
                    ["amount"] = ColumnAccessLevel.Clear,
                    ["secret_salary"] = ColumnAccessLevel.Deny
                });
        }
    }

    internal sealed class FakeTableRepo(List<TableMetadata> tables) : ITableMetadataRepository
    {
        private readonly List<TableMetadata> _sorted = tables
            .OrderBy(t => t.Identifier.Domain, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.Schema, StringComparer.OrdinalIgnoreCase)
            .ThenBy(t => t.Identifier.TableName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>(_sorted);

        public Task<CatalogTablePage> QueryTablesAsync(CatalogTableQuery query, CancellationToken ct = default)
        {
            query.EnsureValid(out _, out _, out _, out var after);
            var start = 0;
            if (after is { } afterId)
            {
                while (start < _sorted.Count && CatalogTableCursor.Compare(_sorted[start].Identifier, afterId) <= 0)
                {
                    start++;
                }
            }

            var take = Math.Min(query.EffectiveLimit, _sorted.Count - start);
            var items = _sorted.GetRange(start, take);
            var nextAfter = start + take < _sorted.Count && items.Count > 0 ? CatalogTableCursor.Encode(items[^1].Identifier) : null;
            return Task.FromResult(new CatalogTablePage(items, nextAfter));
        }

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier table, CancellationToken ct = default) =>
            Task.FromResult(_sorted.FirstOrDefault(t => t.Identifier.Equals(table)));

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            Task.FromResult(metadata);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier table, IReadOnlyList<string> primaryKey, IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    internal sealed class FakeEpochService : IEpochValidationService
    {
        private readonly PolicyInvalidationLog _log = new(64);
        public long? InvalidationGeneration => _log.Generation;
        public ValueTask<long?> GetClusterInvalidationSequenceAsync(CancellationToken ct = default) => ValueTask.FromResult<long?>(0L);
        public IReadOnlySet<string>? GetInvalidatedSince(long generation) => _log.InvalidatedSince(generation);
        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default) { _log.Append(table.ToString().ToLowerInvariant()); return Task.CompletedTask; }
        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) => Task.FromResult(true);
        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.Distinct().ToDictionary(static t => t, static _ => 1L));
    }

    internal sealed class FakeCatalogVersionProvider(CatalogVersion version) : ICatalogVersionProvider
    {
        public ValueTask<CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) => ValueTask.FromResult(version);
        public Task<string> GetVersionAsync(CancellationToken ct = default) => Task.FromResult(version.Formatted);
    }

    internal sealed class NoopEmbeddingGenerator : ILocalEmbeddingGenerator
    {
        public int EmbeddingDimensions => 0;
        public string ModelIdentifier => "none";
        public ReadOnlyMemory<float> GenerateNormalizedEmbedding(string text) => ReadOnlyMemory<float>.Empty;
        public Task<IReadOnlyList<ReadOnlyMemory<float>>> GenerateNormalizedEmbeddingsAsync(IReadOnlyList<string> texts, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ReadOnlyMemory<float>>>(Array.Empty<ReadOnlyMemory<float>>());
    }

    private sealed class ListLogger<T> : ILogger<T>
    {
        public List<string> Warnings { get; } = [];
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel >= LogLevel.Warning) Warnings.Add(formatter(state, exception));
        }
        private sealed class NullScope : IDisposable { public static readonly NullScope Instance = new(); public void Dispose() { } }
    }
}

namespace Autheris.Tests.Unit.Olap;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Quota;
using Autheris.Application.DataSources.Connectors.CrossDomain;
using Autheris.Application.Federation;
using Autheris.Application.Olap;
using Autheris.Application.Plugins;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Infrastructure.Plugins;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.VirtualFilters.Federation;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>
/// #1934 (SEC-1934-*): an OLAP request that joins a SQL table with a declared HTTP plugin table of a listed plugin is staged through the
/// shared federated staging: argument pushdown, key binding of governed Clear keys, key-set bounds before any call, OLAP budgets, sanitized
/// plugin failures and audit without key values. Real OLAP service, gateway SQL engine, DuckDB, federated staging and plugin executor.
/// </summary>
[Trait("Category", "Security")]
public sealed class OlapPluginTableStagingTests
{
    private const string PluginName = "LicensePlugin";
    private const string JoinSql = "SELECT c.serial_number, s.licconversion FROM crane c JOIN license s ON s.devices = c.serial_number";
    private const string Crane = "md.main.crane";
    private const string License = "dom.api.license";

    private static readonly TableMetadata CraneMeta = new()
    {
        Identifier = new TableIdentifier("md", "main", "crane"),
        Table = new Table { TableName = "crane", SchemaName = "main", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, SourceName = "md", IsActive = true, ExpectedRows = 3 },
        Columns = [new TableColumn { ColumnName = "serial_number", DataType = "varchar" }, new TableColumn { ColumnName = "crane_type", DataType = "varchar" }]
    };

    private static IReadOnlyDictionary<string, object?> CraneRow(string? serial, string type) =>
        new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["serial_number"] = serial, ["crane_type"] = type };

    private static readonly IReadOnlyDictionary<string, object?>[] CraneRows =
        [CraneRow("SN1", "A"), CraneRow("SN2", "A"), CraneRow("SN2", "A"), CraneRow("SN3", "B"), CraneRow(null, "A")];

    private static TableMetadata LicenseMeta(bool devicesIsColumn = false, bool array = false, int? timeoutSeconds = null, bool declared = true)
    {
        var columns = new List<PluginTableColumnSpec> { new("licconversion", "string") };
        if (devicesIsColumn)
        {
            columns.Add(new PluginTableColumnSpec("devices", "string"));
        }

        PluginTableDefinition.TryBuild(
            new PluginTableSpec(PluginName, columns, [new PluginTableArgumentSpec("devices", "string", Required: true, Array: array)], [], ExpectedRows: 10, MaxConcurrentCalls: 2, TimeoutSeconds: timeoutSeconds),
            _ => true,
            out var definition,
            out var error).ShouldBeTrue(error);

        return new TableMetadata
        {
            Identifier = new TableIdentifier("dom", "api", "license"),
            Table = new Table
            {
                TableName = "license",
                SchemaName = "api",
                DataSourceType = DataSourceType.HttpPlugin,
                PluginName = PluginName,
                SourceName = "dom",
                IsActive = true,
                HttpEndpoint = declared ? definition!.CallContract : null
            },
            Columns = definition!.Columns
        };
    }

    private static TableAccessDecision Decision(TableMetadata table, IReadOnlyDictionary<string, ColumnAccessLevel>? overrides = null, string? rowFilterSql = null) =>
        TableAccessDecision.Allowed(
            table.Identifier,
            table.Columns.ToDictionary(
                c => c.ColumnName,
                c => overrides != null && overrides.TryGetValue(c.ColumnName, out var level) ? level : ColumnAccessLevel.Clear,
                StringComparer.OrdinalIgnoreCase),
            rowFilterSql,
            hasUnconstrainedColumnAllow: true);

    private static Harness Build(
        TableMetadata? license = null,
        RecordingPlugin? plugin = null,
        TableAccessDecision? craneDecision = null,
        DynamicKeySetOptions? keySet = null,
        IReadOnlyList<string>? allowedPlugins = null,
        IReadOnlyList<string>? transports = null,
        DuckDbOlapOptions? olap = null,
        IQueryCostQuota? costQuota = null,
        Action<Autheris.Domain.Connectors.ConnectorSessionContext>? onCraneRead = null)
    {
        license ??= LicenseMeta();
        plugin ??= new RecordingPlugin();
        var options = Options.Create(new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["md", "dom"] },
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                CrossSource = new CrossSourceOptions
                {
                    Enabled = true,
                    AllowedTransports = [.. transports ?? ["Olap"]],
                    DynamicKeySet = keySet ?? new DynamicKeySetOptions(),
                    AllowedPlugins = [.. allowedPlugins ?? [PluginName]]
                }
            },
            QueryCost = new QueryCostOptions { CostPerSingleRowLookup = 7 },
            DuckDbOlap = olap ?? new DuckDbOlapOptions { Enabled = true, MaxMemory = "256MB", MaxThreads = 1, QueryTimeoutSeconds = 20 }
        });

        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [CraneMeta.Identifier] = craneDecision ?? Decision(CraneMeta),
            [license.Identifier] = Decision(license)
        };
        var resolver = Substitute.For<ICrossDomainAccessResolver>();
        resolver.ResolveAccessAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TableIdentifier>(), Arg.Any<TableMetadata>(), Arg.Any<CancellationToken>())
            .Returns(ci => decisions[ci.Arg<TableIdentifier>()]);

        var repo = new InMemoryTableMetadataRepository(CraneMeta, license);
        var registry = StubRegistry.For((CraneMeta, new StubTableConnector("md", CraneRows, onCraneRead)));
        var manager = Substitute.For<IPluginManager>();
        manager.GetPlugin(PluginName).Returns(plugin);
        var executor = new PluginHttpDataSourceExecutor(manager, Substitute.For<IHttpClientFactory>(), Substitute.For<Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider>(), NullLogger<PluginHttpDataSourceExecutor>.Instance);
        var sourceReads = new InMemoryAuditLogRepository();
        var staging = new FederatedStagingService(
            registry, StubColumnMaskingProvider.Asterisks, sourceReads, options, NullLogger<FederatedStagingService>.Instance,
            executors: [executor], metadataRepository: repo);
        var audit = new InMemoryAuditWriter();

        var sut = new OlapStagingService(
            new DuckDbOlapEngine(options, NullLogger<DuckDbOlapEngine>.Instance),
            repo, registry, resolver, StubColumnMaskingProvider.Asterisks, options, audit, NullLogger<OlapStagingService>.Instance,
            new FederationGate(options), FastSqlEngine.Default, new OlapRequestLimiter(options), staging,
            costQuota: costQuota, usageRecorder: new Autheris.Tests.Common.Fakes.RecordingUsageRecorder());
        return new Harness(sut, plugin, sourceReads, audit);
    }

    private static Task<OlapStagingOutcome> Run(Harness h, string sql, params string[] tables) =>
        h.Sut.ExecuteAsync(
            new ClaimsPrincipal(new ClaimsIdentity([new Claim("user_sid", "S-1-5-21-USER")], "Bearer")),
            new SecurityPrincipalContext { UserSid = new Sid("S-1-5-21-USER"), GroupSids = new HashSet<Sid>(), Roles = new HashSet<string>(), AuthenticationScheme = "Bearer" },
            new OlapQueryCommand(sql, tables),
            isDevelopment: false,
            "trace-1934",
            CancellationToken.None);

    private static List<string> Rows(OlapStagingOutcome outcome) =>
        outcome.Result!.Rows.Select(r => string.Join(":", r.Select(v => v?.ToString() ?? "NULL"))).OrderBy(v => v, StringComparer.Ordinal).ToList();

    [Fact]
    public async Task Join_BindsTheDrivingKeysPerDistinctKey_AndJoinsInDuckDb()
    {
        var h = Build();

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(200, outcome.Error);
        h.Plugin.Calls.OrderBy(c => c, StringComparer.Ordinal).ShouldBe(["devices=SN1", "devices=SN2", "devices=SN3"]);
        Rows(outcome).ShouldBe(["SN1:L-SN1", "SN2:L-SN2", "SN2:L-SN2", "SN3:L-SN3"]);
    }

    [Fact]
    public async Task ArrayColumnArgument_IsBoundAsBatches()
    {
        var h = Build(LicenseMeta(devicesIsColumn: true, array: true), new RecordingPlugin { Echo = true }, keySet: new DynamicKeySetOptions { MaxKeySetBatchSize = 2 });

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(200, outcome.Error);
        h.Plugin.Calls.OrderBy(c => c, StringComparer.Ordinal).ShouldBe(["devices=SN1,SN2", "devices=SN3"]);
    }

    [Fact]
    public async Task InPredicate_OnAnArrayArgument_IsPushedDown()
    {
        var h = Build(LicenseMeta(devicesIsColumn: true, array: true), new RecordingPlugin { Echo = true });

        var outcome = await Run(h, "SELECT s.licconversion FROM license s WHERE s.devices IN ('SN1', 'SN2')", License);

        outcome.StatusCode.ShouldBe(200, outcome.Error);
        h.Plugin.Calls.ShouldBe(["devices=SN1,SN2"]);
        Rows(outcome).ShouldBe(["L-SN1", "L-SN2"]);
    }

    [Fact]
    public async Task LiteralArgument_KeepsItsBinding_AndHoldsInDuckDb()
    {
        var h = Build();

        var outcome = await Run(h, "SELECT s.licconversion, s.devices FROM license s WHERE s.devices = 'SN9'", License);

        outcome.StatusCode.ShouldBe(200, outcome.Error);
        h.Plugin.Calls.ShouldBe(["devices=SN9"]);
        Rows(outcome).ShouldBe(["L-SN9:SN9"]);
    }

    [Fact]
    public async Task PluginNotInAllowedPlugins_IsDenied_WithoutAnyRead()
    {
        var h = Build(allowedPlugins: []);

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(403);
        h.Plugin.Calls.ShouldBeEmpty();
        h.SourceReads.Entries.ShouldBeEmpty();
    }

    [Fact]
    public async Task UndeclaredPluginTable_IsDenied_WithoutAnyRead()
    {
        var h = Build(LicenseMeta(declared: false));

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(403);
        h.Plugin.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task OlapNotAnAllowedTransport_IsDeniedByTheGate_WithoutAnyRead()
    {
        var h = Build(transports: ["WebSql"]);

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(403);
        outcome.ErrorCode.ShouldBe("OLAP_CROSS_SOURCE_DENIED");
        h.Plugin.Calls.ShouldBeEmpty();
        h.SourceReads.Entries.ShouldBeEmpty();
    }

    [Theory]
    [InlineData(ColumnAccessLevel.Mask)]
    [InlineData(ColumnAccessLevel.Deny)]
    public async Task DrivingKeyNotClear_IsNeverBound(ColumnAccessLevel level)
    {
        var h = Build(craneDecision: Decision(CraneMeta, new Dictionary<string, ColumnAccessLevel> { ["serial_number"] = level }));

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBeInRange(400, 403);
        h.Plugin.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task DrivingRowPolicy_AppliesBeforeKeysAreExtracted()
    {
        var h = Build(craneDecision: Decision(CraneMeta, rowFilterSql: "crane_type = 'B'"));

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(200, outcome.Error);
        h.Plugin.Calls.ShouldBe(["devices=SN3"]);
    }

    [Fact]
    public async Task KeySetBoundExceeded_FailsClosedBeforeAnyCall()
    {
        var h = Build(keySet: new DynamicKeySetOptions { MaxKeySetKeys = 2 });

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(400);
        outcome.ErrorCode.ShouldBe("SQL_LIMIT_EXCEEDED");
        outcome.Error!.ShouldNotContain("SN1");
        h.Plugin.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task OlapPerTableRowBudget_AppliesToThePluginTable()
    {
        var h = Build(olap: new DuckDbOlapOptions { Enabled = true, MaxMemory = "256MB", MaxThreads = 1, QueryTimeoutSeconds = 20, MaxStagedRowsPerTable = 2 });

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(400);
        outcome.ErrorCode.ShouldBe("OLAP_STAGING_TOO_LARGE");
        outcome.Result.ShouldBeNull();
    }

    [Fact]
    public async Task FailingPlugin_SurfacesAsFixedUpstreamError_WithoutItsMessage()
    {
        var h = Build(plugin: new RecordingPlugin { Fail = true });

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(502);
        outcome.ErrorCode.ShouldBe("HTTP_UPSTREAM_ERROR");
        outcome.Error!.ShouldNotContain("secret");
    }

    [Fact]
    public async Task PageLimitOfAnHttpTable_NamesTheTableAndItsSettings()
    {
        var h = Build(onCraneRead: _ => throw Autheris.Domain.Exceptions.HttpTableLimitExceededException.Pages(CraneMeta.Identifier, 50, 100));

        var outcome = await Run(h, JoinSql, Crane, License);

        (outcome.StatusCode, outcome.ErrorCode).ShouldBe((400, "HTTP_PAGE_LIMIT_EXCEEDED"));
        outcome.Error!.ShouldContain($"'{CraneMeta.Identifier}' (maxPages 50, defaultPageSize 100)");
    }

    [Fact]
    public async Task PluginDeadline_IsEnforced()
    {
        var h = Build(LicenseMeta(timeoutSeconds: 1), new RecordingPlugin { Hang = true });

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(504);
        outcome.ErrorCode.ShouldBe("HTTP_UPSTREAM_ERROR");
        outcome.Error!.ShouldContain("504");
    }

    [Fact]
    public async Task Audit_RecordsCountsWithoutKeyValues()
    {
        var h = Build();

        var outcome = await Run(h, JoinSql, Crane, License);

        outcome.StatusCode.ShouldBe(200, outcome.Error);
        var read = h.SourceReads.Entries.Single(e => e.TargetTable == License);
        read.DetailsJson.ShouldContain("\"dataSourceType\":\"HttpPlugin\"");
        read.DetailsJson.ShouldContain("\"keyCount\":3");
        h.Audit.Entries.ShouldContain(e => e.EventType == "OLAP_TABLE_STAGED" && e.TargetTable == "api.license");
        h.Audit.Entries.ShouldContain(e => e.EventType == "OLAP_QUERY");
        h.SourceReads.Entries.Concat(h.Audit.Entries).ShouldAllBe(e => e.DetailsJson == null || !e.DetailsJson.Contains("SN1"));
    }

    [Fact]
    public async Task KeyBoundJoin_IsPricedWithItsUpstreamCalls()
    {
        var quota = new RecordingQuota();
        var h = Build(costQuota: quota);

        await Run(h, JoinSql, Crane, License);

        int statement = await Autheris.Application.Sql.Cost.ClientSqlCostMeter.EstimateAsync(
            FastSqlEngine.Default, JoinSql, new GatewayOptions { QueryCost = new QueryCostOptions { CostPerSingleRowLookup = 7 } }, CancellationToken.None);
        quota.EstimatedCosts.ShouldBe([statement + (3 * 7)]);
        h.Plugin.Calls.ShouldBeEmpty();
    }

    private sealed class Harness(OlapStagingService sut, RecordingPlugin plugin, InMemoryAuditLogRepository sourceReads, InMemoryAuditWriter audit)
    {
        public OlapStagingService Sut { get; } = sut;
        public RecordingPlugin Plugin { get; } = plugin;
        public InMemoryAuditLogRepository SourceReads { get; } = sourceReads;
        public InMemoryAuditWriter Audit { get; } = audit;
    }

    /// <summary>Records the admitted cost and refuses (the quota backend "fails"), so nothing is staged.</summary>
    private sealed class RecordingQuota : IQueryCostQuota
    {
        public List<int> EstimatedCosts { get; } = [];

        public Task<QueryCostAdmission> AdmitAsync(QueryCostRequest request, CancellationToken ct)
        {
            EstimatedCosts.Add(request.EstimatedCost);
            throw new InvalidOperationException("quota backend down");
        }

        public Task<CostQuotaResult?> SettleAsync(QueryCostAdmission admission, int actualCost, CancellationToken ct) => Task.FromResult<CostQuotaResult?>(null);

        public Task ChargeFailureFeeAsync(ClaimsPrincipal principal, CancellationToken ct) => Task.CompletedTask;
    }

    /// <summary>Answers one row per requested device (<c>licconversion = L-&lt;device&gt;</c>) and records the bound arguments.</summary>
    private sealed class RecordingPlugin : IHttpDataSourcePlugin
    {
        private readonly ConcurrentQueue<string> _calls = new();

        public IReadOnlyList<string> Calls => [.. _calls];
        public bool Echo { get; init; }
        public bool Fail { get; init; }
        public bool Hang { get; init; }
        public string Name => PluginName;

        public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("upstream said: secret token 123");
            }

            if (Hang)
            {
                var never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using (ct.Register(() => never.TrySetCanceled(ct)))
                {
                    await never.Task;
                }
            }

            var devices = context.Arguments.TryGetValue("devices", out var value)
                ? value is object[] list ? list.Select(v => v.ToString()!).ToList() : [value!.ToString()!]
                : [];
            _calls.Enqueue("devices=" + string.Join(",", devices));
            return devices
                .Select(d => (IReadOnlyDictionary<string, object?>)(Echo
                    ? new Dictionary<string, object?> { ["licconversion"] = "L-" + d, ["devices"] = d }
                    : new Dictionary<string, object?> { ["licconversion"] = "L-" + d }))
                .ToList();
        }
    }
}

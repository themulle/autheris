namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Olap;
using Autheris.Application.Services;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Application.Sql.ListParameters;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Autheris.Tests.Unit.VirtualFilters.Federation;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Analysis;
using Xunit;

/// <summary>
/// #1924 (WP-7): a cross-source join binds the governed join keys of the driving table as the operation argument of a declarative HTTP
/// table (SEC-1924-J-*). Real planner, staging and HTTP executor; the SQL side is a stub connector, the upstream a recording handler.
/// </summary>
[Trait("Category", "Security")]
public sealed class WebSqlHttpKeyBindingTests
{
    private const string JoinSql =
        "SELECT c.serial_number, s.licconversion FROM md.main.crane c JOIN dom.api.lookup s ON s.devices = c.serial_number";

    private static readonly FederationBudget Budget = new(5, 1000, 10_000, 1024 * 1024, 4 * 1024 * 1024, 30, 2);

    private static readonly TableMetadata Crane = new()
    {
        Identifier = new TableIdentifier("md", "main", "crane"),
        Table = new Table
        {
            TableName = "crane",
            SchemaName = "main",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            SourceName = "md",
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "serial_number", DataType = "varchar" },
            new TableColumn { ColumnName = "crane_type", DataType = "varchar" }
        ]
    };

    private static IReadOnlyDictionary<string, object?> CraneRow(string? serial, string type) =>
        new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["serial_number"] = serial, ["crane_type"] = type };

    private static readonly IReadOnlyDictionary<string, object?>[] CraneRows =
    [
        CraneRow("SN1", "A"), CraneRow("SN2", "A"), CraneRow("SN2", "A"), CraneRow("SN3", "B"), CraneRow(null, "A")
    ];

    /// <summary>
    /// The lookup endpoint of the issue: <c>/api.php?action=getLicense&amp;devices[]=...</c>. <paramref name="devicesIsColumn"/> declares
    /// <c>devices</c> as a response column; <paramref name="repeatable"/> keeps the <c>[]</c> wire name (array parameter).
    /// </summary>
    private static TableMetadata Lookup(bool devicesIsColumn, bool repeatable = true, bool required = true, HttpParameterLocation location = HttpParameterLocation.Query)
    {
        var columns = new List<TableColumn> { new() { ColumnName = "licconversion", DataType = "varchar" } };
        if (devicesIsColumn)
        {
            columns.Add(new TableColumn { ColumnName = "devices", DataType = "varchar" });
        }

        return new TableMetadata
        {
            Identifier = new TableIdentifier("dom", "api", "lookup"),
            Table = new Table
            {
                TableName = "lookup",
                SchemaName = "api",
                SourceType = "Http",
                DataSourceType = DataSourceType.HttpDeclarative,
                SourceName = "dom",
                IsActive = true,
                HttpEndpoint = new HttpEndpointDescriptor
                {
                    BaseUrl = "https://legacy.example.com",
                    PathTemplate = location == HttpParameterLocation.Path ? "/devices/{devices}" : "/api.php",
                    CompleteResponse = true,
                    MaxConcurrentRequests = 2,
                    Parameters =
                    [
                        new HttpEndpointParameter("action", HttpParameterLocation.Query, FixedValue: "getLicense"),
                        new HttpEndpointParameter("devices", location, Required: required, WireName: repeatable && location == HttpParameterLocation.Query ? "devices[]" : null)
                    ]
                }
            },
            Columns = columns
        };
    }

    private static ClaimsPrincipal Caller() =>
        PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-USER")], "TestAuth")));

    private static TableAccessDecision Decision(TableMetadata table, IReadOnlyDictionary<string, ColumnAccessLevel>? overrides = null, string? rowFilterSql = null) =>
        TableAccessDecision.Allowed(
            table.Identifier,
            table.Columns.ToDictionary(
                c => c.ColumnName,
                c => overrides != null && overrides.TryGetValue(c.ColumnName, out var level) ? level : ColumnAccessLevel.Clear,
                StringComparer.OrdinalIgnoreCase),
            rowFilterSql,
            hasUnconstrainedColumnAllow: true);

    private static Pipeline Build(
        TableMetadata lookup,
        Upstream upstream,
        string sql = JoinSql,
        TableAccessDecision? craneDecision = null,
        TableAccessDecision? lookupDecision = null,
        DynamicKeySetOptions? keySet = null,
        IReadOnlyDictionary<string, object?>[]? craneRows = null)
    {
        var engine = FastSqlEngine.Default;
        var norm = GovernedSqlExecutionService.NormalizeClientParameters(sql, null, out _);
        var metadata = engine.AnalyzeAsync(norm.AsMemory()).GetAwaiter().GetResult();
        var (tree, _) = engine.Parse(norm.AsMemory());
        var ast = new TrinoSqlEngine.Ast.Builder.SqlAstBuilder(new TrinoSqlEngine.Ast.Builder.AstBuilderOptions
        {
            AllowedFunctions = SqlFunctionAllowlists.DuckDb
        }).BuildStatement(tree);

        var tables = metadata.ReferencedTables.Select(target =>
        {
            var table = string.Equals(target.TableName, "crane", StringComparison.OrdinalIgnoreCase) ? Crane : lookup;
            return new ResolvedSourceTable(target, table.Identifier, table, table.Identifier.Domain);
        }).ToList();
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [Crane.Identifier] = craneDecision ?? Decision(Crane),
            [lookup.Identifier] = lookupDecision ?? Decision(lookup)
        };

        var crossSource = new CrossSourceOptions { Enabled = true, DynamicKeySet = keySet ?? new DynamicKeySetOptions() };
        var plan = new CrossSourcePlanner(engine).Plan(
            norm,
            metadata,
            tables,
            decisions,
            crossSource,
            Caller(),
            statement: ast,
            parameters: FederatedParameterContract.Create(null, ListParameterLimits.From(new WebSqlOptions())));

        var executor = new DeclarativeHttpDataSourceExecutor(
            new DelegateHttpClientFactory(upstream.Respond),
            NullLogger<DeclarativeHttpDataSourceExecutor>.Instance,
            environment: new TestHostEnvironment("Development"));
        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["md", "dom"] },
            WebSql = new WebSqlOptions { Enabled = true, CrossSource = crossSource }
        };
        var audit = new InMemoryAuditLogRepository();
        var staging = new FederatedStagingService(
            StubRegistry.For((Crane, new StubTableConnector("md", craneRows ?? CraneRows))),
            StubColumnMaskingProvider.Asterisks,
            audit,
            Options.Create(options),
            NullLogger<FederatedStagingService>.Instance,
            executors: [executor],
            metadataRepository: new InMemoryTableMetadataRepository(lookup));

        return new Pipeline(plan, staging, audit);
    }

    private static OlapTableSource LookupSource(IReadOnlyList<OlapTableSource> staged) =>
        staged.Single(s => s.Table.TableName == "lookup");

    private static List<string> Values(OlapTableSource source, string column) =>
        source.GovernedRows.Select(r => r.TryGetValue(column, out var v) ? v?.ToString() ?? "NULL" : "MISSING").ToList();

    [Fact]
    public async Task RequiredArgumentThatIsNoColumn_IsBoundPerDistinctDrivingKey_WithSyntheticJoinColumn()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream);

        var plan = p.Plan.StagingRequests.Single(r => r.Metadata.Identifier.TableName == "lookup").KeySetPlan;
        plan.ShouldNotBeNull();
        plan!.BindsHttpArgument.ShouldBeTrue();
        plan.DrivenKeyColumn.ShouldBe("devices");

        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.OrderBy(r => r, StringComparer.Ordinal).ShouldBe(
        [
            "/api.php?action=getLicense&devices[]=SN1",
            "/api.php?action=getLicense&devices[]=SN2",
            "/api.php?action=getLicense&devices[]=SN3"
        ]);
        var lookup = LookupSource(staged);
        lookup.Metadata.GetColumn("devices").ShouldNotBeNull();
        lookup.Metadata.GetColumn("devices")!.DataType.ShouldBe("varchar");
        Values(lookup, "devices").ShouldBe(["SN1", "SN2", "SN3"]);
        Values(lookup, "licconversion").ShouldBe(["L-SN1", "L-SN2", "L-SN3"]);
    }

    [Fact]
    public async Task SyntheticJoinColumn_JoinsInDuckDb()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream);
        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        using var duckDb = new DuckDbOlapEngine(new DuckDbOlapOptions { Enabled = true, MaxMemory = "128MB", MaxTempDirectorySize = "0B" }, NullLogger<DuckDbOlapEngine>.Instance);
        var result = await duckDb.ExecuteGeneratedAsync(
            new GeneratedOlapQuery(p.Plan.GeneratedDuckDbSql, p.Plan.Compiled.Parameters, Compiled: p.Plan.Compiled),
            staged,
            100);

        result.Rows.Select(r => $"{r[0]}:{r[1]}").OrderBy(v => v, StringComparer.Ordinal)
            .ShouldBe(["SN1:L-SN1", "SN2:L-SN2", "SN2:L-SN2", "SN3:L-SN3"]);
    }

    [Fact]
    public async Task RepeatableColumnArgument_IsBoundAsInListBatches()
    {
        var upstream = new Upstream { Echo = true };
        var p = Build(Lookup(devicesIsColumn: true), upstream, keySet: new DynamicKeySetOptions { MaxKeySetBatchSize = 2 });

        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.OrderBy(r => r, StringComparer.Ordinal).ShouldBe(
        [
            "/api.php?action=getLicense&devices[]=SN1&devices[]=SN2",
            "/api.php?action=getLicense&devices[]=SN3"
        ]);
        Values(LookupSource(staged), "devices").ShouldBe(["SN1", "SN2", "SN3"]);
        LookupSource(staged).Metadata.Columns.Count.ShouldBe(2);
    }

    [Fact]
    public async Task UpstreamIgnoringTheArgument_CannotAddRowsOfOtherKeys()
    {
        var upstream = new Upstream { Echo = true, IgnoreArgument = true };
        var p = Build(Lookup(devicesIsColumn: true, repeatable: false), upstream);

        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.Count.ShouldBe(3);
        Values(LookupSource(staged), "devices").ShouldBe(["SN1", "SN2", "SN3"]);
    }

    [Fact]
    public async Task PathArgument_IsBoundPerKey()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false, location: HttpParameterLocation.Path), upstream);

        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.OrderBy(r => r, StringComparer.Ordinal).ShouldBe(
        [
            "/devices/SN1?action=getLicense",
            "/devices/SN2?action=getLicense",
            "/devices/SN3?action=getLicense"
        ]);
        Values(LookupSource(staged), "devices").ShouldBe(["SN1", "SN2", "SN3"]);
    }

    [Theory]
    [InlineData(ColumnAccessLevel.Mask)]
    [InlineData(ColumnAccessLevel.Deny)]
    public void DrivingKeyNotClear_IsNeverBound(ColumnAccessLevel level)
    {
        var lookup = Lookup(devicesIsColumn: false);

        // The planner itself refuses a cross-source join on a masked or denied column (SEC-FED-19) ...
        Should.Throw<Exception>(() => Build(
            lookup,
            new Upstream(),
            craneDecision: Decision(Crane, new Dictionary<string, ColumnAccessLevel> { ["serial_number"] = level })));

        // ... and the key-set planner never binds such a key.
        PlanKeySet(lookup, Decision(Crane, new Dictionary<string, ColumnAccessLevel> { ["serial_number"] = level }), Decision(lookup)).ShouldBeEmpty();
        PlanKeySet(lookup, Decision(Crane), Decision(lookup)).ShouldHaveSingleItem().BindsHttpArgument.ShouldBeTrue();
    }

    [Fact]
    public void MaskedHttpKeyColumn_IsNeverBound()
    {
        var lookup = Lookup(devicesIsColumn: true);

        PlanKeySet(lookup, Decision(Crane), Decision(lookup, new Dictionary<string, ColumnAccessLevel> { ["devices"] = ColumnAccessLevel.Mask }))
            .ShouldBeEmpty();
    }

    private static IReadOnlyList<Autheris.Application.Sql.Federation.KeySet.KeySetJoinPlan> PlanKeySet(
        TableMetadata lookup,
        TableAccessDecision craneDecision,
        TableAccessDecision lookupDecision)
    {
        var (tree, _) = FastSqlEngine.Default.Parse(JoinSql.AsMemory());
        var ast = new TrinoSqlEngine.Ast.Builder.SqlAstBuilder(new TrinoSqlEngine.Ast.Builder.AstBuilderOptions
        {
            AllowedFunctions = SqlFunctionAllowlists.DuckDb
        }).BuildStatement(tree);
        var tables = new List<ResolvedSourceTable>
        {
            new(new TableAccessTarget("md", "main", "crane", "c", "md.main.crane"), Crane.Identifier, Crane, "md"),
            new(new TableAccessTarget("dom", "api", "lookup", "s", "dom.api.lookup"), lookup.Identifier, lookup, "dom")
        };
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [Crane.Identifier] = craneDecision,
            [lookup.Identifier] = lookupDecision
        };

        return Autheris.Application.Sql.Federation.KeySet.DynamicKeySetPlanner.Plan(ast, tables, decisions, new CrossSourceOptions { Enabled = true });
    }

    [Fact]
    public async Task StagingRechecksTheDrivingKey_WhenThePlanIsStale()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream);
        var masked = Decision(Crane, new Dictionary<string, ColumnAccessLevel> { ["serial_number"] = ColumnAccessLevel.Mask });
        var requests = p.Plan.StagingRequests.Select(r => r.Metadata.Identifier == Crane.Identifier ? r with { Decision = masked } : r).ToList();

        await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() => p.Staging.StageAsync(requests, Caller(), Budget));
        upstream.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task DrivingRowPolicy_AppliesBeforeKeysAreExtracted()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream, craneDecision: Decision(Crane, rowFilterSql: "crane_type = 'B'"));

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.ShouldBe(["/api.php?action=getLicense&devices[]=SN3"]);
    }

    [Fact]
    public async Task KeyBoundExceeded_FailsClosedBeforeAnyRequest()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream, keySet: new DynamicKeySetOptions { MaxKeySetKeys = 2 });

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));

        ex.ErrorCode.ShouldBe("LIMIT_EXCEEDED");
        ex.Message.ShouldNotContain("SN1");
        upstream.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task BatchBoundExceeded_FailsClosedBeforeAnyRequest()
    {
        var upstream = new Upstream { Echo = true };
        var p = Build(Lookup(devicesIsColumn: true), upstream, keySet: new DynamicKeySetOptions { MaxKeySetBatchSize = 1, MaxKeySetBatches = 2 });

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));

        ex.ErrorCode.ShouldBe("LIMIT_EXCEEDED");
        upstream.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task OptionalArgument_OverTheBound_FallsBackToThePlainRead()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false, required: false), upstream, keySet: new DynamicKeySetOptions { MaxKeySetKeys = 2 });

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.ShouldBe(["/api.php?action=getLicense"]);
    }

    [Fact]
    public async Task LiteralArgument_KeepsItsBinding()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream, sql: JoinSql + " WHERE s.devices = 'SN9'");

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        upstream.Requests.ShouldBe(["/api.php?action=getLicense&devices[]=SN9"]);
    }

    [Fact]
    public async Task OuterJoinPreservingTheHttpTable_IsNeverBound()
    {
        var upstream = new Upstream();
        var p = Build(
            Lookup(devicesIsColumn: false),
            upstream,
            sql: "SELECT c.serial_number, s.licconversion FROM dom.api.lookup s LEFT JOIN md.main.crane c ON s.devices = c.serial_number");

        p.Plan.StagingRequests.ShouldAllBe(r => r.KeySetPlan == null);
        await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));
        upstream.Requests.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("SN\n1")]
    [InlineData("../admin")]
    public async Task UnsafeDrivingKey_IsRefused(string key)
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false, location: HttpParameterLocation.Path), upstream, craneRows: [CraneRow(key, "A")]);

        await Should.ThrowAsync<Exception>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));
        upstream.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Audit_RecordsCountsWithoutKeyValues()
    {
        var upstream = new Upstream();
        var p = Build(Lookup(devicesIsColumn: false), upstream);

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        var entry = p.Audit.Entries.Single(e => e.TargetTable == "dom.api.lookup");
        entry.DetailsJson.ShouldContain("\"keySetFilter\":true");
        entry.DetailsJson.ShouldContain("\"keyCount\":3");
        entry.DetailsJson.ShouldContain("\"batchCount\":3");
        entry.DetailsJson.ShouldNotContain("SN1");
    }

    private sealed record Pipeline(CrossSourcePlan Plan, FederatedStagingService Staging, InMemoryAuditLogRepository Audit);


    private sealed class Upstream
    {
        public ConcurrentQueue<string> Requests { get; } = new();

        /// <summary>Echo the requested device in each row (<c>devices</c> field).</summary>
        public bool Echo { get; init; }

        /// <summary>Ignore the argument and answer every request with the rows of all devices.</summary>
        public bool IgnoreArgument { get; init; }

        public HttpResponseMessage Respond(HttpRequestMessage request)
        {
            var uri = request.RequestUri!;
            Requests.Enqueue(Uri.UnescapeDataString(uri.PathAndQuery));
            var devices = uri.AbsolutePath.StartsWith("/devices/", StringComparison.Ordinal)
                ? [Uri.UnescapeDataString(uri.AbsolutePath["/devices/".Length..])]
                : uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
                    .Select(p => p.Split('=', 2))
                    .Where(p => Uri.UnescapeDataString(p[0]) is "devices[]" or "devices")
                    .Select(p => Uri.UnescapeDataString(p[1]))
                    .ToList();
            if (IgnoreArgument)
            {
                devices = ["SN1", "SN2", "SN3"];
            }

            var rows = devices.Select(d => Echo
                ? new Dictionary<string, object?> { ["devices"] = d, ["licconversion"] = "L-" + d }
                : new Dictionary<string, object?> { ["licconversion"] = "L-" + d });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(rows), Encoding.UTF8, "application/json")
            };
        }
    }

    private sealed class DelegateHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new DelegateHandler(handler));
    }

    private sealed class DelegateHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }
}

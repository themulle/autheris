namespace Autheris.Tests.Unit.Federation;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Olap;
using Autheris.Application.Plugins;
using Autheris.Application.Services;
using Autheris.Application.Sql.Federation.Parameters;
using Autheris.Application.Sql.ListParameters;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Plugins;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestSupport;
using Autheris.Tests.Unit.VirtualFilters.Federation;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>
/// #1930: a WebSQL join of a SQL table with a declared HTTP plugin table binds the governed join keys of the SQL table as the plugin's
/// operation argument, exactly like a declarative HTTP table (#1924). Real planner, staging and plugin executor; the plugin records its calls.
/// </summary>
[Trait("Category", "Security")]
public sealed class WebSqlPluginTableJoinTests
{
    private const string PluginName = "LicensePlugin";

    private const string JoinSql =
        "SELECT c.serial_number, s.licconversion FROM md.main.crane c JOIN dom.api.license s ON s.devices = c.serial_number";

    private static readonly FederationBudget Budget = new(5, 1000, 10_000, 1024 * 1024, 4 * 1024 * 1024, 30, 2);

    private static readonly TableMetadata Crane = new()
    {
        Identifier = new TableIdentifier("md", "main", "crane"),
        Table = new Table { TableName = "crane", SchemaName = "main", SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql, SourceName = "md", IsActive = true },
        Columns =
        [
            new TableColumn { ColumnName = "serial_number", DataType = "varchar" },
            new TableColumn { ColumnName = "crane_type", DataType = "varchar" }
        ]
    };

    private static IReadOnlyDictionary<string, object?> CraneRow(string? serial, string type) =>
        new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase) { ["serial_number"] = serial, ["crane_type"] = type };

    private static readonly IReadOnlyDictionary<string, object?>[] CraneRows =
        [CraneRow("SN1", "A"), CraneRow("SN2", "A"), CraneRow("SN2", "A"), CraneRow("SN3", "B"), CraneRow(null, "A")];

    private static TableMetadata License(bool devicesIsColumn = false, bool array = false, bool required = true, bool declared = true)
    {
        var columns = new List<TableColumn> { new() { ColumnName = "licconversion", DataType = "string" } };
        if (devicesIsColumn)
        {
            columns.Add(new TableColumn { ColumnName = "devices", DataType = "string" });
        }

        PluginTableDefinition.TryBuild(
            new PluginTableSpec(
                PluginName,
                columns.Select(c => new PluginTableColumnSpec(c.ColumnName, c.DataType)).ToList(),
                [new PluginTableArgumentSpec("devices", "string", required, array)],
                [],
                ExpectedRows: 10,
                MaxConcurrentCalls: 2),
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
        TableMetadata license,
        RecordingPlugin plugin,
        string sql = JoinSql,
        TableAccessDecision? craneDecision = null,
        DynamicKeySetOptions? keySet = null,
        IReadOnlyList<string>? allowedPlugins = null)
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
            var table = string.Equals(target.TableName, "crane", StringComparison.OrdinalIgnoreCase) ? Crane : license;
            return new ResolvedSourceTable(target, table.Identifier, table, table.Identifier.Domain);
        }).ToList();
        var decisions = new Dictionary<TableIdentifier, TableAccessDecision>
        {
            [Crane.Identifier] = craneDecision ?? Decision(Crane),
            [license.Identifier] = Decision(license)
        };

        var crossSource = new CrossSourceOptions
        {
            Enabled = true,
            DynamicKeySet = keySet ?? new DynamicKeySetOptions(),
            AllowedPlugins = [.. allowedPlugins ?? [PluginName]]
        };
        var plan = new CrossSourcePlanner(engine).Plan(
            norm,
            metadata,
            tables,
            decisions,
            crossSource,
            Caller(),
            statement: ast,
            parameters: FederatedParameterContract.Create(null, ListParameterLimits.From(new WebSqlOptions())));

        var manager = Substitute.For<IPluginManager>();
        manager.GetPlugin(PluginName).Returns(plugin);
        var executor = new PluginHttpDataSourceExecutor(manager, Substitute.For<IHttpClientFactory>(), Substitute.For<Autheris.Application.Common.Interfaces.IKeyVaultSecretProvider>(), NullLogger<PluginHttpDataSourceExecutor>.Instance);
        var options = new GatewayOptions
        {
            DataSources = new SqlDataSourceOptions { Allowlist = ["md", "dom"] },
            WebSql = new WebSqlOptions { Enabled = true, CrossSource = crossSource }
        };
        var audit = new InMemoryAuditLogRepository();
        var staging = new FederatedStagingService(
            StubRegistry.For((Crane, new StubTableConnector("md", CraneRows))),
            StubColumnMaskingProvider.Asterisks,
            audit,
            Options.Create(options),
            NullLogger<FederatedStagingService>.Instance,
            executors: [executor],
            metadataRepository: new InMemoryTableMetadataRepository(license));

        return new Pipeline(plan, staging, audit);
    }

    private static OlapTableSource LicenseSource(IReadOnlyList<OlapTableSource> staged) => staged.Single(s => s.Table.TableName == "license");

    private static List<string> Values(OlapTableSource source, string column) =>
        source.GovernedRows.Select(r => r.TryGetValue(column, out var v) ? v?.ToString() ?? "NULL" : "MISSING").OrderBy(v => v, StringComparer.Ordinal).ToList();

    [Fact]
    public async Task RequiredArgument_IsBoundPerDistinctDrivingKey_AndJoinsInDuckDb()
    {
        var plugin = new RecordingPlugin();
        var p = Build(License(), plugin);

        var request = p.Plan.StagingRequests.Single(r => r.Metadata.Identifier.TableName == "license");
        request.KeySetPlan!.BindsHttpArgument.ShouldBeTrue();
        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        plugin.Calls.OrderBy(c => c, StringComparer.Ordinal).ShouldBe(["devices=SN1", "devices=SN2", "devices=SN3"]);
        Values(LicenseSource(staged), "devices").ShouldBe(["SN1", "SN2", "SN3"]);

        using var duckDb = new DuckDbOlapEngine(new DuckDbOlapOptions { Enabled = true, MaxMemory = "128MB", MaxTempDirectorySize = "0B" }, NullLogger<DuckDbOlapEngine>.Instance);
        var result = await duckDb.ExecuteGeneratedAsync(new GeneratedOlapQuery(p.Plan.GeneratedDuckDbSql, p.Plan.Compiled.Parameters, Compiled: p.Plan.Compiled), staged, 100);
        result.Rows.Select(r => $"{r[0]}:{r[1]}").OrderBy(v => v, StringComparer.Ordinal).ShouldBe(["SN1:L-SN1", "SN2:L-SN2", "SN2:L-SN2", "SN3:L-SN3"]);
    }

    [Fact]
    public async Task ArrayColumnArgument_IsBoundAsBatches()
    {
        var plugin = new RecordingPlugin { Echo = true };
        var p = Build(License(devicesIsColumn: true, array: true), plugin, keySet: new DynamicKeySetOptions { MaxKeySetBatchSize = 2 });

        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        plugin.Calls.OrderBy(c => c, StringComparer.Ordinal).ShouldBe(["devices=SN1,SN2", "devices=SN3"]);
        Values(LicenseSource(staged), "devices").ShouldBe(["SN1", "SN2", "SN3"]);
    }

    [Fact]
    public async Task PluginIgnoringTheArgument_CannotAddRowsOfOtherKeys()
    {
        var plugin = new RecordingPlugin { Echo = true, IgnoreArgument = true };
        var p = Build(License(devicesIsColumn: true), plugin);

        var staged = await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        Values(LicenseSource(staged), "devices").ShouldBe(["SN1", "SN2", "SN3"]);
    }

    [Fact]
    public async Task PluginNotInAllowedPlugins_IsDeniedAtStaging_WithoutCalls()
    {
        var plugin = new RecordingPlugin();
        var p = Build(License(), plugin, allowedPlugins: []);

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));

        ex.ErrorCode.ShouldBe("TABLE_DENIED");
        plugin.Calls.ShouldBeEmpty();
    }

    [Fact]
    public void FederationNeedsADeclaredTable_AndAListedPlugin()
    {
        var allowed = new CrossSourceOptions { AllowedPlugins = [PluginName] };

        PluginTableDefinition.IsFederated(License(), allowed).ShouldBeTrue();
        PluginTableDefinition.IsFederated(License(), new CrossSourceOptions()).ShouldBeFalse();
        PluginTableDefinition.IsFederated(License(declared: false), allowed).ShouldBeFalse();
        HttpEndpointParameterRules.IsOperationTable(License(declared: false).Table).ShouldBeFalse();
    }

    [Fact]
    public void GraphQlRelation_ToAPluginTable_NeedsTheAllowedPlugin()
    {
        var allowed = new CrossSourceOptions { AllowedPlugins = [PluginName] };

        Should.NotThrow(() => PluginTableDefinition.EnsureRelationFederated(allowed, Crane, License()));
        Should.Throw<Autheris.Application.DataSources.Relations.CrossSourceRelationException>(
            () => PluginTableDefinition.EnsureRelationFederated(new CrossSourceOptions(), Crane, License()));
        Should.Throw<Autheris.Application.DataSources.Relations.CrossSourceRelationException>(
            () => PluginTableDefinition.EnsureRelationFederated(allowed, License(declared: false), Crane));
    }

    [Theory]
    [InlineData(ColumnAccessLevel.Mask)]
    [InlineData(ColumnAccessLevel.Deny)]
    public async Task DrivingKeyNotClear_IsNeverBound(ColumnAccessLevel level)
    {
        var plugin = new RecordingPlugin();
        var masked = Decision(Crane, new Dictionary<string, ColumnAccessLevel> { ["serial_number"] = level });
        var p = Build(License(), plugin);
        var requests = p.Plan.StagingRequests.Select(r => r.Metadata.Identifier == Crane.Identifier ? r with { Decision = masked } : r).ToList();

        await Should.ThrowAsync<HttpRequiredArgumentMissingException>(() => p.Staging.StageAsync(requests, Caller(), Budget));
        plugin.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task DrivingRowPolicy_AppliesBeforeKeysAreExtracted()
    {
        var plugin = new RecordingPlugin();
        var p = Build(License(), plugin, craneDecision: Decision(Crane, rowFilterSql: "crane_type = 'B'"));

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        plugin.Calls.ShouldBe(["devices=SN3"]);
    }

    [Fact]
    public async Task KeyBoundExceeded_FailsClosedBeforeAnyCall()
    {
        var plugin = new RecordingPlugin();
        var p = Build(License(), plugin, keySet: new DynamicKeySetOptions { MaxKeySetKeys = 2 });

        var ex = await Should.ThrowAsync<GatewaySecurityException>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));

        ex.ErrorCode.ShouldBe("LIMIT_EXCEEDED");
        ex.Message.ShouldNotContain("SN1");
        plugin.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task LiteralArgument_KeepsItsBinding()
    {
        var plugin = new RecordingPlugin();
        var p = Build(License(), plugin, sql: JoinSql + " WHERE s.devices = 'SN9'");

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        plugin.Calls.ShouldBe(["devices=SN9"]);
    }

    [Fact]
    public async Task FailingPlugin_SurfacesAsFixedUpstreamError_WithoutItsMessage()
    {
        var plugin = new RecordingPlugin { Fail = true };
        var p = Build(License(), plugin);

        var ex = await Should.ThrowAsync<HttpUpstreamException>(() => p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget));

        ex.UpstreamStatus.ShouldBe(502);
        ex.Message.ShouldNotContain("secret");
    }

    [Fact]
    public async Task Audit_RecordsCountsWithoutKeyValues()
    {
        var plugin = new RecordingPlugin();
        var p = Build(License(), plugin);

        await p.Staging.StageAsync(p.Plan.StagingRequests, Caller(), Budget);

        var entry = p.Audit.Entries.Single(e => e.TargetTable == "dom.api.license");
        entry.DetailsJson.ShouldContain("\"dataSourceType\":\"HttpPlugin\"");
        entry.DetailsJson.ShouldContain("\"keyCount\":3");
        entry.DetailsJson.ShouldNotContain("SN1");
    }

    private sealed record Pipeline(CrossSourcePlan Plan, FederatedStagingService Staging, InMemoryAuditLogRepository Audit);

    /// <summary>Answers one row per requested device (<c>licconversion = L-&lt;device&gt;</c>) and records the bound arguments.</summary>
    private sealed class RecordingPlugin : IHttpDataSourcePlugin
    {
        public ConcurrentQueue<string> CallLog { get; } = new();
        public IReadOnlyList<string> Calls => [.. CallLog];
        public bool Echo { get; init; }
        public bool IgnoreArgument { get; init; }
        public bool Fail { get; init; }
        public string Name => PluginName;

        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(PluginExecutionContext context, CancellationToken ct = default)
        {
            if (Fail)
            {
                throw new InvalidOperationException("upstream said: secret token 123");
            }

            var devices = context.Arguments.TryGetValue("devices", out var value)
                ? value is object[] list ? list.Select(v => v.ToString()!).ToList() : [value!.ToString()!]
                : [];
            CallLog.Enqueue("devices=" + string.Join(",", devices));
            if (IgnoreArgument)
            {
                devices = ["SN1", "SN2", "SN3", "SN4"];
            }

            IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = devices
                .Select(d => (IReadOnlyDictionary<string, object?>)(Echo
                    ? new Dictionary<string, object?> { ["licconversion"] = "L-" + d, ["devices"] = d }
                    : new Dictionary<string, object?> { ["licconversion"] = "L-" + d }))
                .ToList();
            return Task.FromResult(rows);
        }
    }
}

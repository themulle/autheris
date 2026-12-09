namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The four-eyes / inactive gate of call_procedure and query_metrics runs on the real tables behind the call (procedure registry,
/// semantic model base table), not on the pseudo ABAC object (procedure.dbo.&lt;name&gt;, the semantic catalog). Unresolvable is fail-closed.
/// </summary>
public sealed class McpUnderlyingTableFourEyesTests
{
    private static readonly TableIdentifier Secret = new("sales", "dbo", "secret");
    private static readonly TableIdentifier Pub = new("sales", "dbo", "pub");
    private static readonly TableIdentifier Unknown = new("sales", "dbo", "unknown");
    private static readonly TableIdentifier Inactive = new("sales", "dbo", "inactive");

    private sealed class NoDemo : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private static ITableMetadataRepository MetadataRepo()
    {
        var repo = global::Autheris.Tests.Unit.TestSupport.CatalogVisibilityTestFactory.ServeCatalogReads(Substitute.For<ITableMetadataRepository>());
        repo.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>())
            .Returns(ci =>
            {
                var id = ci.Arg<TableIdentifier>();
                if (id.Equals(Secret))
                {
                    return new TableMetadata
                    {
                        Identifier = id,
                        Table = new Table { TableName = "secret", IsActive = true },
                        Columns = [new TableColumn { ColumnName = "ssn" }],
                        ColumnClassifications = TableMetadataClassificationTestExtensions.PiiFor("ssn")
                    };
                }

                if (id.Equals(Inactive))
                {
                    return new TableMetadata { Identifier = id, Table = new Table { TableName = "inactive", IsActive = false } };
                }

                return id.Equals(Pub)
                    ? new TableMetadata { Identifier = id, Table = new Table { TableName = "pub", IsActive = true } }
                    : null;
            });
        repo.StubAllTables(Array.Empty<TableMetadata>());
        return repo;
    }

    private static IMcpQueryExecutor Executor()
    {
        var executor = Substitute.For<IMcpQueryExecutor>();
        executor.ExecuteOperationAsync(Arg.Any<McpToolDefinition>(), Arg.Any<string>(), Arg.Any<McpSessionContext>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult("""{"rows":[]}"""));
        return executor;
    }

    private static AiDataGuardrailService Guardrail(
        IMcpQueryExecutor executor,
        InMemoryProcedureRegistry? procedures = null,
        InMemorySemanticCatalog? semanticCatalog = null,
        bool withMetadata = true,
        Autheris.Application.Analytics.ISemanticMetricAccessEvaluator? semanticMetricAccess = null) =>
        new(
            new McpToolRegistry(Options.Create(new GatewayOptions()), new NoDemo()),
            Options.Create(new GatewayOptions { Mcp = new McpOptions { Enabled = true } }),
            NullLogger<AiDataGuardrailService>.Instance,
            global::Autheris.Tests.Unit.TestDoubles.NullAuditLogRepository.Instance,
            queryExecutor: executor,
            tableMetadataRepository: withMetadata ? MetadataRepo() : null,
            procedureRegistry: procedures,
            semanticCatalog: semanticCatalog,
            decisionPoint: Autheris.Tests.Unit.TestSupport.PdpTestDoubles.AllowAll(),
            semanticMetricAccess: semanticMetricAccess);

    private static McpSessionContext Session() =>
        new("s1", "agent", "tenant-a", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, UserSid: "S-1-USER", Roles: ["DataAnalyst"]);

    private static InMemoryProcedureRegistry Procedure(string name, string? resultTable, IReadOnlyList<string>? referencedTables = null)
    {
        var definition = new ProcedureDefinition(
            Name: name,
            Summary: name,
            ProcedureName: $"usp_{name}",
            Mode: ProcedureMode.Read,
            DataSource: "sales",
            Parameters: [],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: resultTable,
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 30);

        var registry = new InMemoryProcedureRegistry();
        registry.Register(definition);
        registry.MarkActive(name, new ProcedureValidationResult(true, [], [], referencedTables ?? [], new Dictionary<string, string>()));
        return registry;
    }

    private static ValueTask<McpToolCallResult> CallProcedure(AiDataGuardrailService guardrail, string args) =>
        guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.CallProcedure, args), Session());

    [Theory]
    [InlineData("dbo.inactive", null)]
    [InlineData("dbo.pub", "dbo.inactive")]
    public async Task CallProcedure_InactiveTableBehindTheProcedure_FailsClosed(string resultTable, string? referencedTable)
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, Procedure("GetData", resultTable, referencedTable == null ? null : [referencedTable]));

        var result = await CallProcedure(guardrail, """{"procedure_name":"GetData"}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("RESOURCE_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Theory]
    [InlineData("dbo.secret", null)]
    [InlineData("dbo.pub", "dbo.secret")]
    public async Task CallProcedure_SensitiveActiveTable_ExecutesWithoutFourEyesGate(string resultTable, string? referencedTable)
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, Procedure("GetData", resultTable, referencedTable == null ? null : [referencedTable]));

        var result = await CallProcedure(guardrail, """{"procedure_name":"GetData"}""");

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await executor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task CallProcedure_OnlyPlainTables_IsAllowed()
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, Procedure("GetData", "dbo.pub", ["dbo.pub"]));

        var result = await CallProcedure(guardrail, """{"procedure_name":"procedure:GetData"}""");

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await executor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Theory]
    [InlineData("dbo.unknown")]
    [InlineData("dbo.inactive")]
    public async Task CallProcedure_TableWithoutMetadataOrInactive_FailsClosed(string resultTable)
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, Procedure("GetData", resultTable));

        var result = await CallProcedure(guardrail, """{"procedure_name":"GetData"}""");

        // The decision point decides the real tables first: a table without catalog metadata is denied there (fail closed).
        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("RESOURCE_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData(null, true)]
    [InlineData("dbo.secret", false)]
    [InlineData("dbo.unknown", true)]
    public async Task CallProcedure_RegisteredButNotActive_IsAnsweredLikeAnUnknownProcedure(string? resultTable, bool disabled)
    {
        // SEC-GOV153-02: a non-Active procedure runs nothing (the executor refuses it); a guardrail denial would reveal that it exists.
        var registry = Procedure("GetData", resultTable);
        if (disabled)
        {
            registry.MarkDisabled("GetData", "validation failed");
        }
        else
        {
            registry.TryGet("GetData", out var active).ShouldBeTrue();
            registry.Register(active!.Definition); // re-registration resets the state to Pending
        }

        var unknownExecutor = Executor();
        var unknown = await CallProcedure(Guardrail(unknownExecutor, Procedure("Other", "dbo.pub")), """{"procedure_name":"GetData"}""");
        var executor = Executor();
        var result = await CallProcedure(Guardrail(executor, registry), """{"procedure_name":"GetData"}""");

        result.IsSuccess.ShouldBe(unknown.IsSuccess);
        result.ErrorMessage.ShouldBe(unknown.ErrorMessage);
        await unknownExecutor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
        await executor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task CallProcedure_WithoutProcedureRegistry_FailsClosed()
    {
        var executor = Executor();

        var result = await CallProcedure(Guardrail(executor), """{"procedure_name":"GetData"}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("RESOURCE_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task CallProcedure_AliasArgument_DoesNotRedirectTheCheck()
    {
        // The executor runs "procedure_name"; an alias argument naming a harmless procedure must not be what the gate checks.
        var executor = Executor();
        var guardrail = Guardrail(executor, Procedure("GetInactive", "dbo.inactive"));

        var result = await CallProcedure(guardrail, """{"procedure":"Harmless","procedure_name":"GetInactive"}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("RESOURCE_NOT_FOUND");
    }

    [Fact]
    public async Task CallProcedure_RepeatedProcedureName_FailsClosed()
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, Procedure("GetSecret", "dbo.secret"));

        var result = await CallProcedure(guardrail, """{"procedure_name":"GetSecret","Procedure_Name":"Other"}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("RESOURCE_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    private static readonly DbtMetric Revenue = new(
        Name: "revenue",
        Type: "simple",
        Description: "Revenue",
        Label: "Revenue",
        Filter: null,
        TypeParams: null,
        Dimensions: ["region"],
        Measures: ["revenue_sum"],
        Meta: new Dictionary<string, string>());

    private static async Task<InMemorySemanticCatalog> CatalogOver(TableIdentifier baseTable)
    {
        var model = new DbtSemanticModel(
            Name: "orders",
            Description: "Orders",
            NodeRelation: baseTable.ToString(),
            Entities: [],
            Measures: [new DbtMeasure("revenue_sum", "sum", "amount", "Revenue")],
            Dimensions: [new DbtDimension("region", "categorical", "Region")]);
        var catalog = new InMemorySemanticCatalog();
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([model], [Revenue], "1.0"), new TenantId("tenant-a"));
        return catalog;
    }

    private static async Task<InMemorySemanticCatalog> CatalogWithComputedMetricsOver(TableIdentifier baseTable)
    {
        var model = new DbtSemanticModel(
            Name: "orders",
            Description: "Orders",
            NodeRelation: baseTable.ToString(),
            Entities: [],
            Measures: [new DbtMeasure("revenue_sum", "sum", "amount", "Revenue"), new DbtMeasure("order_cnt", "count", "id", "Orders")],
            Dimensions: [new DbtDimension("region", "categorical", "Region")]);
        var orders = new DbtMetric("order_count", "simple", null, null, null, null, ["region"], ["order_cnt"], new Dictionary<string, string>());
        var ratio = new DbtMetric(
            "revenue_per_order", "ratio", null, null, null, null, ["region"], [], new Dictionary<string, string>(),
            Numerator: new DbtMetricInput("revenue"),
            Denominator: new DbtMetricInput("order_count"));
        var derived = new DbtMetric(
            "revenue_doubled", "derived", null, null, null, "revenue * 2", ["region"], [], new Dictionary<string, string>(),
            InputMetrics: [new DbtMetricInput("revenue")]);
        var catalog = new InMemorySemanticCatalog();
        await catalog.RegisterManifestAsync(new DbtSemanticManifest([model], [Revenue, orders, ratio, derived], "1.0"), new TenantId("tenant-a"));
        return catalog;
    }

    [Theory]
    [InlineData("""{"metrics":["revenue_per_order"]}""")]
    [InlineData("""{"metrics":["revenue_doubled"]}""")]
    [InlineData("""{"metrics":["revenue","revenue_per_order"]}""")]
    public async Task QueryMetrics_RatioAndDerivedMetrics_ResolveTheirInputTables(string args)
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogWithComputedMetricsOver(Pub));

        var result = await QueryMetrics(guardrail, args);

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await executor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Theory]
    [InlineData("""{"metrics":["revenue_per_order"]}""")]
    [InlineData("""{"metrics":["revenue_doubled"]}""")]
    public async Task QueryMetrics_RatioAndDerivedMetrics_OverAnInactiveBaseTable_FailClosed(string args)
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogWithComputedMetricsOver(Inactive));

        var result = await QueryMetrics(guardrail, args);

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    private static ValueTask<McpToolCallResult> QueryMetrics(AiDataGuardrailService guardrail, string args) =>
        guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpSemanticTools.QueryMetrics, args), Session());

    [Fact]
    public async Task QueryMetrics_InactiveBaseTable_FailsClosed()
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogOver(Inactive));

        var result = await QueryMetrics(guardrail, """{"metrics":["revenue"]}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task QueryMetrics_SensitiveActiveBaseTable_IsAllowedWithoutFourEyes()
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogOver(Secret));

        var result = await QueryMetrics(guardrail, """{"metrics":["revenue"]}""");

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
        await executor.ReceivedWithAnyArgs(1).ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task QueryMetrics_PlainBaseTable_IsAllowed()
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogOver(Pub));

        var result = await QueryMetrics(guardrail, """{"metric":"revenue"}""");

        result.IsSuccess.ShouldBeTrue(result.ErrorMessage);
    }

    [Theory]
    [InlineData("""{"metrics":["unknown_metric"]}""")]
    [InlineData("""{"metrics":["revenue","unknown_metric"]}""")]
    public async Task QueryMetrics_UnresolvableMetric_FailsClosed(string args)
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogOver(Pub));

        var result = await QueryMetrics(guardrail, args);

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task QueryMetrics_BaseTableWithoutMetadata_FailsClosed()
    {
        var executor = Executor();
        var guardrail = Guardrail(executor, semanticCatalog: await CatalogOver(Unknown));

        var result = await QueryMetrics(guardrail, """{"metrics":["revenue"]}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
    }

    [Fact]
    public async Task QueryMetrics_WithoutSemanticCatalog_FailsClosed()
    {
        var executor = Executor();

        var result = await QueryMetrics(Guardrail(executor), """{"metrics":["revenue"]}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
    }

    private sealed class FixedMetricAccess(Func<Autheris.Application.Analytics.SemanticMetricAccessEvaluation> answer) : Autheris.Application.Analytics.ISemanticMetricAccessEvaluator
    {
        public Task<Autheris.Application.Analytics.SemanticMetricAccessEvaluation> EvaluateAccessAsync(
            System.Security.Claims.ClaimsPrincipal principal, Autheris.Application.Analytics.MetricQueryRequest request, CancellationToken ct = default) =>
            Task.FromResult(answer());
    }

    private static TableMetadata ActiveTable(TableIdentifier id) =>
        new() { Identifier = id, Table = new Table { TableName = id.TableName, IsActive = true } };

    [Fact]
    [Trait("Category", "Security")]
    public async Task QueryMetrics_MetricAccessDenied_IsAnsweredLikeAnUnknownMetric_WithoutExecuting()
    {
        var executor = Executor();
        var denied = new FixedMetricAccess(() => new([new(ActiveTable(Pub), TableAccessDecision.Denied(Pub, "denied"))]));
        var unknown = new FixedMetricAccess(() => throw new KeyNotFoundException("Metric 'x' was not found."));

        var deniedResult = await QueryMetrics(Guardrail(executor, semanticCatalog: await CatalogOver(Pub), semanticMetricAccess: denied), """{"metrics":["revenue"]}""");
        var unknownResult = await QueryMetrics(Guardrail(executor, semanticCatalog: await CatalogOver(Pub), semanticMetricAccess: unknown), """{"metrics":["x"]}""");

        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(deniedResult).ShouldBe("METRIC_NOT_FOUND");
        deniedResult.ContentJson.ShouldBe(unknownResult.ContentJson);
        deniedResult.ContentJson.ShouldNotContain("revenue");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task QueryMetrics_MetricAccessEvaluationFailure_FailsClosed()
    {
        var executor = Executor();
        var failing = new FixedMetricAccess(() => throw new InvalidOperationException("catalog unavailable"));

        var result = await QueryMetrics(Guardrail(executor, semanticCatalog: await CatalogOver(Pub), semanticMetricAccess: failing), """{"metrics":["revenue"]}""");

        result.IsSuccess.ShouldBeFalse();
        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task QueryMetrics_InvalidMetricRequest_IsAnsweredLikeTheExecutorAnswersIt()
    {
        var executor = Executor();
        var invalid = new FixedMetricAccess(() => throw new ArgumentException("Dimension 'x' is not declared."));

        var result = await QueryMetrics(Guardrail(executor, semanticCatalog: await CatalogOver(Pub), semanticMetricAccess: invalid), """{"metrics":["revenue"],"groupBy":["x"]}""");

        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("INVALID_METRIC_QUERY");
        result.ContentJson.ShouldNotContain("Dimension");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }

    [Fact]
    public async Task QueryMetrics_AllowedMetricAccess_GatesTheEvaluatedTables()
    {
        var executor = Executor();
        var allowed = new FixedMetricAccess(() => new([new(ActiveTable(Inactive), TableAccessDecision.Allowed(Inactive, new Dictionary<string, ColumnAccessLevel>()))]));

        // The evaluation decides access; the inactive gate still runs on the tables it returns (catalog metadata says inactive).
        var result = await QueryMetrics(Guardrail(executor, semanticCatalog: await CatalogOver(Pub), semanticMetricAccess: allowed), """{"metrics":["revenue"]}""");

        Autheris.Tests.Unit.Mcp.McpErrorEnvelopeAssert.Code(result).ShouldBe("METRIC_NOT_FOUND");
        await executor.DidNotReceiveWithAnyArgs().ExecuteOperationAsync(default!, default!, default!, default);
    }
}

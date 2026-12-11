namespace Autheris.Tests.Unit.Mcp;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed partial class McpQuerySqlProcedureCallTests
{
    private static readonly TenantId TestTenant = new("tenant-1");
    private static readonly TableIdentifier OrdersTable = new("salesdb", "sales", "auftraege");
    private static readonly TableIdentifier SecretTable = new("salesdb", "sales", "vertraulich");
    private static readonly TableIdentifier InactiveTable = new("salesdb", "sales", "inaktiv");

    private static McpToolDefinition QuerySqlTool =>
        McpDatasetTools.Definitions().Single(t => t.Name == McpDatasetTools.QuerySql);

    private static McpSessionContext Session(string sid = "S-1-5-21-1001", bool readOnly = false) =>
        new(
            SessionId: "sess-1471",
            ServicePrincipalId: "agent-sql",
            TenantId: TestTenant.Value!,
            CreatedAt: DateTimeOffset.UtcNow,
            LastActiveAt: DateTimeOffset.UtcNow,
            UserSid: sid,
            Roles: ["Consumer"],
            GroupSids: [],
            ClientIp: "127.0.0.1",
            IsReadOnly: readOnly);

    private static (ProcedureDefinition Def, ProcedureValidationResult Validation) MakeRegionProcedure(
        string name = "auftraege_im_gebiet",
        TableIdentifier? referencedTable = null,
        ProcedureMode mode = ProcedureMode.Read,
        IReadOnlyList<string>? rowScopeKey = null)
    {
        var table = referencedTable ?? OrdersTable;
        var tableRef = $"{table.Schema}.{table.TableName}";
        var def = new ProcedureDefinition(
            Name: name,
            Summary: "Orders in region",
            ProcedureName: "sales.usp_AuftraegeImGebiet",
            Mode: mode,
            DataSource: table.Domain,
            Parameters: [new ProcedureParameter("gebiet", "nvarchar", typeof(string), IsRequired: true)],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: tableRef,
            ClearedResultColumns: ["auftrag_id"],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["auftrag_id", "kunde_email"])
        {
            RowScopeKey = rowScopeKey ?? [],
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["auftrag_id"] = "int",
                ["kunde_email"] = "varchar"
            }
        };
        var validation = new ProcedureValidationResult(
            IsValid: true,
            Errors: [],
            ResultColumns: ["auftrag_id", "kunde_email"],
            ReferencedTables: [tableRef],
            ParameterSqlTypes: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["gebiet"] = "nvarchar" });
        return (def, validation);
    }

    private static TableMetadata ActiveTable(TableIdentifier id, string? classification = null, bool isActive = true)
    {
        var classifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrEmpty(classification))
        {
            classifications["kunde_email"] =
            [
                new ColumnClassification { TableColumnId = "kunde_email", Code = classification, Source = "TEST" }
            ];
        }

        return new()
        {
            Identifier = id,
            Table = new Table
            {
                Id = Guid.NewGuid(),
                SourceName = id.Domain,
                SchemaName = id.Schema,
                TableName = id.TableName,
                IsActive = isActive
            },
            Columns =
            [
                new TableColumn { ColumnName = "auftrag_id", DataType = "integer" },
                new TableColumn { ColumnName = "kunde_email", DataType = "varchar" }
            ],
            PrimaryKeyColumns = ["auftrag_id"],
            ColumnClassifications = classifications,
            ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
            {
                ["kunde_email"] = new MaskingRule { RuleType = "REDACT" }
            }
        };
    }

    private static GatewayOptions EnabledOptions(
        int maxResultRows = 100,
        int maxAllowedRows = 1000,
        bool hitlEnabled = false,
        bool proceduresEnabled = true,
        bool allowDml = false) =>
        new()
        {
            Mcp = new McpOptions { Enabled = true, MaxResultRows = maxResultRows },
            WebSql = new WebSqlOptions { Enabled = true, MaxAllowedRows = maxAllowedRows, DefaultDataSourceName = "salesdb", AllowDml = allowDml },
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = proceduresEnabled } },
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = hitlEnabled,
                ApprovalTimeoutSeconds = 120,
                RequireDifferentApprover = true,
                RequireTotp2Fa = false
            }
        };

    private static (
        AiDataGuardrailService Guardrail,
        McpToolExecutionHandler Handler,
        InMemoryAuditLogRepository Audit,
        CountingSqlService SqlService,
        HitLStepUpApprovalService HitL)
        CreatePipeline(
            InMemoryProcedureRegistry registry,
            IProcedureExecutionService? procedureService,
            IProcedureCatalog? procedureCatalog = null,
            Func<AccessRequest, TableAccessDecision>? decide = null,
            IEnumerable<TableMetadata>? tables = null,
            ICatalogVisibilityService? catalogVisibility = null,
            GatewayOptions? options = null,
            bool wireRegistryIntoGuardrail = true)
    {
        options ??= EnabledOptions();
        var opts = Options.Create(options);
        var switches = ReadPathSwitches.From(options);
        var metadataList = tables?.ToArray() ?? [ActiveTable(OrdersTable)];
        var metadataRepo = new InMemoryTableMetadataRepository(metadataList);
        var sqlService = new CountingSqlService();
        var handler = new McpToolExecutionHandler(
            sqlService,
            Dummy<IGovernedDataQueryService>(),
            Dummy<ICatalogDiscoveryService>(),
            Dummy<IApiDispatcherService>(),
            Dummy<ILineageGraphStore>(),
            metadataRepo,
            gatewayOptions: opts,
            procedureCatalog: procedureCatalog ?? new StaticProcedureCatalog(registry),
            procedureExecutionService: procedureService,
            catalogVisibility: catalogVisibility,
            switches: switches);

        var audit = new InMemoryAuditLogRepository();
        var hitl = new HitLStepUpApprovalService(opts, NullLogger<HitLStepUpApprovalService>.Instance);
        var toolRegistry = new McpToolRegistry(opts, new NoDemo(), switches);
        var guardrail = new AiDataGuardrailService(
            toolRegistry,
            opts,
            NullLogger<AiDataGuardrailService>.Instance,
            audit,
            queryExecutor: new HandlerQueryExecutor(handler),
            decisionPoint: decide is null ? PdpTestDoubles.AllowAll() : PdpTestDoubles.From(decide),
            tableMetadataRepository: metadataRepo,
            procedureRegistry: wireRegistryIntoGuardrail ? registry : null,
            stepUpApprovalService: hitl,
            switches: switches);

        return (guardrail, handler, audit, sqlService, hitl);
    }

    [Fact]
    public async Task QuerySql_CallWithNamedBoundParameter_ExecutesViaMcpTransportAndFormatsWebSqlEnvelope()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var proc = new StubProcedureExecutionService((name, inputs, _, _) =>
        {
            name.ShouldBe("auftraege_im_gebiet");
            inputs!["gebiet"]!.ToString().ShouldBe("Nord");
            inputs["limit"].ShouldBe(100);
            return Task.FromResult(new GovernedProcedureResult(
                Columns: ["auftrag_id", "kunde_email"],
                Rows: [new Dictionary<string, object?> { ["auftrag_id"] = 42, ["kunde_email"] = "***" }],
                RowCount: 1,
                Truncated: false,
                ElapsedMilliseconds: 3,
                HasMaskedValues: true,
                ColumnDescriptions:
                [
                    new SqlResultColumn("auftrag_id", typeof(int)),
                    new SqlResultColumn("kunde_email", typeof(string))
                ],
                MaskedColumns: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "kunde_email" }));
        });

        var (guardrail, _, audit, sqlService, _) = CreatePipeline(registry, proc);
        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @gebiet)",
            parameters = new Dictionary<string, object?> { ["gebiet"] = "Nord" }
        });

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());

        result.IsSuccess.ShouldBeTrue();
        result.IsMasked.ShouldBeTrue();
        sqlService.CallCount.ShouldBe(0);
        proc.CallCount.ShouldBe(1);
        proc.LastTransport.ShouldBe(ProcedureCallTransport.Mcp);

        using var doc = JsonDocument.Parse(result.ContentJson);
        var root = doc.RootElement;
        root.GetProperty("rowCount").GetInt32().ShouldBe(1);
        root.GetProperty("truncated").GetBoolean().ShouldBeFalse();
        root.GetProperty("pagingUnavailable").GetString().ShouldBe("procedure");
        root.TryGetProperty("next", out _).ShouldBeFalse();
        root.GetProperty("page").GetProperty("size").GetInt32().ShouldBe(100);
        root.GetProperty("columns")[1].GetProperty("name").GetString().ShouldBe("kunde_email");
        root.GetProperty("columns")[1].GetProperty("masked").GetBoolean().ShouldBeTrue();
        root.GetProperty("rows")[0].GetProperty("auftrag_id").GetInt32().ShouldBe(42);
        root.GetProperty("rows")[0].GetProperty("kunde_email").GetString().ShouldBe("***");
        audit.Entries.ShouldContain(e => e.Decision == "ALLOW");
    }

    [Fact]
    public async Task QuerySql_CallWithPositionalParameterAndDatasetFacts_ResolvesFactsAndCapsPageSize()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var ordersMeta = ActiveTable(OrdersTable);
        var rows = Enumerable.Range(1, 5)
            .Select(i => (IReadOnlyDictionary<string, object?>)new Dictionary<string, object?>
            {
                ["auftrag_id"] = i,
                ["kunde_email"] = $"u{i}@example.test"
            })
            .ToList();

        var proc = new StubProcedureExecutionService((_, inputs, _, _) =>
        {
            inputs!["gebiet"]!.ToString().ShouldBe("Sued");
            inputs["limit"].ShouldBe(2);
            return Task.FromResult(new GovernedProcedureResult(
                Columns: ["auftrag_id", "kunde_email"],
                Rows: rows,
                RowCount: rows.Count,
                Truncated: false,
                ElapsedMilliseconds: 2,
                DatasetFacts:
                [
                    new Autheris.Application.Sql.Tree.DatasetAccessFacts(
                        OrdersTable,
                        [],
                        ["Region filter"])
                ]));
        });

        var options = EnabledOptions(maxResultRows: 2, maxAllowedRows: 500);
        var (guardrail, _, _, _, _) = CreatePipeline(
            registry,
            proc,
            catalogVisibility: new SingleTableVisibility(ordersMeta),
            options: options);

        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(@g)",
            parameters = new Dictionary<string, object?> { ["g"] = "Sued" },
            page = new { size = 10 },
            datasetFacts = true
        });

        var result = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());

        result.IsSuccess.ShouldBeTrue();
        result.PageSizeCapped.ShouldBeTrue();

        using var doc = JsonDocument.Parse(result.ContentJson);
        var root = doc.RootElement;
        root.GetProperty("rowCount").GetInt32().ShouldBe(2);
        root.GetProperty("truncated").GetBoolean().ShouldBeTrue();
        root.GetProperty("page").GetProperty("size").GetInt32().ShouldBe(2);
        root.GetProperty("pagingUnavailable").GetString().ShouldBe("procedure");
        var factTable = root.GetProperty("datasetFacts").GetProperty("tables")[0];
        factTable.GetProperty("dataset").GetString().ShouldBe("salesdb.sales.auftraege");
        factTable.GetProperty("rowFilterApplied").GetBoolean().ShouldBeTrue();
        root.GetProperty("datasetFacts").GetProperty("truncated").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    public async Task QuerySql_CallEnvelopeMatchesSharedWebSqlProcedureResultJsonAndEnforcesRealGovernance()
    {
        var (def, val) = MakeRegionProcedure(rowScopeKey: ["auftrag_id"]);
        var registry = ActiveRegistry((def, val));
        var ordersMeta = ActiveTable(OrdersTable);
        var decision = TableAccessDecision.Allowed(
            OrdersTable,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["auftrag_id"] = ColumnAccessLevel.Clear,
                ["kunde_email"] = ColumnAccessLevel.Mask
            },
            rowFilterSql: "region = 'Nord'");

        var invoker = new StubProcedureInvoker((_, raw, _, _, _) =>
        {
            raw["gebiet"]!.ToString().ShouldBe("Nord");
            return Task.FromResult(new RawProcedureResult(
                ["auftrag_id", "kunde_email"],
                [new object?[] { 10, "a@x.test" }, new object?[] { 11, "b@x.test" }],
                false));
        });

        var rowScope = new StubProcedureRowScope(new HashSet<string>([RowScopeKeys.Normalize([10])!], StringComparer.Ordinal));
        var service = new GovernedProcedureExecutionService(
            registry,
            invoker,
            Options.Create(EnabledOptions()),
            new NullAuditLogRepository(),
            new InMemoryTableMetadataRepository([ordersMeta]),
            new InMemoryConsentRepository(),
            new StaticConsentResolution(decision),
            new RedactMaskingProvider(),
            rowScope: rowScope,
            concurrencyGate: GrantAllReadConcurrencyGate.Instance);

        var (guardrail, _, _, _, _) = CreatePipeline(
            registry,
            service,
            procedureCatalog: new ProcedureCatalog(registry, service),
            tables: [ordersMeta],
            catalogVisibility: new SingleTableVisibility(ordersMeta),
            options: EnabledOptions(maxResultRows: 25));

        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @gebiet)",
            parameters = new Dictionary<string, object?> { ["gebiet"] = "Nord" },
            page = new { size = 25 },
            datasetFacts = true
        });

        var mcpResult = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.QuerySql, args),
            Session());
        mcpResult.IsSuccess.ShouldBeTrue();
        mcpResult.IsMasked.ShouldBeTrue();

        GovernedProcedureResult directResult;
        using (ProcedureCallScope.Enter(ProcedureCallTransport.WebSql))
        {
            directResult = await service.ExecuteAsync(
                "auftraege_im_gebiet",
                new Dictionary<string, object?> { ["gebiet"] = "Nord", ["limit"] = 25 },
                PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(
                    [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1001"), new Claim("tid", TestTenant.Value!)],
                    "Test"))),
                TestTenant);
        }

        var directFacts = await Autheris.Application.Sql.Tree.SqlDatasetFacts.ResolveAsync(
            new SingleTableVisibility(ordersMeta),
            new CatalogCaller(new ClaimsPrincipal(), TestTenant, CatalogChannel.Rest),
            directResult.DatasetFacts,
            CancellationToken.None);

        var httpEnvelope = WebSqlProcedureResultJson.SerializeEnvelope(
            directResult,
            directResult.Rows,
            directResult.RowCount,
            directResult.Truncated,
            new GovernedSqlPageResponse(1, 0, 25),
            pagingUnavailable: "procedure",
            datasetFacts: directFacts,
            definition: def);

        mcpResult.ContentJson.ShouldBe(httpEnvelope);
    }

    [Fact]
    public async Task QuerySql_CallWithIncompatibleOptions_RejectedFailClosed()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        var proc = new StubProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must not execute."));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc, options: EnabledOptions(maxAllowedRows: 50));

        string[] invalidPayloads =
        [
            JsonSerializer.Serialize(new { sql = "CALL auftraege_im_gebiet(@g)", parameters = new { g = "Nord" }, view = new { totalCount = true } }),
            JsonSerializer.Serialize(new { sql = "CALL auftraege_im_gebiet(@g)", parameters = new { g = "Nord" }, next = "token-1" }),
            JsonSerializer.Serialize(new { sql = "CALL auftraege_im_gebiet(@g)", parameters = new { g = "Nord" }, page = new { size = 5, offset = 0 } }),
            JsonSerializer.Serialize(new { sql = "CALL auftraege_im_gebiet(@g)", parameters = new { g = "Nord" }, page = new { size = 0 } }),
            JsonSerializer.Serialize(new { sql = "CALL auftraege_im_gebiet(@g)", parameters = new { g = "Nord" }, page = new { size = 51 } })
        ];

        foreach (var payload in invalidPayloads)
        {
            var res = await guardrail.ExecuteToolWithGuardrailAsync(
                new McpToolCallRequest(McpDatasetTools.QuerySql, payload),
                Session());
            res.IsSuccess.ShouldBeFalse();
            McpErrorEnvelopeAssert.Code(res).ShouldBe(McpErrorCodes.InvalidParams);
        }

        proc.CallCount.ShouldBe(0);
    }

    [Fact]
    public async Task QuerySql_CallMapsProcedureExceptionsConsistently()
    {
        var registry = ActiveRegistry(MakeRegionProcedure());
        Exception nextException = new ProcedureBusinessException(50001, "1", mappedCode: "PROCEDURE_CUST_CODE", mappedMessage: "Sensitive business detail");
        var proc = new StubProcedureExecutionService((_, _, _, _) => Task.FromException<GovernedProcedureResult>(nextException));
        var (guardrail, _, _, _, _) = CreatePipeline(registry, proc);
        var args = JsonSerializer.Serialize(new
        {
            sql = "CALL auftraege_im_gebiet(gebiet => @g)",
            parameters = new Dictionary<string, object?> { ["g"] = "Nord" }
        });

        var rejected = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());
        McpErrorEnvelopeAssert.Code(rejected).ShouldBe(McpErrorCodes.ProcedureRejected);
        rejected.ContentJson.ShouldNotContain("Sensitive business detail");

        nextException = new ProcedureUnavailableException("Downstream offline");
        var unavailable = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());
        McpErrorEnvelopeAssert.Code(unavailable).ShouldBe("SERVICE_UNAVAILABLE");
        McpErrorEnvelopeAssert.Error(unavailable.ContentJson).GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5);

        nextException = new GatewayThrottledException(retryAfterSeconds: 12);
        var throttled = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());
        McpErrorEnvelopeAssert.Code(throttled).ShouldBe(McpErrorCodes.RateLimitExceeded);
        McpErrorEnvelopeAssert.Error(throttled.ContentJson).GetProperty("retryAfterSeconds").GetInt32().ShouldBe(12);

        nextException = new ArgumentException("bad input");
        var invalidArg = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());
        McpErrorEnvelopeAssert.Code(invalidArg).ShouldBe(McpErrorCodes.ProcedureArgumentInvalid);

        nextException = new TransportNotAllowedException("salesdb", Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Mcp);
        var transport = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());
        McpErrorEnvelopeAssert.Code(transport).ShouldBe(McpErrorCodes.TransportNotAllowed);

        // #1817: a source disabled between the rewrite and the transport gate answers like the rewrite's refusal of a source that is not
        // usable, never with the transport code that would confirm the dataset exists.
        nextException = new TransportNotAllowedException("salesdb", Autheris.Domain.Options.DataSources.DataSourceTransportFlags.Mcp) { SourceNotUsable = true };
        var notUsable = await guardrail.ExecuteToolWithGuardrailAsync(new McpToolCallRequest(McpDatasetTools.QuerySql, args), Session());
        var rewriteRefusal = McpToolError.FailSql(new Autheris.Application.Sql.WebSqlPolicyException(
            Autheris.Application.Sql.Services.SqlDataSourceResolver.DataSourceNotEnabledMessage));
        McpErrorEnvelopeAssert.Code(notUsable).ShouldBe(McpErrorEnvelopeAssert.Code(rewriteRefusal));
        notUsable.ContentJson.ShouldNotContain(McpErrorCodes.TransportNotAllowed);
        notUsable.ContentJson.ShouldNotContain("salesdb");
    }

    [Fact]
    public void QuerySql_ToolDescription_DocumentsCallSupportWithoutInlineKeyword()
    {
        var tool = QuerySqlTool;
        tool.Description.ShouldNotBeNullOrWhiteSpace();
        tool.Description.ShouldContain("CALL <procedure_name>");
        tool.Description.ShouldContain("@name");
        tool.Description.ShouldContain("POST /api/v1/sql");
        tool.Description.ShouldContain("pagingUnavailable");
        tool.Description.ShouldNotContain("inline", Case.Insensitive);

        using var schema = JsonDocument.Parse(tool.InputJsonSchema);
        var sqlDesc = schema.RootElement.GetProperty("properties").GetProperty("sql").GetProperty("description").GetString();
        sqlDesc.ShouldNotBeNullOrWhiteSpace();
        sqlDesc.ShouldContain("CALL");
    }

    private static InMemoryProcedureRegistry ActiveRegistry(params (ProcedureDefinition Def, ProcedureValidationResult Validation)[] entries)
    {
        var registry = new InMemoryProcedureRegistry();
        foreach (var (def, validation) in entries)
        {
            registry.Register(def);
            registry.MarkActive(def.Name, validation);
        }

        return registry;
    }

    private static T Dummy<T>() where T : class => DispatchProxy.Create<T, UnusedProxy>();

    public class UnusedProxy : DispatchProxy
    {
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => throw new NotSupportedException();
    }

    private sealed class NoDemo : IDemoDataSwitch
    {
        public bool Enabled => false;
    }

    private sealed class HandlerQueryExecutor(McpToolExecutionHandler handler) : IMcpQueryExecutor
    {
        public Task<string> ExecuteOperationAsync(
            McpToolDefinition tool,
            string argumentsJson,
            McpSessionContext sessionContext,
            CancellationToken cancellationToken = default) =>
            handler.ExecuteToolAsync(tool, argumentsJson, sessionContext, cancellationToken);
    }

    private sealed class StaticProcedureCatalog(InMemoryProcedureRegistry registry) : IProcedureCatalog
    {
        public Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<RegisteredProcedure>>(registry.GetAll());

        public Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            Task.FromResult(registry.TryGet(tenantId, name, out var reg) || registry.TryGet(name, out reg) ? reg : null);
    }

    private sealed class CountingSqlService : IGovernedSqlExecutionService
    {
        public int CallCount { get; private set; }

        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            CallCount++;
            throw new NotSupportedException();
        }

        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, Func<DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default)
        {
            CallCount++;
            throw new NotSupportedException();
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            CallCount++;
            throw new NotSupportedException();
        }

        public async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, TenantId tenantId, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
        {
            CallCount++;
            await Task.CompletedTask;
            throw new NotSupportedException();
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) => Task.CompletedTask;
        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, string? dataSourceName, CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StubProcedureExecutionService(
        Func<string, IReadOnlyDictionary<string, object?>?, ClaimsPrincipal, TenantId, Task<GovernedProcedureResult>> handler)
        : IProcedureExecutionService
    {
        public int CallCount { get; private set; }
        public ProcedureCallTransport LastTransport { get; private set; }

        public Task<GovernedProcedureResult> ExecuteAsync(
            string name,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            CallCount++;
            LastTransport = ProcedureCallScope.Transport;
            return handler(name, rawInputs, user, tenantId);
        }

        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult(procedure.State == ProcedureState.Active);
    }

    private sealed class StubProcedureInvoker(
        Func<ProcedureDefinition, IReadOnlyDictionary<string, object?>, ProcedureSecurityContext, int, CancellationToken, Task<RawProcedureResult>> handler)
        : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(
            ProcedureDefinition definition,
            IReadOnlyDictionary<string, object?> clientValues,
            ProcedureSecurityContext security,
            int rowBudget,
            CancellationToken ct) => handler(definition, clientValues, security, rowBudget, ct);
    }

    private sealed class StaticConsentResolution(TableAccessDecision decision) : IConsentResolutionService
    {
        public TableAccessDecision ResolveAccess(
            Sid userSid,
            IReadOnlySet<Sid> subjectGroupSids,
            IReadOnlySet<string> userRoles,
            TableIdentifier table,
            IReadOnlyList<Consent> activeConsents,
            DatabaseDialect dialect = DatabaseDialect.SqlServer,
            IReadOnlySet<Sid>? allUserSids = null,
            IReadOnlySet<string>? callerScopes = null) => decision;
    }

    private sealed class RedactMaskingProvider : IColumnMaskingProvider
    {
        public object? MaskValue(string columnName, object? rawValue, MaskingRule rule) => "***";
    }

    private sealed class StubProcedureRowScope(IReadOnlySet<string> allowedKeys) : IProcedureRowScopeResolver
    {
        public Task<IReadOnlySet<string>> GetAllowedKeysAsync(
            ProcedureDefinition definition,
            TableMetadata table,
            TableAccessDecision decision,
            IReadOnlyList<string> keyColumns,
            IReadOnlyList<object?[]> candidateKeys,
            ProcedureSecurityContext security,
            CancellationToken ct) => Task.FromResult(allowedKeys);
    }

    private sealed class SingleTableVisibility(TableMetadata visible) : ICatalogVisibilityService
    {
        public ValueTask<CatalogVisibleSet> GetVisibleAsync(CatalogCaller caller, Autheris.Application.Governance.Contracts.SchemaContractDefinition? contract = null, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public ValueTask<CatalogVisibleRow?> FindVisibleAsync(CatalogCaller caller, TableIdentifier table, CancellationToken ct = default) =>
            ValueTask.FromResult<CatalogVisibleRow?>(table.Equals(visible.Identifier) ? new CatalogVisibleRow(visible, CatalogOutputShape.Full) : null);

        public ValueTask<IReadOnlySet<TableIdentifier>> FilterVisibleAsync(CatalogCaller caller, IReadOnlyCollection<TableIdentifier> candidates, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

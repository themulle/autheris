namespace Autheris.Tests.Unit.Governance;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Governance.Analysis;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Services;
using Autheris.Application.Sql.Services;
using TrinoSqlEngine.Ast.Emit;
using Autheris.Application.State.Caching.Interfaces;
using Autheris.Application.State.Caching.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Mcp;
using Autheris.Infrastructure.RateLimiting;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Mcp;
using Autheris.Tests.Unit.TestDoubles;
using Autheris.Tests.Unit.TestSupport;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using RequestContext = Autheris.Domain.Model.RequestContext;

/// <summary>
/// Issue #1335 (Option A): restricted agent scope static cross-scope query check without DB reads or value disclosure.
/// </summary>
public sealed class Issue1335RestrictedScopeQueryCheckTests
{
    private const string DataSource = "demo";
    private const string RestrictedScope = "Agent.Read";
    private const string TargetReadScope = "User.Read";
    private static readonly TableIdentifier DemoTableId = new(DataSource, "main", "t");

    private static ClaimsPrincipal Caller(
        string sid = "S-1-USER",
        string scope = RestrictedScope,
        params string[] roles)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, sid),
            new(ClaimTypes.PrimarySid, sid),
            new("sid", sid),
            new("scp", scope)
        };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        return PipelinePrincipals.MarkComplete(new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth")));
    }

    private static TableMetadata CreateDemoTable() => new()
    {
        Identifier = DemoTableId,
        Table = new Table
        {
            Id = Guid.NewGuid(),
            SourceName = DataSource,
            SchemaName = "main",
            TableName = "t",
            DisplayName = "t",
            SourceType = "PostgreSQL",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "integer" },
            new TableColumn { ColumnName = "region", DataType = "text" },
            new TableColumn { ColumnName = "amount", DataType = "decimal" },
            new TableColumn { ColumnName = "masked_col", DataType = "text" },
            new TableColumn { ColumnName = "secret_col", DataType = "text" },
            new TableColumn { ColumnName = "tenant_id", DataType = "varchar" }
        ],
        PrimaryKeyColumns = ["id"]
    };

    private static Consent AllowConsent(string sid = "S-1-USER", params ConsentColumnRule[] rules) => new()
    {
        TableIdentifier = DemoTableId,
        Effect = ConsentEffect.Allow,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(5),
        ColumnRules = rules.Length > 0
            ? [.. rules]
            :
            [
                new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "tenant_id", AccessLevel = ColumnAccessLevel.Clear },
                new ConsentColumnRule { ColumnName = "masked_col", AccessLevel = ColumnAccessLevel.Mask },
                new ConsentColumnRule { ColumnName = "secret_col", AccessLevel = ColumnAccessLevel.Deny }
            ]
    };

    private static (
        QueryAnalysisService Service,
        SpySqlConnectionFactory Connections,
        InMemoryAuditLogRepository Audit,
        GovernedSqlExecutionService Governed) CreateHarness(
            string[] allowedTargetScopes,
            Consent[] consents,
            ISqlCompileParityCheck? compileCheckOverride = null,
            IRestrictedScopePolicy? restrictedScopePolicy = null)
    {
        var tables = new InMemoryTableMetadataRepository([CreateDemoTable()]);
        var consentRepository = new InMemoryConsentRepository(consents);
        var audit = new InMemoryAuditLogRepository();
        var connections = new SpySqlConnectionFactory();
        var quota = new RecordingCostQuota();

        var gatewayOptions = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = DataSource,
                DefaultMaxRows = 100,
                MaxAllowedRows = 500
            },
            Mcp = new McpOptions
            {
                Enabled = true,
                MaxResultRows = 50
            },
            RateLimiting = new RateLimitingOptions
            {
                ClientTiers = new ClientTierOptions
                {
                    TierLimits = new Dictionary<string, ClientTierLimitOverride>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["Agent"] = new() { MaxCostPerQuery = 100, MaxTokensCapacity = 200 },
                        ["Standard"] = new() { MaxCostPerQuery = 5000, MaxTokensCapacity = 10000 }
                    },
                    ScopeTierMappings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        [RestrictedScope] = "Agent",
                        [TargetReadScope] = "Standard"
                    }
                }
            }
        });

        var governed = GovernedSqlExecutionServiceFactory.Create(
            gatewayOptions,
            audit,
            executionGuard: GovernedTestSupport.Guard,
            consentResolution: new ConsentResolutionService(),
            tableRepository: tables,
            policyFactory: GovernedTestSupport.PolicyFactory(tables, gatewayOptions),
            typedPolicies: GovernedTestSupport.TypedPolicies(gatewayOptions),
            connectionFactory: connections,
            environment: new TestHostEnvironment("Development"),
            logger: NullLogger<GovernedSqlExecutionService>.Instance,
            consentRepository: consentRepository,
            costQuota: quota);

        var queryAnalysisSettings = Options.Create(new QueryAnalysisSettings
        {
            AllowedTargetScopes = [.. allowedTargetScopes]
        });

        var tierResolver = new ClientTierResolver(NullLogger<ClientTierResolver>.Instance, gatewayOptions);

        var service = new QueryAnalysisService(
            tables,
            consentRepository,
            AnalysisDecisions.Over(consentRepository, restrictedScopes: restrictedScopePolicy),
            audit,
            gatewayOptions: gatewayOptions,
            restrictedScopes: restrictedScopePolicy ?? RestrictedScopePolicy.Default,
            clientTierResolver: tierResolver,
            rateLimiterService: new InMemoryRateLimiterService(),
            queryAnalysisSettings: queryAnalysisSettings,
            compileCheck: compileCheckOverride ?? new GovernedSqlCompileParityCheck(governed));

        return (service, connections, audit, governed);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestrictedCaller_CrossScopeCheck_EvaluatesUnderTargetScope_ZeroDbReads_ReturnsCostAndIndexHints()
    {
        var consent = AllowConsent(
            "S-1-USER",
            new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "tenant_id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "secret_col", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "secret_col", AccessLevel = ColumnAccessLevel.Mask, ApplicableScopes = [RestrictedScope] });

        var hintCheck = new CapturingCompileParityCheck(
            [new WebSqlIndexHint("t", "NO_USABLE_INDEX", ["region"])]);

        var (service, connections, _, _) = CreateHarness(
            [TargetReadScope],
            [consent],
            compileCheckOverride: hintCheck);

        var caller = Caller(sid: "S-1-USER", scope: RestrictedScope);

        // First verify the caller's own restricted scope still sees secret_col as masked.
        var ownScopeResult = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT id, secret_col FROM demo.main.t WHERE region = @r", DataSource, "q1")],
            caller);
        ownScopeResult.ValidationReport.OutputColumns
            .Single(c => c.Column == "secret_col")
            .EffectiveAccessLevel.ShouldBe(ColumnAccessLevel.Mask);

        // Under targetScope = User.Read, secret_col is clear, cost limit comes from Standard tier (5000), and IndexHints are returned.
        var result = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT id, secret_col FROM demo.main.t WHERE region = @r", DataSource, "q1")],
            caller,
            targetPrincipal: null,
            targetScope: TargetReadScope);

        result.SourceDatabaseReadsExecuted.ShouldBe(0);
        connections.CreateCalls.ShouldBeEmpty();
        result.ValidationReport.IsValid.ShouldBeTrue(string.Join(" | ", result.ValidationReport.Diagnostics.Select(d => $"{d.Code}:{d.Message}")));
        result.AccessRequirements.IsFullyAuthorized.ShouldBeTrue();
        result.ValidationReport.OutputColumns
            .Single(c => c.Column == "secret_col")
            .EffectiveAccessLevel.ShouldBe(ColumnAccessLevel.Clear);
        result.ValidationReport.CostEstimate.MaxAllowedCost.ShouldBe(Math.Min(WebSqlCostOptions.DefaultMaxStatementCost, 10000));
        result.ValidationReport.CostEstimate.IsWithinCostLimit.ShouldBeTrue();
        result.ValidationReport.CostEstimate.RowsPerRequest.ShouldNotBeNull();
        result.ValidationReport.CostEstimate.Requests.ShouldNotBeNull();
        result.ValidationReport.IndexHints.ShouldNotBeNull();
        result.ValidationReport.IndexHints.ShouldContain(h => h.Table == "t" && h.HelpfulIndexColumns.Contains("region"));

        hintCheck.LastReadOnlyRequired.ShouldBe(true);
        hintCheck.LastPrincipal.ShouldNotBeNull();
        TokenAccessScope.GetScopes(hintCheck.LastPrincipal).ShouldBe([TargetReadScope]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestrictedCaller_CrossScopeCheck_RealGovernedDryRun_ReturnsIndexHintsAndZeroConnections()
    {
        var consent = AllowConsent(
            "S-1-USER",
            new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "region", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "amount", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "tenant_id", AccessLevel = ColumnAccessLevel.Clear });

        var (service, connections, _, _) = CreateHarness([TargetReadScope], [consent]);

        var result = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT id, amount FROM demo.main.t WHERE amount > 10", DataSource, "q1")],
            Caller(sid: "S-1-USER", scope: RestrictedScope),
            targetPrincipal: null,
            targetScope: TargetReadScope);

        connections.CreateCalls.ShouldBeEmpty();
        result.SourceDatabaseReadsExecuted.ShouldBe(0);
        result.ValidationReport.IsValid.ShouldBeTrue();
        result.AccessRequirements.IsFullyAuthorized.ShouldBeTrue();
        result.ValidationReport.IndexHints.ShouldNotBeNull();
        result.ValidationReport.IndexHints.ShouldContain(h => h.HelpfulIndexColumns.Contains("amount"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TargetScope_DmlStatement_RefusedEvenWhenAllowedInSql()
    {
        var consent = AllowConsent("S-1-USER");
        var (service, connections, _, _) = CreateHarness([TargetReadScope], [consent]);

        var result = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("INSERT INTO demo.main.t (id, amount) VALUES (1, 2)", DataSource, "q1")],
            Caller(sid: "S-1-USER", scope: RestrictedScope),
            targetPrincipal: null,
            targetScope: TargetReadScope);

        connections.CreateCalls.ShouldBeEmpty();
        result.ValidationReport.IsValid.ShouldBeFalse();
        result.ValidationReport.Diagnostics.ShouldContain(
            d => d.Code == GovernedSqlErrorCodes.MethodNotAllowed,
            string.Join(" | ", result.ValidationReport.Diagnostics.Select(d => $"{d.Code}:{d.Message}")));
        result.ValidationReport.IndexHints.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TargetScope_EmptyAllowlistAndNonAllowlistedScope_FailClosed()
    {
        var consent = AllowConsent("S-1-USER");
        var (emptyAllowlistService, _, _, _) = CreateHarness([], [consent]);

        await Should.ThrowAsync<ArgumentException>(() =>
            emptyAllowlistService.AnalyzeQueriesAsync(
                [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.t", DataSource)],
                Caller(sid: "S-1-USER", scope: RestrictedScope),
                targetPrincipal: null,
                targetScope: TargetReadScope));

        var (allowlistedService, _, _, _) = CreateHarness([TargetReadScope], [consent]);
        await Should.ThrowAsync<ArgumentException>(() =>
            allowlistedService.AnalyzeQueriesAsync(
                [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.t", DataSource)],
                Caller(sid: "S-1-USER", scope: RestrictedScope),
                targetPrincipal: null,
                targetScope: "Admin.Write"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TargetScope_StripsAdminAndSimulationRoles_NeverBypassesMissingGrant_AndBlocksCrossPrincipal()
    {
        var capturing = new CapturingCompileParityCheck(
            [new WebSqlIndexHint("t", "NO_USABLE_INDEX", ["region"])]);
        var (service, connections, _, _) = CreateHarness(
            [TargetReadScope],
            consents: [],
            compileCheckOverride: capturing);

        var adminCaller = Caller(sid: "S-1-ADMIN", scope: RestrictedScope, nameof(GatewayRole.GatewayAdmin), "governance:simulate");

        var missingConsentResult = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.t WHERE region = @r", DataSource, "q1")],
            adminCaller,
            targetPrincipal: null,
            targetScope: TargetReadScope);

        connections.CreateCalls.ShouldBeEmpty();
        missingConsentResult.AccessRequirements.IsFullyAuthorized.ShouldBeFalse();
        missingConsentResult.ValidationReport.IndexHints.ShouldBeNull();
        capturing.LastPrincipal.ShouldNotBeNull();
        capturing.LastPrincipal.IsInRole(nameof(GatewayRole.GatewayAdmin)).ShouldBeFalse();
        capturing.LastPrincipal.IsInRole("governance:simulate").ShouldBeFalse();

        // Cross-principal request without governance:simulate role is rejected.
        var nonSimulator = Caller(sid: "S-1-AGENT", scope: RestrictedScope, "Reader");
        var httpContext = new DefaultHttpContext { User = nonSimulator };
        var httpResult = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(
            new AnalyzeQueriesHttpRequest(
                [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.t", DataSource)],
                TargetSubjectId: "S-1-OTHER",
                TargetScope: TargetReadScope),
            httpContext,
            service,
            CancellationToken.None);

        var problem = httpResult.ShouldBeOfType<ProblemHttpResult>();
        problem.StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task TargetScope_WithholdsIndexHintsWhenInvalidOrDenied_AndHidesUnauthorizedTableOracle()
    {
        var consent = AllowConsent(
            "S-1-USER",
            new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
            new ConsentColumnRule { ColumnName = "masked_col", AccessLevel = ColumnAccessLevel.Mask });

        var (service, _, _, _) = CreateHarness([TargetReadScope], [consent]);
        var caller = Caller(sid: "S-1-USER", scope: RestrictedScope);

        // Query filtering on masked column -> denied with FILTER_ON_MASKED_COLUMN and null IndexHints.
        var maskedFilter = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.t WHERE masked_col = @v", DataSource)],
            caller,
            targetPrincipal: null,
            targetScope: TargetReadScope);

        maskedFilter.ValidationReport.IsValid.ShouldBeFalse();
        maskedFilter.ValidationReport.IndexHints.ShouldBeNull();

        // Unknown table vs unconsented hidden/missing table: both fail without exposing index hints.
        var missingTable = await service.AnalyzeQueriesAsync(
            [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.nonexistent", DataSource)],
            caller,
            targetPrincipal: null,
            targetScope: TargetReadScope);

        missingTable.ValidationReport.IndexHints.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RestAndMcp_AnalyzeQuery_EnforceAllowlist_WriteMandatoryAudit_AndNeverReturnRowValues()
    {
        var consent = AllowConsent("S-1-USER");
        var (service, connections, audit, governed) = CreateHarness([TargetReadScope], [consent]);
        var caller = Caller(sid: "S-1-USER", scope: RestrictedScope);

        // 1. REST endpoint records AdditionalDetails["target_scope"] on valid and invalid targetScope.
        var auditContext = new AuditContext();
        var okHttp = new DefaultHttpContext { User = caller };
        okHttp.Features.Set(auditContext);

        var restOk = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(
            new AnalyzeQueriesHttpRequest(
                [QueryAnalysisItem.FromSql("SELECT id, amount FROM demo.main.t WHERE amount > 10", DataSource)],
                TargetScope: "api://autheris/" + TargetReadScope),
            okHttp,
            service,
            CancellationToken.None);

        restOk.ShouldBeOfType<Ok<QueryAnalysisResult>>();
        auditContext.AdditionalDetails["target_scope"].ShouldBe(TargetReadScope);

        var badAuditContext = new AuditContext();
        var badHttp = new DefaultHttpContext { User = caller };
        badHttp.Features.Set(badAuditContext);

        var restBad = await QueryAnalysisAndProfilingEndpoints.HandleAnalyzeQueriesAsync(
            new AnalyzeQueriesHttpRequest(
                [QueryAnalysisItem.FromSql("SELECT id FROM demo.main.t", DataSource)],
                TargetScope: "Disallowed.Scope"),
            badHttp,
            service,
            CancellationToken.None);

        var badProblem = restBad.ShouldBeOfType<ProblemHttpResult>();
        badProblem.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        badAuditContext.AdditionalDetails["target_scope"].ShouldBe("INVALID");

        // 2. MCP guardrail + McpToolExecutionHandler end-to-end execution of analyze_query.
        var tables = new InMemoryTableMetadataRepository([CreateDemoTable()]);
        var mcpOptions = Options.Create(new GatewayOptions
        {
            Mcp = new McpOptions
            {
                Enabled = true,
                MaxResultRows = 50
            },
            WebSql = new WebSqlOptions { Enabled = true, DefaultDataSourceName = DataSource }
        });

        var handler = new McpToolExecutionHandler(
            governed,
            new StubDataQueryService(),
            new StubCatalogDiscoveryService(),
            new StubApiDispatcherService(),
            new InMemoryLineageGraphStore(),
            tables,
            gatewayOptions: mcpOptions,
            logger: NullLogger<McpToolExecutionHandler>.Instance,
            queryAnalysisService: service);

        var executor = new GatewayMcpQueryExecutor(
            new UnusedExecutorProvider(),
            new StubGatewayExecutionService(),
            NullLogger<GatewayMcpQueryExecutor>.Instance,
            new FixedOptionsMonitor(mcpOptions.Value),
            new PersistedToolValidator(),
            toolExecutionHandler: handler);

        var registry = new McpToolRegistry(mcpOptions, new FixedDemoData(false));
        var guardrail = new AiDataGuardrailService(
            registry,
            mcpOptions,
            NullLogger<AiDataGuardrailService>.Instance,
            audit,
            queryExecutor: executor,
            decisionPoint: PdpTestDoubles.AllowAll(),
            tableMetadataRepository: tables);

        var session = new McpSessionContext(
            "sess-1335",
            "agent-client",
            DateTimeOffset.UtcNow,
            DateTimeOffset.UtcNow,
            UserSid: "S-1-USER",
            IsReadOnly: true,
            AdditionalClaims: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["scp"] = RestrictedScope
            });

        var allowedMcp = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(
                McpDatasetTools.AnalyzeQuery,
                JsonSerializer.Serialize(new
                {
                    sql = "SELECT id, amount FROM demo.main.t WHERE amount > 10",
                    dataSource = DataSource,
                    targetScope = TargetReadScope
                })),
            session);

        allowedMcp.IsSuccess.ShouldBeTrue(allowedMcp.ErrorMessage);
        using var allowedDoc = JsonDocument.Parse(allowedMcp.ContentJson);
        allowedDoc.RootElement.GetProperty("verdict").GetString().ShouldBe("ALLOWED");
        allowedDoc.RootElement.GetProperty("targetScope").GetString().ShouldBe(TargetReadScope);
        allowedDoc.RootElement.GetProperty("costEstimate").GetProperty("maxAllowedCost").GetInt32().ShouldBe(Math.Min(WebSqlCostOptions.DefaultMaxStatementCost, 10000));
        allowedDoc.RootElement.TryGetProperty("indexHints", out var hintsProp).ShouldBeTrue();
        hintsProp.ValueKind.ShouldBe(JsonValueKind.Array);
        allowedDoc.RootElement.TryGetProperty("rows", out _).ShouldBeFalse();
        allowedDoc.RootElement.TryGetProperty("data", out _).ShouldBeFalse();
        allowedDoc.RootElement.GetProperty("costEstimate").TryGetProperty("estimatedRows", out _).ShouldBeFalse();

        allowedDoc.RootElement.TryGetProperty("maskedColumns", out _).ShouldBeFalse();

        // A statement that runs with a masked output column is allowed and names it.
        var maskedMcp = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(McpDatasetTools.AnalyzeQuery, JsonSerializer.Serialize(new { sql = "SELECT id, masked_col FROM demo.main.t", dataSource = DataSource, targetScope = TargetReadScope })),
            session);
        using var maskedDoc = JsonDocument.Parse(maskedMcp.ContentJson);
        maskedDoc.RootElement.GetProperty("verdict").GetString().ShouldBe("ALLOWED");
        maskedDoc.RootElement.GetProperty("maskedColumns").EnumerateArray().ShouldHaveSingleItem().GetProperty("column").GetString().ShouldBe("masked_col");

        // Non-allowlisted scope via MCP fails closed with INVALID_TARGET_SCOPE.
        var deniedMcp = await guardrail.ExecuteToolWithGuardrailAsync(
            new McpToolCallRequest(
                McpDatasetTools.AnalyzeQuery,
                JsonSerializer.Serialize(new
                {
                    sql = "SELECT id FROM demo.main.t",
                    dataSource = DataSource,
                    targetScope = "Not.Allowlisted"
                })),
            session);

        deniedMcp.IsSuccess.ShouldBeFalse();
        McpErrorEnvelopeAssert.Code(deniedMcp).ShouldBe(McpErrorCodes.InvalidTargetScope);

        connections.CreateCalls.ShouldBeEmpty();
        audit.Entries.ShouldContain(e => e.EventType == "MCP_TOOL_EXECUTION" && e.TargetTable == McpDatasetTools.AnalyzeQuery);
        audit.Entries.ShouldContain(e =>
            e.EventType == AuditEventTypes.QueryAnalysisEvaluated &&
            e.DetailsJson != null &&
            e.DetailsJson.Contains($"\"targetScope\":\"{TargetReadScope}\"", StringComparison.Ordinal));
    }

    private sealed class CapturingCompileParityCheck(IReadOnlyList<WebSqlIndexHint> hints) : ISqlCompileParityCheck
    {
        public ClaimsPrincipal? LastPrincipal { get; private set; }
        public bool LastReadOnlyRequired { get; private set; }

        public Task<SqlCompileParityFailure?> CheckAsync(string sql, ClaimsPrincipal principal, string? dataSourceName, CancellationToken ct)
        {
            LastPrincipal = principal;
            return Task.FromResult<SqlCompileParityFailure?>(null);
        }

        public Task<SqlCompileParityOutcome> CheckWithHintsAsync(
            string sql,
            ClaimsPrincipal principal,
            string? dataSourceName,
            bool readOnlyRequired,
            CancellationToken ct)
        {
            LastPrincipal = principal;
            LastReadOnlyRequired = readOnlyRequired;
            return Task.FromResult(new SqlCompileParityOutcome(null, hints));
        }
    }

    private sealed class FixedDemoData(bool enabled) : IDemoDataSwitch
    {
        public bool Enabled => enabled;
    }

    private sealed class FixedOptionsMonitor(GatewayOptions value) : IOptionsMonitor<GatewayOptions>
    {
        public GatewayOptions CurrentValue => value;
        public GatewayOptions Get(string? name) => value;
        public IDisposable? OnChange(Action<GatewayOptions, string?> listener) => null;
    }

    private sealed class UnusedExecutorProvider : IRequestExecutorProvider
    {
        public ImmutableArray<string> SchemaNames { get; } = [ISchemaDefinition.DefaultName];
        public ValueTask<IRequestExecutor> GetExecutorAsync(string? schemaName = null, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed class StubDataQueryService : IGovernedDataQueryService
    {
        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default)
            => throw new NotSupportedException();
    }

    private sealed class StubApiDispatcherService : IApiDispatcherService
    {
        public Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> InvokeApiAsync(string endpoint, string method, IReadOnlyDictionary<string, object?>? parameters = null, object? body = null, RequestContext? context = null, CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetOpenApiJsonAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetStaticOpenApiJsonAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
        public Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default) => throw new NotSupportedException();
    }

    private sealed class StubGatewayExecutionService : IGatewayExecutionService
    {
        public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(
            ClaimsPrincipal? principal, TableIdentifier table, int? first = null, int? after = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<(IReadOnlyList<IReadOnlyDictionary<string, object?>> Rows, TableAccessDecision Decision)> ExecuteTableQueryAsync(
            ClaimsPrincipal? principal, TableIdentifier table, int? first, int? after,
            IReadOnlyDictionary<string, object?>? queryArguments, IReadOnlyList<string>? requestedFields = null,
            IReadOnlyDictionary<string, string[]>? requestHeaders = null, CancellationToken ct = default)
            => throw new NotSupportedException();

        public Task<TableAccessDecision> CheckTableAccessAsync(ClaimsPrincipal? principal, TableIdentifier table, CancellationToken ct = default)
            => throw new NotSupportedException();
    }
}

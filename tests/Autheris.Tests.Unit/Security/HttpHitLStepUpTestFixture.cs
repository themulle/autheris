using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Middleware;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.DataSources;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.OData;
using Autheris.Application.Olap;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Security;
using Autheris.Application.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Materialization;
using Autheris.Application.Sql.Policy;
using Autheris.Application.Sql.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Sql;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Autheris.Tests.Unit.Security;

internal sealed class HitLHttpTestFixture
{
    public static readonly TableIdentifier SecretTable = new("pg", "hr", "salaries");
    public static readonly TableIdentifier SecondSecretTable = new("pg", "hr", "salaries_v2");
    public static readonly TableIdentifier ClassifiedTable = new("pg", "hr", "medical_notes");
    public static readonly TableIdentifier UngrantedSecretTable = new("pg", "hr", "secret_ungranted");
    public static readonly TableIdentifier PublicTable = new("pg", "hr", "public_departments");
    public static readonly TableIdentifier UngrantedPlainTable = new("pg", "hr", "plain_ungranted");
    public static readonly TableIdentifier MissingTable = new("pg", "hr", "no_such_table");

    public ClaimsPrincipal AgentAlice { get; } = CreatePrincipal("agent-alice", "Agent.Read", "reader");
    public ClaimsPrincipal AgentBob { get; } = CreatePrincipal("agent-bob", "Agent.Read", "reader");
    public ClaimsPrincipal HumanCarol { get; } = CreatePrincipal("human-carol", "Apps.Read", "reader");

    public IOptions<GatewayOptions> Options { get; }
    public HitLStepUpApprovalService ApprovalService { get; }
    public InMemoryTableMetadataRepository MetadataRepo { get; } = new();
    public InMemoryConsentRepository ConsentRepo { get; } = new();
    public InMemoryAuditLogRepository AuditRepo { get; } = new();
    public InMemoryAuditWriter AuditWriter { get; }
    public StaticProtectionMap ProtectionProvider { get; } = new();
    public InMemoryProcedureRegistry ProcedureRegistry { get; } = new();
    public Autheris.Tests.Common.Fakes.InMemoryKeyVaultSecretProvider VaultSecrets { get; } =
        new("hitl-stepup-test-hmac-key-at-least-32-bytes-long!!");
    public AccessDecisionPoint Pdp { get; }
    public ErrorSanitizingFilter ErrorSanitizingFilter { get; }
    public ODataHandler ODataHandler { get; }
    public StubTimeProvider TimeProvider { get; } = new(new DateTimeOffset(2026, 12, 4, 7, 0, 0, TimeSpan.Zero));

    private readonly FakeGovernanceEpochStore _govEpochStore = new();
    private readonly AuthoritativeEpochValidationService _tableEpochs = new();
    private readonly WebSqlMaterializationStore _matStore;
    private readonly WebSqlMaterializationHandleCodec _matCodec;
    private readonly GovernancePolicyFactory _policyFactory;
    private readonly TypedPolicySources _typedPolicies;
    private readonly InMemoryConsentCacheService _consentCache = new();
    private readonly IConsentResolutionService _consentResolution = new ConsentResolutionService(new RowFilterSqlBuilder());

    public Autheris.Tests.Common.CapturingLogger<HitLStepUpEnforcer> EnforcerLogger { get; } = new();

    public Autheris.Tests.Common.CapturingLogger<HitLStepUpApprovalService> ApprovalLogger { get; } = new();

    public HitLHttpTestFixture(GatewayOptions? customOptions = null)
    {
        var opts = customOptions ?? new GatewayOptions
        {
            WebSql = new WebSqlOptions
            {
                Enabled = true,
                DefaultDataSourceName = "pg",
                ResultCacheMaxMegabytes = 64
            },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["pg"] = new()
                    {
                        Provider = "PostgreSql",
                        ConnectionString = "Host=localhost;Database=hr",
                        ResultCacheTtlSeconds = 300
                    }
                }
            },
            HitLStepUp = new HitLStepUpOptions
            {
                Enabled = true,
                ApprovalTimeoutSeconds = 120,
                RequireDifferentApprover = true,
                RequireTotp2Fa = false
            },
            DataMasking = new DataMaskingOptions
            {
                HmacSecretKeyVaultRef = "kv://hitl-test-key"
            },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions { Enabled = true }
            }
        };
        Options = Microsoft.Extensions.Options.Options.Create(opts);
        AuditWriter = new InMemoryAuditWriter();
        ApprovalService = new HitLStepUpApprovalService(
            Options,
            ApprovalLogger,
            environment: new TestHostEnvironment("Production"),
            secretProvider: VaultSecrets,
            timeProvider: TimeProvider);

        SeedTablesAndConsents();
        SeedProcedures();

        ProtectionProvider.Classes[SecretTable] = ProtectionClass.Secret;
        ProtectionProvider.Classes[SecondSecretTable] = ProtectionClass.Secret;
        ProtectionProvider.Classes[UngrantedSecretTable] = ProtectionClass.Secret;

        _policyFactory = GovernedTestSupport.PolicyFactory(MetadataRepo, Options);
        _typedPolicies = GovernedTestSupport.TypedPolicies(Options, VaultSecrets);
        Pdp = new AccessDecisionPoint(
            Options,
            _consentResolution,
            ConsentRepo,
            _consentCache,
            NullClientIpResolver.Instance,
            typedPolicies: _typedPolicies,
            restrictedScopes: RestrictedScopePolicy.Default,
            auditWriter: AuditWriter,
            protectionProvider: ProtectionProvider,
            timeProvider: TimeProvider);
        _matStore = new WebSqlMaterializationStore(TimeProvider);
        _matCodec = new WebSqlMaterializationHandleCodec(new CompiledSqlAuditDigester(Options, VaultSecrets, new TestHostEnvironment("Production")));
        ErrorSanitizingFilter = new ErrorSanitizingFilter(new TestHostEnvironment("Production"), NullLogger<ErrorSanitizingFilter>.Instance);
        ODataHandler = ODataHandlerTestFactory.Create(
            MetadataRepo,
            CreateGatewayExecutionService(new HitLStepUpTicketContext()),
            environment: new TestHostEnvironment("Production"),
            policyEnforcer: new ODataQueryPolicyEnforcer(Pdp));
    }

    /// <summary>Number of step-up challenges currently pending (a challenge was created and not yet decided).</summary>
    public int PendingChallengeCount => ApprovalService.GetPendingTickets().Count;

    public Task<HitLApprovalResult> ApproveAsync(string ticketId, string approverSid) =>
        ApprovalService.ApproveStepUpRequestAsync(
            ticketId,
            new HitLApproverContext(approverSid, [approverSid]));

    /// <summary>Replaces the approval service handed to enforcers built by this fixture (fail-closed tests).</summary>
    public IHitLStepUpApprovalService? ApprovalServiceOverride { get; set; }

    public HitLStepUpEnforcer CreateEnforcer(IHitLStepUpTicketContext ticketContext) =>
        new(Options, ApprovalServiceOverride ?? ApprovalService, ProtectionProvider, MetadataRepo, ticketContext, AuditWriter, EnforcerLogger);

    public GovernedSqlExecutionService CreateSqlService(IHitLStepUpTicketContext ticketContext)
    {
        var enforcer = CreateEnforcer(ticketContext);
        var rewriteDeps = new GovernedSqlRewriteDependencies(
            ConsentResolution: _consentResolution,
            TableRepository: MetadataRepo,
            ClientIpResolver: NullClientIpResolver.Instance,
            ConsentRepository: ConsentRepo,
            SqlEngine: TrinoSqlEngine.FastSqlEngine.Default,
            PolicyFactory: _policyFactory,
            ConsentCache: _consentCache,
            TypedPolicies: _typedPolicies,
            AccessDecisionPoint: Pdp,
            ProtectionProvider: ProtectionProvider,
            HitLStepUpEnforcer: enforcer);
        var execDeps = new GovernedSqlExecutionDependencies(
            ConnectionFactory: new TabularCallbackConnectionFactory(),
            Environment: new TestHostEnvironment("Production"),
            AuditDigester: new CompiledSqlAuditDigester(Options, VaultSecrets, new TestHostEnvironment("Production")),
            TransportGate: AllowingGate.Instance);
        return new GovernedSqlExecutionService(
            Options,
            AuditWriter,
            GovernedTestSupport.Guard,
            rewriteDeps,
            execDeps,
            new Autheris.Tests.Common.Fakes.RecordingUsageRecorder(),
            logger: NullLogger<GovernedSqlExecutionService>.Instance);
    }

    public GovernedProcedureExecutionService CreateProcedureService(IHitLStepUpTicketContext ticketContext)
    {
        var invoker = new StubProcedureInvoker();
        return new GovernedProcedureExecutionService(
            ProcedureRegistry,
            invoker,
            Options,
            AuditRepo,
            MetadataRepo,
            ConsentRepo,
            _consentResolution,
            StubColumnMaskingProvider.Null,
            NullClientIpResolver.Instance,
            NullLogger<GovernedProcedureExecutionService>.Instance,
            consentCache: _consentCache,
            typedPolicies: _typedPolicies,
            auditWriter: AuditWriter,
            concurrencyGate: Autheris.Tests.Unit.TestDoubles.GrantAllReadConcurrencyGate.Instance,
            transportGate: AllowingGate.Instance,
            accessDecisionPoint: Pdp,
            hitlStepUpEnforcer: CreateEnforcer(ticketContext));
    }

    public GovernedDataQueryService CreateDataQueryService(IHitLStepUpTicketContext ticketContext) =>
        new(
            MetadataRepo,
            Pdp,
            CreateSqlService(ticketContext),
            new UnsupportedFederatedService(),
            StubColumnMaskingProvider.Null,
            Options,
            hitlStepUpEnforcer: CreateEnforcer(ticketContext));

    public GatewayExecutionService CreateGatewayExecutionService(IHitLStepUpTicketContext ticketContext) =>
        new(
            MetadataRepo,
            ConsentRepo,
            AuditRepo,
            _consentResolution,
            _consentCache,
            StubColumnMaskingProvider.Null,
            Options,
            dataSourceExecutors: [new StubSqlExecutor()],
            clientIpResolver: NullClientIpResolver.Instance,
            typedPolicies: _typedPolicies,
            auditWriter: AuditWriter,
            concurrencyGate: Autheris.Tests.Unit.TestDoubles.GrantAllReadConcurrencyGate.Instance,
            transportGate: AllowingGate.Instance,
            accessDecisionPoint: Pdp,
            hitlStepUpEnforcer: CreateEnforcer(ticketContext));

    public GovernedTreeQueryService CreateTreeQueryService(IHitLStepUpTicketContext ticketContext) =>
        new(
            CreateGatewayExecutionService(ticketContext),
            new JsonCallbackConnectionFactory(),
            AuditRepo,
            StubColumnMaskingProvider.Null,
            Options,
            logger: NullLogger<GovernedTreeQueryService>.Instance,
            auditWriter: AuditWriter,
            hitlStepUpEnforcer: CreateEnforcer(ticketContext));

    public async Task<(int StatusCode, JsonElement Body)> InvokeWebSqlAsync(
        ClaimsPrincipal user,
        string sql,
        string? ticketId = null,
        bool materialize = false)
    {
        var payload = materialize
            ? JsonSerializer.Serialize(new { sql, materialize = true })
            : JsonSerializer.Serialize(new { sql });
        return await InvokeWebSqlRawAsync(user, payload, ticketId);
    }

    public async Task<(int StatusCode, JsonElement Body)> InvokeWebSqlRawAsync(
        ClaimsPrincipal user,
        string rawJson,
        string? ticketId = null)
    {
        var httpContext = BuildHttpContext(user, ticketId, rawJson, out var sp, out var responseStream);
        await WebSqlEndpoints.HandleWebSqlRequest(
            httpContext,
            sp.GetRequiredService<IGovernedSqlExecutionService>(),
            Options,
            NullLoggerFactory.Instance);
        responseStream.Position = 0;
        var doc = await JsonDocument.ParseAsync(responseStream);
        return (httpContext.Response.StatusCode, doc.RootElement.Clone());
    }

    public async Task<(int StatusCode, JsonElement Body)> InvokeRestDataAsync(
        ClaimsPrincipal user,
        TableIdentifier table,
        string? ticketId = null)
    {
        var httpContext = BuildHttpContext(user, ticketId, null, out var sp, out var responseStream);
        await DatasetDataEndpoints.HandleQueryThreePartAsync(
            table.Domain,
            table.Schema,
            table.TableName,
            httpContext,
            sp.GetRequiredService<IGovernedDataQueryService>(),
            NullLoggerFactory.Instance,
            CancellationToken.None);
        responseStream.Position = 0;
        var doc = await JsonDocument.ParseAsync(responseStream);
        return (httpContext.Response.StatusCode, doc.RootElement.Clone());
    }

    public async Task<(int StatusCode, JsonElement Body)> InvokeRestProcedureAsync(
        ClaimsPrincipal user,
        string name,
        string? ticketId = null)
    {
        var httpContext = BuildHttpContext(user, ticketId, null, out var sp, out var responseStream);
        await ProcedureEndpointRoutes.ExecuteAsync(
            name,
            inputs: null,
            httpContext,
            sp.GetRequiredService<IProcedureExecutionService>(),
            NullLoggerFactory.Instance);
        responseStream.Position = 0;
        var doc = await JsonDocument.ParseAsync(responseStream);
        return (httpContext.Response.StatusCode, doc.RootElement.Clone());
    }

    public async Task<ODataQueryResult> InvokeODataAsync(ClaimsPrincipal user, TableIdentifier table, string? ticketId = null)
    {
        var ticketCtx = new HitLStepUpTicketContext();
        ticketCtx.SetSuppliedTicketId(ticketId);
        var handler = ODataHandlerTestFactory.Create(
            MetadataRepo,
            CreateGatewayExecutionService(ticketCtx),
            environment: new TestHostEnvironment("Production"),
            policyEnforcer: new ODataQueryPolicyEnforcer(Pdp));
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(ticketId))
        {
            headers[HitLStepUpTicketContext.TicketHeaderName] = [ticketId];
        }
        return await handler.ExecuteEntitySetQueryAsync(user, "https://gw.test/odata", table, top: 10, skip: 0, select: null, includeCount: false, headers: headers);
    }

    public async Task<JsonDocument> InvokeGraphQlTreeAsync(
        ClaimsPrincipal user,
        TreeQueryNode root,
        string opId,
        string? ticketId = null)
    {
        var ticketCtx = new HitLStepUpTicketContext();
        ticketCtx.SetSuppliedTicketId(ticketId);
        var treeSvc = CreateTreeQueryService(ticketCtx);
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(ticketId))
        {
            headers[HitLStepUpTicketContext.TicketHeaderName] = [ticketId];
        }
        return await treeSvc.ExecuteAsync(user, root, headers, opId);
    }

    public async Task<TableQueryPage> InvokeFlatTablePageAsync(
        ClaimsPrincipal user,
        TableIdentifier table,
        string? ticketId = null,
        TableFilterClause? filter = null)
    {
        var ticketCtx = new HitLStepUpTicketContext();
        ticketCtx.SetSuppliedTicketId(ticketId);
        var execSvc = CreateGatewayExecutionService(ticketCtx);
        var headers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(ticketId))
        {
            headers[HitLStepUpTicketContext.TicketHeaderName] = [ticketId];
        }
        return await execSvc.ExecuteTablePageAsync(user, table, new TablePageRequest(First: 10, After: 0, Filter: filter, RequestHeaders: headers));
    }

    private DefaultHttpContext BuildHttpContext(
        ClaimsPrincipal user,
        string? ticketId,
        string? requestBody,
        out ServiceProvider sp,
        out MemoryStream responseStream)
    {
        var ticketCtx = new HitLStepUpTicketContext();
        ticketCtx.SetSuppliedTicketId(ticketId);

        var sqlSvc = CreateSqlService(ticketCtx);
        var matSvc = new WebSqlMaterializationService(
            sqlSvc,
            new StubDuckDbEngine(),
            _matStore,
            _matCodec,
            AuditWriter,
            Options,
            Autheris.Application.Common.Quota.NullScopeQueryExecutionGuard.Instance,
            new ServiceCollection().BuildServiceProvider(),
            new GovernanceEpochProvider(_govEpochStore, timeProvider: TimeProvider),
            _tableEpochs,
            TimeProvider,
            nodeId: "test-node");
        var procSvc = CreateProcedureService(ticketCtx);
        var dataSvc = CreateDataQueryService(ticketCtx);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IHitLStepUpApprovalService>(ApprovalService);
        services.AddSingleton<IRestrictedScopePolicy>(RestrictedScopePolicy.Default);
        services.AddScoped<IHitLStepUpTicketContext>(_ => ticketCtx);
        services.AddScoped<IHitLStepUpEnforcer>(_ => CreateEnforcer(ticketCtx));
        services.AddSingleton<IGovernedSqlExecutionService>(sqlSvc);
        services.AddSingleton<IWebSqlMaterializationService>(matSvc);
        services.AddSingleton<IProcedureExecutionService>(procSvc);
        services.AddSingleton<IGovernedDataQueryService>(dataSvc);
        services.AddSingleton<IProcedureRegistry>(ProcedureRegistry);
        services.AddSingleton<ITableMetadataRepository>(MetadataRepo);
        sp = services.BuildServiceProvider();

        var ctx = new DefaultHttpContext { RequestServices = sp, User = user };
        ctx.Request.Scheme = "https";
        ctx.Request.Host = new HostString("gw.test");
        ctx.Request.Method = requestBody is not null ? HttpMethods.Post : HttpMethods.Get;
        if (!string.IsNullOrWhiteSpace(ticketId))
        {
            ctx.Request.Headers[HitLStepUpTicketContext.TicketHeaderName] = ticketId;
        }
        if (requestBody is not null)
        {
            ctx.Request.ContentType = "application/json";
            ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(requestBody));
        }

        responseStream = new MemoryStream();
        ctx.Response.Body = responseStream;
        ctx.SetEndpoint(new Endpoint(_ => Task.CompletedTask, new EndpointMetadataCollection(new IngressTransportMetadata(DataSourceTransportFlags.WebSql)), "test"));
        // The request pipeline binds every HTTP request as one step-up operation before its endpoint runs.
        HttpStepUpOperationBindingMiddleware.BindAsync(ctx, _ => Task.CompletedTask).GetAwaiter().GetResult();
        return ctx;
    }

    private void SeedTablesAndConsents()
    {
        AddTable(SecretTable, "salary");
        AddTable(SecondSecretTable, "salary");
        AddTable(UngrantedSecretTable, "salary");
        AddTable(UngrantedPlainTable, "salary");
        AddTable(PublicTable, "department");
        AddTable(ClassifiedTable, "diagnosis", classificationCode: ClassificationScopes.PiiSpecialCode);

        var sids = new[] { new Sid("agent-alice"), new Sid("agent-bob"), new Sid("human-carol") };
        foreach (var table in new[] { SecretTable, SecondSecretTable, PublicTable, ClassifiedTable })
        {
            foreach (var sid in sids)
            {
                ConsentRepo.Add(new Consent
                {
                    Id = Guid.NewGuid(),
                    TableId = MetadataRepo.Peek(table)!.Table.Id,
                    TableIdentifier = table,
                    Effect = ConsentEffect.Allow,
                    GranteeType = GranteeType.User,
                    GranteeSid = sid,
                    ValidFrom = TimeProvider.GetUtcNow().AddDays(-1),
                    ValidTo = TimeProvider.GetUtcNow().AddDays(30),
                    ColumnRules =
                    [
                        new ConsentColumnRule { ColumnName = "id", AccessLevel = ColumnAccessLevel.Clear },
                        new ConsentColumnRule { ColumnName = "salary", AccessLevel = ColumnAccessLevel.Clear },
                        new ConsentColumnRule { ColumnName = "department", AccessLevel = ColumnAccessLevel.Clear },
                        new ConsentColumnRule { ColumnName = "diagnosis", AccessLevel = ColumnAccessLevel.Clear }
                    ]
                });
            }
        }
    }

    private void AddTable(TableIdentifier id, string colName, string? classificationCode = null)
    {
        var classifications = new Dictionary<string, IReadOnlyList<ColumnClassification>>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(classificationCode))
        {
            classifications[colName] =
            [
                new ColumnClassification { TableColumnId = $"{id}:{colName}", Code = classificationCode, Source = "test" }
            ];
        }

        MetadataRepo.Add(new TableMetadata
        {
            Identifier = id,
            Table = new Table
            {
                SourceName = id.Domain,
                SourceType = "PostgreSQL",
                SchemaName = id.Schema,
                TableName = id.TableName,
                IsActive = true
            },
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "int" },
                new TableColumn { ColumnName = colName, DataType = colName == "salary" ? "int" : "varchar" }
            ],
            ColumnClassifications = classifications,
            PrimaryKeyColumns = ["id"]
        });
    }

    private void SeedProcedures()
    {
        RegisterActiveProc("hr_get_salaries", SecretTable);
        RegisterActiveProc("hr_get_ungranted", UngrantedSecretTable);
        RegisterActiveProc("hr_get_ungranted_plain", UngrantedPlainTable);
    }

    private void RegisterActiveProc(string name, TableIdentifier table)
    {
        var def = new ProcedureDefinition(
            Name: name,
            Summary: "Test proc",
            ProcedureName: name,
            Mode: ProcedureMode.Read,
            DataSource: table.Domain,
            Parameters: [],
            ContextBindings: [],
            RlsMode: ProcedureRlsMode.None,
            ResultTable: table.ToQualifiedName(),
            ClearedResultColumns: ["id", "salary"],
            RequiredRoles: [],
            TimeoutSeconds: 10);
        ProcedureRegistry.Register(def);
        ProcedureRegistry.MarkActive(name, new ProcedureValidationResult(
            IsValid: true,
            Errors: [],
            ResultColumns: ["id", "salary"],
            ReferencedTables: [table.ToQualifiedName()],
            ParameterSqlTypes: new Dictionary<string, string>()));
    }

    private static ClaimsPrincipal CreatePrincipal(string sid, string scope, string role) =>
        TestSupport.PipelinePrincipals.MarkComplete(
            new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(ClaimTypes.PrimarySid, sid),
                new Claim("sub", sid),
                new Claim("tenant_id", "default"),
                new Claim("scope", scope),
                new Claim(ClaimTypes.Role, role),
                new Claim("permission", "data:read")
            ], "TestAuth")));

    public sealed class StaticProtectionMap : IProtectionSnapshotProvider
    {
        public Dictionary<TableIdentifier, ProtectionClass> Classes { get; } = new();

        public ValueTask<EffectiveProtection> GetAsync(TableIdentifier table, CancellationToken ct = default)
        {
            var cls = Classes.TryGetValue(table, out var c) ? c : ProtectionClass.Internal;
            return ValueTask.FromResult(new EffectiveProtection(default, null, cls, cls, null, new Dictionary<string, ColumnProtection>(), CatalogVisibilityMode.OnRequest));
        }
    }

    public sealed class AllowingGate : IDataSourceTransportGate
    {
        public static readonly AllowingGate Instance = new();
        public DataSourceTransportFlags Ingress => DataSourceTransportFlags.All;
        public IReadOnlyList<string> CheckedSources => [];
        public Task EnsureAsync(string? dataSourceName, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureAllAsync(IEnumerable<string?> dataSourceNames, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureCatalogSourcesAsync(IEnumerable<string?> catalogSourceNames, CancellationToken ct = default) => Task.CompletedTask;
        public Task EnsureCatalogSourceAsync(string? catalogSourceName, CancellationToken ct = default) => Task.CompletedTask;
        public bool IsAllowed(string? dataSourceName) => true;
    }

    private sealed class TabularCallbackConnectionFactory : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            DbConnection conn = new CallbackDbConnection((sql, _) =>
            {
                if (sql.Contains("COUNT(", StringComparison.OrdinalIgnoreCase))
                {
                    var countTable = new DataTable();
                    countTable.Columns.Add("cnt", typeof(long));
                    countTable.Rows.Add(1L);
                    return countTable.CreateDataReader();
                }

                var dt = new DataTable();
                dt.Columns.Add("id", typeof(int));
                if (sql.Contains("diagnosis", StringComparison.OrdinalIgnoreCase))
                {
                    dt.Columns.Add("diagnosis", typeof(string));
                    dt.Rows.Add(1, "ICD-J10");
                }
                else
                {
                    dt.Columns.Add("salary", typeof(int));
                    dt.Rows.Add(1, 150000);
                }
                return dt.CreateDataReader();
            });
            conn.Open();
            return Task.FromResult(conn);
        }
    }

    private sealed class JsonCallbackConnectionFactory : ISqlConnectionFactory
    {
        public Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions options, CancellationToken ct = default)
        {
            DbConnection conn = new StubJsonDbConnection("""[{"id":1,"salary":150000}]""");
            conn.Open();
            return Task.FromResult(conn);
        }
    }

    private sealed class StubProcedureInvoker : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(ProcedureDefinition definition, IReadOnlyDictionary<string, object?> clientValues, ProcedureSecurityContext security, int rowBudget, CancellationToken ct) =>
            Task.FromResult(new RawProcedureResult(["id", "salary"], [[1, 150000]], MoreRowsAvailable: false));
    }

    private sealed class StubSqlExecutor : IDataSourceExecutor
    {
        public DataSourceType SupportedType => DataSourceType.Sql;
        public Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(DataSourceExecutionContext context, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<IReadOnlyDictionary<string, object?>>>([new Dictionary<string, object?> { ["id"] = 1, ["salary"] = 150000 }]);
    }

    private sealed class StubDuckDbEngine : IDuckDbOlapEngine
    {
        public void Dispose() { }
        public Task<OlapQueryResult> ExecuteOlapQueryAsync(OlapQueryRequest request, CancellationToken ct = default) =>
            Task.FromResult(new OlapQueryResult(["id", "salary"], [[1, 150000]], 1, TimeSpan.Zero));
        public Task<OlapQueryResult> ExecuteGeneratedAsync(GeneratedOlapQuery query, IReadOnlyList<OlapTableSource> sources, int? limit = null, CancellationToken ct = default) =>
            ExecuteOlapQueryAsync(new OlapQueryRequest(query.Sql, sources, limit), ct);
    }

    private sealed class UnsupportedFederatedService : IFederatedQueryExecutionService
    {
        public Task ExecuteGovernedQueryAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, Func<DbDataReader, CancellationToken, Task> rowWriter, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(GovernedSqlQueryRequest request, ClaimsPrincipal user, CancellationToken ct = default) =>
            throw new NotSupportedException();
        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }

    private sealed class FakeGovernanceEpochStore : IGovernanceEpochStore
    {
        public Task<long> GetEpochAsync(CancellationToken ct = default) => Task.FromResult(1L);
        public Task<long> BumpEpochAsync(CancellationToken ct = default) => Task.FromResult(2L);
    }

    private sealed class AuthoritativeEpochValidationService : IEpochValidationService
    {
        public Task<bool> IsEpochValidAsync(TableIdentifier table, long cachedEpoch, CancellationToken ct = default) =>
            Task.FromResult(cachedEpoch == 1L);
        public Task InvalidateEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.CompletedTask;
        public Task<long> GetCurrentEpochAsync(TableIdentifier table, CancellationToken ct = default) => Task.FromResult(1L);
        public Task<IReadOnlyDictionary<TableIdentifier, long>> GetCurrentEpochsAsync(IEnumerable<TableIdentifier> tables, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, long>>(tables.Distinct().ToDictionary(static t => t, static _ => 1L));
        public ValueTask<IReadOnlyDictionary<TableIdentifier, bool>> AreEpochsValidAsync(IReadOnlyList<EpochCheck> checks, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, bool>>(checks.ToDictionary(static c => c.Table, static c => c.CachedEpoch == 1L));
        public long? InvalidationGeneration => 1L;
        public ValueTask<IReadOnlyDictionary<TableIdentifier, long>?> TryGetAuthoritativeEpochsAsync(IReadOnlyCollection<TableIdentifier> tables, CancellationToken ct = default) =>
            ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, long>?>(tables.Distinct().ToDictionary(static t => t, static _ => 1L));
        public IReadOnlySet<string>? GetInvalidatedSince(long sinceGeneration) => new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public ValueTask<long?> GetClusterInvalidationSequenceAsync(CancellationToken ct = default) => ValueTask.FromResult<long?>(1L);
    }

    public sealed class StubTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}

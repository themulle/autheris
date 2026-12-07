using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Middleware;
using Autheris.Application.Analytics;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Catalog;
using Autheris.GraphQL.Interceptors;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using HotChocolate;
using HotChocolate.Execution;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// Security tests for GraphQL enumeration shielding on flat <c>&lt;table&gt;_groups</c> aggregate columns and
/// <c>procedure_*</c> roots.
/// </summary>
[Trait("Category", "Security")]
public sealed class GraphQlGroupsAndProcedureShieldTests
{
    private const string ComplexBody = "{\"errors\":[{\"message\":\"The query exceeds the allowed complexity.\",\"extensions\":{\"code\":\"QUERY_TOO_COMPLEX\"}}]}";
    private const string ValidationBody = DisclosureFixture.ValidationBody;

    private static readonly TableIdentifier Customers = new("sales", "dbo", "customers");
    private static readonly TableIdentifier Employees = new("hr", "dbo", "employees");
    private static readonly TenantId TestTenant = new("T1");

    private static ClaimsPrincipal Caller(string sid = "alice", bool visibleProcedure = false, string? tenantId = "T1")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new(ClaimTypes.Name, sid),
            new("sub", sid)
        };
        if (tenantId is not null)
        {
            claims.Add(new("tid", tenantId));
        }

        if (visibleProcedure)
        {
            claims.Add(new Claim("proc_access", "payroll_export"));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static TableMetadata CustomersMetadata() => new()
    {
        Identifier = Customers,
        Table = new Table { IsActive = true, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "region", DataType = "nvarchar(50)" },
            new TableColumn { ColumnName = "total", DataType = "decimal(18,2)" }
        ],
        PrimaryKeyColumns = ["id"]
    };

    private static TableMetadata EmployeesMetadata() => new()
    {
        Identifier = Employees,
        Table = new Table { IsActive = true, SourceType = "PostgreSql", DataSourceType = DataSourceType.Sql },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "int" },
            new TableColumn { ColumnName = "department", DataType = "nvarchar(50)" },
            new TableColumn { ColumnName = "salary", DataType = "decimal(18,2)" },
            new TableColumn { ColumnName = "ssn", DataType = "nvarchar(50)" }
        ],
        PrimaryKeyColumns = ["id"]
    };

    private static ProcedureDefinition PayrollProcedure() =>
        new(
            Name: "payroll_export",
            Summary: "Export payroll summary",
            ProcedureName: "hr.usp_PayrollExport",
            Mode: ProcedureMode.Read,
            DataSource: "hrdb",
            Parameters: [new ProcedureParameter("year", "int", typeof(int), IsRequired: true)],
            ContextBindings: [new ProcedureContextBinding(ProcedureContextKey.TenantId, "TenantId")],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "hr.employees",
            ClearedResultColumns: ["department", "headcount"],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["department", "headcount"])
        {
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["department"] = "nvarchar(50)",
                ["headcount"] = "int"
            },
            ReferencedTables = ["hr.employees"]
        };

    private static async Task<IRequestExecutor> BuildExecutorAsync(
        string environmentName,
        IReadOnlyDictionary<string, ColumnAccessLevel>? employeeColumnLevels = null,
        ClaimsPrincipal? user = null,
        int maxAllowedCost = 5000,
        int maxRootFields = 2,
        Action<InMemoryProcedureRegistry>? configureRegistry = null,
        StubProcedureExecutionService? customProcService = null)
    {
        IHostEnvironment env = new TestHostEnvironment(environmentName);
        var metadataRepo = new InMemoryTableMetadataRepository([CustomersMetadata(), EmployeesMetadata()]);
        var relationRepo = new InMemoryTableRelationRepository();

        var levelsByTable = new Dictionary<TableIdentifier, Dictionary<string, ColumnAccessLevel>>
        {
            [Employees] = new Dictionary<string, ColumnAccessLevel>(
                employeeColumnLevels ?? new Dictionary<string, ColumnAccessLevel>(),
                StringComparer.OrdinalIgnoreCase)
        };

        var resolver = new StubTableAccessResolver((principal, id) =>
        {
            var meta = id == Customers ? CustomersMetadata() : EmployeesMetadata();
            var levels = levelsByTable.TryGetValue(id, out var map) ? map : new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase);
            var decision = TableAccessDecision.Allowed(id, levels, null, hasUnconstrainedColumnAllow: true);
            return new ResolvedTableAccess(meta, decision, TestTenant, new Sid("S-1-5-21-ALICE"), principal ?? new ClaimsPrincipal());
        });

        var procDef = PayrollProcedure();
        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.MarkActive(procDef.Name, new ProcedureValidationResult(
            IsValid: true,
            Errors: [],
            ResultColumns: procDef.DeclaredOutputs,
            ReferencedTables: procDef.ReferencedTables,
            ParameterSqlTypes: procDef.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase)));
        configureRegistry?.Invoke(registry);

        var procService = customProcService ?? new StubProcedureExecutionService();

        var services = new ServiceCollection();
        services.AddSingleton<ITableMetadataRepository>(metadataRepo);
        services.AddSingleton<ITableRelationRepository>(relationRepo);
        services.AddSingleton<ITableAccessResolver>(resolver);
        services.AddSingleton<IGovernedTreeQueryService>(new StubTreeService());
        services.AddSingleton<IGovernedAggregationService>(new StubAggregationService());
        services.AddSingleton<IProcedureRegistry>(registry);
        services.AddSingleton<IProcedureExecutionService>(procService);
        services.AddSingleton(env);
        services.AddSingleton(_ => new ErrorSanitizingFilter(env, NullLogger<ErrorSanitizingFilter>.Instance));
        services.AddSingleton<IHttpContextAccessor>(new FixedHttpContextAccessor(new DefaultHttpContext { User = user ?? Caller() }));
        services.AddSingleton(Options.Create(new GatewayOptions()));

        return await services
            .AddGraphQLServer()
            .AddApplicationService<IHostEnvironment>()
            .AddApplicationService<ErrorSanitizingFilter>()
            .AddErrorFilter(sp => sp.GetRequiredService<ErrorSanitizingFilter>())
            .AddQueryType<Query>()
            .UseRequest<GraphQlEnumerationShieldMiddleware>()
            .UseRequest<AggregationFactsMiddleware>()
            .UseRequest<CatalogOperationCleanupMiddleware>()
            .UseDefaultPipeline()
            .AddValidationRule<QueryCostAnalyzerRule>((_, _) => new QueryCostAnalyzerRule(
                maxAllowedCost: maxAllowedCost,
                maxResponseRows: 5000,
                maxRootFields: maxRootFields))
            .AddTypeModule(sp => new CatalogGraphQlTypeModule(
                sp.GetRequiredService<ITableMetadataRepository>(),
                sp.GetRequiredService<ITableRelationRepository>(),
                metricsEnabled: false,
                procedureRegistry: sp.GetRequiredService<IProcedureRegistry>()))
            .BuildRequestExecutorAsync();
    }

    private static async Task<(string Json, OperationResult Result)> ExecuteAsync(
        IRequestExecutor executor,
        string query,
        string? variablesJson = null)
    {
        var request = variablesJson is null
            ? OperationRequest.FromSourceText(query)
            : OperationRequest.FromSourceText(query, variableValues: JsonDocument.Parse(variablesJson));
        var result = (OperationResult)await executor.ExecuteAsync(request);
        return (JsonSerializer.Serialize(JsonDocument.Parse(result.ToJson()).RootElement), result);
    }

    [Theory]
    [InlineData("Production", ColumnAccessLevel.Deny, "salary_sum", "SUM", "salary")]
    [InlineData("Development", ColumnAccessLevel.Deny, "salary_sum", "SUM", "salary")]
    [InlineData("Production", ColumnAccessLevel.Mask, "salary_sum", "SUM", "salary")]
    [InlineData("Development", ColumnAccessLevel.Mask, "salary_sum", "SUM", "salary")]
    [InlineData("Production", ColumnAccessLevel.Deny, "salary_min", "MIN", "salary")]
    [InlineData("Development", ColumnAccessLevel.Mask, "salary_min", "MIN", "salary")]
    [InlineData("Production", ColumnAccessLevel.Deny, "ssn_count_distinct", "COUNT_DISTINCT", "ssn")]
    [InlineData("Development", ColumnAccessLevel.Mask, "ssn_count_distinct", "COUNT_DISTINCT", "ssn")]
    public async Task OverLimit_FlatGroupsAndNestedAggregate_OnDeniedOrMaskedAggregateColumn_BothShieldIdentically(
        string env,
        ColumnAccessLevel level,
        string flatField,
        string nestedFn,
        string column)
    {
        var levels = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            [column] = level
        };
        var executor = await BuildExecutorAsync(env, levels, maxRootFields: 2);

        // Over maxRootFields (3 roots > 2) so QUERY_TOO_COMPLEX triggers on both shapes.
        var flatQuery = $$"""
            {
              a: hr_dbo_employees_groups { {{flatField}} }
              b: hr_dbo_employees_groups { count }
              c: hr_dbo_employees_groups { count }
            }
            """;
        var nestedQuery = $$"""
            {
              a: hr_dbo_employees_aggregate(aggregates: [{ fn: {{nestedFn}}, column: {{column}}, alias: "x" }]) { count }
              b: hr_dbo_employees_aggregate(aggregates: [{ fn: COUNT, alias: "c" }]) { count }
              c: hr_dbo_employees_aggregate(aggregates: [{ fn: COUNT, alias: "c" }]) { count }
            }
            """;

        var (flatJson, flatResult) = await ExecuteAsync(executor, flatQuery);
        var (nestedJson, nestedResult) = await ExecuteAsync(executor, nestedQuery);

        flatJson.ShouldBe(ValidationBody);
        nestedJson.ShouldBe(ValidationBody);
        flatJson.ShouldNotContain("QUERY_TOO_COMPLEX");
        nestedJson.ShouldNotContain("QUERY_TOO_COMPLEX");
        flatResult.ContextData.ShouldContainKey(ExecutionContextData.ValidationErrors);
        nestedResult.ContextData.ShouldContainKey(ExecutionContextData.ValidationErrors);
    }

    [Theory]
    [InlineData("Production", ColumnAccessLevel.Deny)]
    [InlineData("Production", ColumnAccessLevel.Mask)]
    public async Task OverLimit_FlatGroupsRowCountOnly_WithOtherColumnsDeniedOrMasked_MatchesNestedCount(
        string env,
        ColumnAccessLevel level)
    {
        var levels = new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
        {
            ["salary"] = level
        };
        var executor = await BuildExecutorAsync(env, levels, maxRootFields: 2);

        var flatQuery = """
            {
              a: hr_dbo_employees_groups { count }
              b: hr_dbo_employees_groups { count }
              c: hr_dbo_employees_groups { count }
            }
            """;
        var nestedQuery = """
            {
              a: hr_dbo_employees_aggregate(aggregates: [{ fn: COUNT, alias: "c" }]) { count }
              b: hr_dbo_employees_aggregate(aggregates: [{ fn: COUNT, alias: "c" }]) { count }
              c: hr_dbo_employees_aggregate(aggregates: [{ fn: COUNT, alias: "c" }]) { count }
            }
            """;

        var (flatJson, _) = await ExecuteAsync(executor, flatQuery);
        var (nestedJson, _) = await ExecuteAsync(executor, nestedQuery);

        flatJson.ShouldBe(ComplexBody);
        nestedJson.ShouldBe(ComplexBody);
    }

    [Theory]
    [InlineData(
        "{ procedure_payroll_export(year: 2026) { rowCount } }",
        "{ procedure_unknown(year: 2026) { rowCount } }")]
    [InlineData(
        "{ p: procedure_payroll_export(year: 2026) { rowCount } }",
        "{ p: procedure_unknown(year: 2026) { rowCount } }")]
    [InlineData(
        "{ sales_dbo_customers(first: 1) { id } p: procedure_payroll_export(year: 2026) { rowCount } }",
        "{ sales_dbo_customers(first: 1) { id } p: procedure_unknown(year: 2026) { rowCount } }")]
    [InlineData(
        "{ a: sales_dbo_customers(first: 1) { id } b: sales_dbo_customers(first: 1) { id } c: procedure_payroll_export(year: 2026) { rowCount } }",
        "{ a: sales_dbo_customers(first: 1) { id } b: sales_dbo_customers(first: 1) { id } c: procedure_unknown(year: 2026) { rowCount } }")]
    public async Task Production_InvisibleProcedure_IsByteIdenticalToUnknownProcedure(
        string invisibleQuery,
        string unknownQuery)
    {
        var executor = await BuildExecutorAsync("Production", user: Caller("unauthorized-user", visibleProcedure: false), maxRootFields: 2);

        var (invisibleJson, invisibleResult) = await ExecuteAsync(executor, invisibleQuery);
        var (unknownJson, unknownResult) = await ExecuteAsync(executor, unknownQuery);

        invisibleJson.ShouldBe(ValidationBody);
        unknownJson.ShouldBe(ValidationBody);
        invisibleJson.ShouldBe(unknownJson);
        invisibleJson.ShouldNotContain("NOT_FOUND");
        invisibleJson.ShouldNotContain("QUERY_TOO_COMPLEX");
        invisibleJson.ShouldNotContain("Procedure endpoint not found");
        invisibleResult.ContextData.ShouldContainKey(ExecutionContextData.ValidationErrors);
        unknownResult.ContextData.ShouldContainKey(ExecutionContextData.ValidationErrors);
    }

    [Fact]
    public async Task Production_InvisibleProcedure_VariableCoercionFailure_IsByteIdenticalToUnknownProcedure()
    {
        var executor = await BuildExecutorAsync("Production", user: Caller("unauthorized-user", visibleProcedure: false));
        const string invisibleQuery = "query($y: Int!) { procedure_payroll_export(year: $y) { rowCount } }";
        const string unknownQuery = "query($y: Int!) { procedure_unknown(year: $y) { rowCount } }";

        var (invisibleJson, invisibleResult) = await ExecuteAsync(executor, invisibleQuery, "{\"y\":\"bad\"}");
        var (unknownJson, unknownResult) = await ExecuteAsync(executor, unknownQuery, "{\"y\":\"bad\"}");

        invisibleJson.ShouldBe(ValidationBody);
        unknownJson.ShouldBe(ValidationBody);
        invisibleResult.ContextData.ShouldContainKey(ExecutionContextData.ValidationErrors);
        unknownResult.ContextData.ShouldContainKey(ExecutionContextData.ValidationErrors);
    }

    [Fact]
    public async Task Production_VisibleProcedure_ExecutesNormally()
    {
        var executor = await BuildExecutorAsync("Production", user: Caller("authorized-user", visibleProcedure: true));

        var (json, _) = await ExecuteAsync(executor, "{ procedure_payroll_export(year: 2026) { rowCount rows { department headcount } } }");

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.TryGetProperty("errors", out _).ShouldBeFalse(json);
        var proc = doc.RootElement.GetProperty("data").GetProperty("procedure_payroll_export");
        proc.GetProperty("rowCount").GetInt32().ShouldBe(1);
        proc.GetProperty("rows")[0].GetProperty("department").GetString().ShouldBe("Engineering");
    }

    [Fact]
    public async Task Production_TenantBOnlyProcedure_IsNotVisibleToTenantACallerInShield()
    {
        var tenantBProc = PayrollProcedure() with
        {
            Name = "tenant_b_secret",
            TenantId = "T2",
            Summary = "Tenant B only procedure"
        };
        var execService = new StubProcedureExecutionService((_, _, _) => true);
        var executor = await BuildExecutorAsync(
            "Production",
            user: Caller("alice", visibleProcedure: true, tenantId: "T1"),
            maxRootFields: 2,
            configureRegistry: registry =>
            {
                registry.Register(tenantBProc);
                registry.TryMarkActive(tenantBProc, new ProcedureValidationResult(
                    IsValid: true,
                    Errors: [],
                    ResultColumns: tenantBProc.DeclaredOutputs,
                    ReferencedTables: tenantBProc.ReferencedTables,
                    ParameterSqlTypes: tenantBProc.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase)));
            },
            customProcService: execService);

        // Variable coercion error against tenant B's procedure must be shielded identically to an unknown procedure for tenant A.
        const string tenantBQuery = "query($y: Int!) { procedure_tenant_b_secret(year: $y) { rowCount } }";
        const string unknownQuery = "query($y: Int!) { procedure_unknown(year: $y) { rowCount } }";
        var (tenantBJson, _) = await ExecuteAsync(executor, tenantBQuery, "{\"y\":2147483648}");
        var (unknownJson, _) = await ExecuteAsync(executor, unknownQuery, "{\"y\":2147483648}");

        tenantBJson.ShouldBe(ValidationBody);
        tenantBJson.ShouldBe(unknownJson);
        execService.ObservedVisibilityChecks.ShouldBeEmpty();

        // Cost-over-limit query mixing allowed catalog table + tenant B's procedure must also be shielded as Denied (not QUERY_TOO_COMPLEX).
        const string costQuery = "{ a: sales_dbo_customers(first: 1) { id } b: sales_dbo_customers(first: 1) { id } p: procedure_tenant_b_secret(year: 2026) { rowCount } }";
        var (costJson, _) = await ExecuteAsync(executor, costQuery);
        costJson.ShouldBe(ValidationBody);
        costJson.ShouldNotContain("QUERY_TOO_COMPLEX");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Production_ForeignTenantProcedure_RunsThePlaceholderVisibilityInShield()
    {
        // #1705: a registry miss in the shield costs what an invisible procedure costs (placeholder visibility stage).
        var tenantBProc = PayrollProcedure() with { Name = "tenant_b_secret", TenantId = "T2" };
        var execService = new StubProcedureExecutionService((_, _, _) => true);
        var executor = await BuildExecutorAsync(
            "Production",
            user: Caller("alice", visibleProcedure: true, tenantId: "T1"),
            maxRootFields: 2,
            configureRegistry: registry =>
            {
                registry.Register(tenantBProc);
                registry.TryMarkActive(tenantBProc, new ProcedureValidationResult(
                    IsValid: true,
                    Errors: [],
                    ResultColumns: tenantBProc.DeclaredOutputs,
                    ReferencedTables: tenantBProc.ReferencedTables,
                    ParameterSqlTypes: tenantBProc.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase)));
            },
            customProcService: execService);

        const string costQuery = "{ a: sales_dbo_customers(first: 1) { id } b: sales_dbo_customers(first: 1) { id } p: procedure_tenant_b_secret(year: 2026) { rowCount } }";
        var (costJson, _) = await ExecuteAsync(executor, costQuery);

        costJson.ShouldBe(ValidationBody);
        execService.ObservedVisibilityChecks.ShouldBeEmpty();
        execService.UnknownEvaluations.ShouldBe(1);
    }

    [Fact]
    public async Task Production_SameNameProceduresInTwoTenants_ResolveToCallersOwnProcedure()
    {
        var procT1 = PayrollProcedure() with
        {
            Name = "shared_report",
            TenantId = "T1",
            Summary = "T1-owned definition"
        };
        var procT2 = PayrollProcedure() with
        {
            Name = "shared_report",
            TenantId = "T2",
            Summary = "T2-owned definition"
        };

        void Configure(InMemoryProcedureRegistry registry)
        {
            foreach (var proc in new[] { procT1, procT2 })
            {
                registry.Register(proc);
                registry.TryMarkActive(proc, new ProcedureValidationResult(
                    IsValid: true,
                    Errors: [],
                    ResultColumns: proc.DeclaredOutputs,
                    ReferencedTables: proc.ReferencedTables,
                    ParameterSqlTypes: proc.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase)));
            }
        }

        // Tenant T1 caller sees T1's definition (IsVisibleAsync returns true for T1-owned definition -> variable coercion error is disclosed).
        var execT1 = new StubProcedureExecutionService((proc, _, tid) =>
            string.Equals(proc.Definition.TenantId, "T1", StringComparison.Ordinal) &&
            string.Equals(tid.Value, "T1", StringComparison.Ordinal));
        var executorT1 = await BuildExecutorAsync(
            "Production",
            user: Caller("alice-t1", tenantId: "T1"),
            configureRegistry: Configure,
            customProcService: execT1);

        const string coercionQuery = "query($y: Int!) { procedure_shared_report(year: $y) { rowCount } }";
        var (t1Json, _) = await ExecuteAsync(executorT1, coercionQuery, "{\"y\":2147483648}");
        t1Json.ShouldNotBe(ValidationBody);
        t1Json.ShouldContain("GRAPHQL_VARIABLE_INVALID");
        var observedT1 = execT1.ObservedVisibilityChecks.ShouldHaveSingleItem();
        observedT1.DefinitionTenantId.ShouldBe("T1");
        observedT1.Summary.ShouldBe("T1-owned definition");

        // Tenant T2 caller resolves T2's definition (here denied for T2 -> shielded byte-identical to ValidationBody).
        var execT2 = new StubProcedureExecutionService((_, _, _) => false);
        var executorT2 = await BuildExecutorAsync(
            "Production",
            user: Caller("bob-t2", tenantId: "T2"),
            configureRegistry: Configure,
            customProcService: execT2);

        var (t2Json, _) = await ExecuteAsync(executorT2, coercionQuery, "{\"y\":2147483648}");
        t2Json.ShouldBe(ValidationBody);
        var observedT2 = execT2.ObservedVisibilityChecks.ShouldHaveSingleItem();
        observedT2.DefinitionTenantId.ShouldBe("T2");
        observedT2.Summary.ShouldBe("T2-owned definition");
    }

    [Fact]
    public async Task Production_UnresolvedTenantCaller_FailsClosedInProcedureShield()
    {
        var execService = new StubProcedureExecutionService((_, _, _) => true);
        var executor = await BuildExecutorAsync(
            "Production",
            user: Caller("unresolved-user", visibleProcedure: true, tenantId: null),
            customProcService: execService);

        const string coercionQuery = "query($y: Int!) { procedure_payroll_export(year: $y) { rowCount } }";
        var (json, _) = await ExecuteAsync(executor, coercionQuery, "{\"y\":2147483648}");

        json.ShouldBe(ValidationBody);
        execService.ObservedVisibilityChecks.ShouldBeEmpty();
    }

    private sealed class StubProcedureExecutionService(
        Func<RegisteredProcedure, ClaimsPrincipal, TenantId, bool>? isVisibleOverride = null) : IProcedureExecutionService
    {
        public List<(string Name, string? DefinitionTenantId, string Summary, string? CallerTenantId)> ObservedVisibilityChecks { get; } = [];

        public int UnknownEvaluations { get; private set; }

        public Task EvaluateUnknownAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            UnknownEvaluations++;
            return Task.CompletedTask;
        }

        public Task<GovernedProcedureResult> ExecuteAsync(
            string name,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            if (!user.HasClaim("proc_access", name))
            {
                throw new KeyNotFoundException(GovernedProcedureExecutionService.NotFoundMessage);
            }

            return Task.FromResult(new GovernedProcedureResult(
                Columns: ["department", "headcount"],
                Rows: [new Dictionary<string, object?> { ["department"] = "Engineering", ["headcount"] = 12 }],
                RowCount: 1,
                Truncated: false,
                ElapsedMilliseconds: 1));
        }

        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default)
        {
            ObservedVisibilityChecks.Add((procedure.Definition.Name, procedure.Definition.TenantId, procedure.Definition.Summary, tenantId.Value));
            var visible = isVisibleOverride is not null
                ? isVisibleOverride(procedure, user, tenantId)
                : procedure.State == ProcedureState.Active && user.HasClaim("proc_access", procedure.Definition.Name);
            return Task.FromResult(visible);
        }
    }

    private sealed class StubTreeService : IGovernedTreeQueryService
    {
        public Task<JsonDocument> ExecuteAsync(
            ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default) =>
            Task.FromResult(JsonDocument.Parse("[]"));

        public Task<long> CountAsync(
            ClaimsPrincipal? principal, TreeQueryNode root, IReadOnlyDictionary<string, string[]>? requestHeaders, string operationId, CancellationToken ct = default) =>
            Task.FromResult(0L);

        public IReadOnlyList<TreeMaskedColumn> GetMaskedColumns(ClaimsPrincipal? principal, TreeQueryNode root, string operationId) => [];

        public void ClearOperation(string operationId)
        {
        }
    }

    private sealed class StubAggregationService : IGovernedAggregationService
    {
        public Task<AggregationResult> ExecuteAggregationAsync(
            ClaimsPrincipal principal, AggregationQuery query, CancellationToken ct = default) =>
            Task.FromResult(new AggregationResult(
                query.Table,
                [],
                new AggregationGroupRow(new Dictionary<string, object?>(), 0, new Dictionary<string, object?>()),
                new AggregationMetadata(5, SmallGroupStrategy.Suppress, false, 0, 0, false, false)));
    }
}

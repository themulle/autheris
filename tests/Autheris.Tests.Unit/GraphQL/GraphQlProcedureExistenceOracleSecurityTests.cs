using System.Security.Claims;
using System.Text.Json;
using Autheris.Api.Middleware;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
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
/// #1688: a GraphQL procedure field must not tell a missing or retired procedure from one the caller may not run. The schema snapshot
/// still lists a retired procedure, so its field resolves; the real catalog module, shield and error filter run against the real
/// HotChocolate engine, only the execution service is a stand-in that raises what the governed service raises.
/// </summary>
public sealed class GraphQlProcedureExistenceOracleSecurityTests
{
    private const string ShieldedBody = DisclosureFixture.ValidationBody;
    private const string ProcedureQuery = "{ procedure_payroll_export(year: 2026) { rowCount } }";
    private const string UnknownFieldQuery = "{ procedure_unknown(year: 2026) { rowCount } }";
    private const string ProcedureName = "payroll_export";

    public enum Scenario
    {
        /// <summary>Retired after the schema was built: the registry no longer has it.</summary>
        Missing,

        /// <summary>The caller has no grant: the governed service answers like an unknown name.</summary>
        Ungranted,

        /// <summary>The invoker refused the caller identity: the governed service raises a forbidden error.</summary>
        Forbidden
    }

    private static ClaimsPrincipal Caller(bool granted)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "alice"),
            new(ClaimTypes.Name, "alice"),
            new("sub", "alice"),
            new("tid", "T1")
        };
        if (granted)
        {
            claims.Add(new Claim("proc_access", ProcedureName));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    private static ProcedureDefinition PayrollProcedure() =>
        new(
            Name: ProcedureName,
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

    private static async Task<(string Json, IReadOnlyList<IError> Errors)> RunAsync(string environmentName, Scenario scenario, string query = ProcedureQuery)
    {
        IHostEnvironment env = new TestHostEnvironment(environmentName);
        var procDef = PayrollProcedure();
        var registry = new InMemoryProcedureRegistry();
        registry.Register(procDef);
        registry.MarkActive(procDef.Name, new ProcedureValidationResult(
            IsValid: true,
            Errors: [],
            ResultColumns: procDef.DeclaredOutputs,
            ReferencedTables: procDef.ReferencedTables,
            ParameterSqlTypes: procDef.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase)));

        var user = Caller(granted: scenario != Scenario.Ungranted);
        var services = new ServiceCollection();
        services.AddSingleton<ITableMetadataRepository>(new InMemoryTableMetadataRepository());
        services.AddSingleton<ITableRelationRepository>(new InMemoryTableRelationRepository());
        services.AddSingleton<IProcedureRegistry>(registry);
        services.AddSingleton<IProcedureExecutionService>(new ExecutionFake(registry, scenario));
        services.AddSingleton(env);
        services.AddSingleton(_ => new ErrorSanitizingFilter(env, NullLogger<ErrorSanitizingFilter>.Instance));
        services.AddSingleton<IHttpContextAccessor>(new FixedHttpContextAccessor(new DefaultHttpContext { User = user }));
        services.AddSingleton(Options.Create(new GatewayOptions()));

        var executor = await services
            .AddGraphQLServer()
            .AddApplicationService<IHostEnvironment>()
            .AddApplicationService<ErrorSanitizingFilter>()
            .AddErrorFilter(sp => sp.GetRequiredService<ErrorSanitizingFilter>())
            .AddQueryType<Query>()
            .UseRequest<GraphQlEnumerationShieldMiddleware>()
            .UseRequest<CatalogOperationCleanupMiddleware>()
            .UseDefaultPipeline()
            .AddTypeModule(sp => new CatalogGraphQlTypeModule(
                sp.GetRequiredService<ITableMetadataRepository>(),
                sp.GetRequiredService<ITableRelationRepository>(),
                metricsEnabled: false,
                procedureRegistry: sp.GetRequiredService<IProcedureRegistry>()))
            .BuildRequestExecutorAsync();

        executor.Schema.QueryType.Fields.TryGetField("procedure_payroll_export", out _).ShouldBeTrue();
        if (scenario == Scenario.Missing)
        {
            // Retired after the schema snapshot was built: the field still resolves, the registry no longer knows the name.
            registry.Unregister(procDef.Name).ShouldBeTrue();
        }

        await using var result = await executor.ExecuteAsync(OperationRequest.FromSourceText(query));
        return (JsonSerializer.Serialize(JsonDocument.Parse(result.ToJson()).RootElement), ((OperationResult)result).Errors ?? []);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Development_MissingAndUngrantedProcedure_ProduceByteIdenticalAccessDenied()
    {
        var missing = await RunAsync("Development", Scenario.Missing);
        var ungranted = await RunAsync("Development", Scenario.Ungranted);
        var forbidden = await RunAsync("Development", Scenario.Forbidden);

        missing.Errors.Count.ShouldBe(1, missing.Json);
        missing.Errors[0].Code.ShouldBe("ACCESS_DENIED");
        missing.Errors[0].Message.ShouldBe("Access denied.");
        missing.Errors[0].Extensions!.Values.ShouldAllBe(v => v == null || !v.ToString()!.Contains("usp_PayrollExport"));
        missing.Json.ShouldBe(ungranted.Json);
        missing.Json.ShouldBe(forbidden.Json);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Production_MissingUngrantedAndUnknownProcedureField_ProduceByteIdenticalShieldedBody()
    {
        var missing = await RunAsync("Production", Scenario.Missing);
        var ungranted = await RunAsync("Production", Scenario.Ungranted);
        var forbidden = await RunAsync("Production", Scenario.Forbidden);
        var unknownField = await RunAsync("Production", Scenario.Ungranted, UnknownFieldQuery);

        missing.Json.ShouldBe(ShieldedBody);
        ungranted.Json.ShouldBe(missing.Json);
        forbidden.Json.ShouldBe(missing.Json);
        unknownField.Json.ShouldBe(missing.Json);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("Development", Scenario.Missing)]
    [InlineData("Development", Scenario.Ungranted)]
    [InlineData("Development", Scenario.Forbidden)]
    [InlineData("Production", Scenario.Missing)]
    [InlineData("Production", Scenario.Ungranted)]
    [InlineData("Production", Scenario.Forbidden)]
    public async Task ProcedureField_NeverAnswersNotFound(string environmentName, Scenario scenario)
    {
        var (json, _) = await RunAsync(environmentName, scenario);

        json.ShouldNotContain("NOT_FOUND");
        json.ShouldNotContain("Procedure endpoint not found");
        json.ShouldNotContain("INTERNAL_ERROR");
    }

    /// <summary>Raises what <see cref="GovernedProcedureExecutionService"/> raises for each scenario.</summary>
    private sealed class ExecutionFake(InMemoryProcedureRegistry registry, Scenario scenario) : IProcedureExecutionService
    {
        public Task<GovernedProcedureResult> ExecuteAsync(
            string name,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            if (!registry.TryGet(tenantId, name, out _) || !user.HasClaim("proc_access", name))
            {
                throw new KeyNotFoundException(GovernedProcedureExecutionService.NotFoundMessage);
            }

            if (scenario == Scenario.Forbidden)
            {
                throw new GatewayForbiddenException("Invalid tenant identity.");
            }

            return Task.FromResult(new GovernedProcedureResult(["department"], [], 0, false, 0));
        }

        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult(procedure.State == ProcedureState.Active && user.HasClaim("proc_access", procedure.Definition.Name));
    }
}

namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Collections.Generic;
using System.Data.Common;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Catalog;
using Autheris.Tests.Unit.TestDoubles;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>
/// Unit and security tests for governed stored procedure exposure via WebSQL (<c>CALL</c>) and GraphQL typed query fields.
/// </summary>
public sealed class ProcedureWebSqlAndGraphQlTests
{
    private static readonly TenantId TestTenant = new("tenant-alpha");

    private static ClaimsPrincipal AuthenticatedUser(string sid = "user-1", bool readOnly = false)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, sid),
            new("sub", sid),
            new("tid", TestTenant.Value)
        };
        var identity = new ClaimsIdentity(claims, "TestAuth");
        if (readOnly)
        {
            TokenAccessScope.MarkReadOnly(identity);
        }

        return new ClaimsPrincipal(identity);
    }

    private static ProcedureDefinition MakeReadProcedure(string name = "get_orders") =>
        new(
            Name: name,
            Summary: "Lists customer orders",
            ProcedureName: "api.usp_GetOrders",
            Mode: ProcedureMode.Read,
            DataSource: "salesdb",
            Parameters:
            [
                new ProcedureParameter("customer_id", "int", typeof(int), IsRequired: true, Description: "Customer id"),
                new ProcedureParameter("status", "nvarchar(40)", typeof(string), IsRequired: false, Description: "Order status")
            ],
            ContextBindings: [new ProcedureContextBinding(ProcedureContextKey.TenantId, "TenantId")],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: "sales.orders",
            ClearedResultColumns: ["order_id", "amount", "customer_name", "is_paid"],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["order_id", "amount", "customer_name", "is_paid"])
        {
            DeclaredOutputTypes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["order_id"] = "int",
                ["amount"] = "decimal(12,2)",
                ["customer_name"] = "nvarchar(100)",
                ["is_paid"] = "bit"
            },
            ReferencedTables = ["sales.orders"]
        };

    private static ProcedureDefinition MakeWriteProcedure(string name = "approve_order") =>
        new(
            Name: name,
            Summary: "Approves an order",
            ProcedureName: "api.usp_ApproveOrder",
            Mode: ProcedureMode.Write,
            DataSource: "salesdb",
            Parameters: [new ProcedureParameter("order_id", "int", typeof(int), IsRequired: true)],
            ContextBindings: [new ProcedureContextBinding(ProcedureContextKey.TenantId, "TenantId")],
            RlsMode: ProcedureRlsMode.SessionContext,
            ResultTable: null,
            ClearedResultColumns: [],
            RequiredRoles: [],
            TimeoutSeconds: 30,
            DeclaredOutputs: ["affected"])
        {
            ProductSchema = "sales"
        };

    private static ProcedureValidationResult ValidResult(ProcedureDefinition def) =>
        new(
            IsValid: true,
            Errors: [],
            ResultColumns: def.DeclaredOutputs,
            ReferencedTables: def.ReferencedTables,
            ParameterSqlTypes: def.Parameters.ToDictionary(p => p.Name, p => p.SqlType, StringComparer.OrdinalIgnoreCase));

    private static async Task<(int StatusCode, string Body, IHeaderDictionary Headers)> InvokeWebSqlAsync(
        string jsonBody,
        IGovernedSqlExecutionService sqlService,
        IProcedureExecutionService? procedureService,
        IProcedureCatalog? catalog,
        ClaimsPrincipal? user = null,
        bool proceduresEnabled = true,
        string queryString = "")
    {
        var services = new ServiceCollection();
        if (procedureService is not null)
        {
            services.AddSingleton(procedureService);
        }

        if (catalog is not null)
        {
            services.AddSingleton(catalog);
        }

        var sp = services.BuildServiceProvider();
        var ctx = new DefaultHttpContext
        {
            RequestServices = sp,
            User = user ?? AuthenticatedUser()
        };
        ctx.Items["TenantId"] = TestTenant;
        ctx.Request.Method = HttpMethods.Post;
        ctx.Request.ContentType = "application/json";
        ctx.Request.QueryString = new QueryString(queryString);
        ctx.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(jsonBody));
        ctx.Response.Body = new MemoryStream();

        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { Enabled = true },
            SqlEndpoints = new SqlEndpointsOptions
            {
                Procedures = new ProcedureEndpointsOptions { Enabled = proceduresEnabled }
            }
        });

        await WebSqlEndpoints.HandleWebSqlRequest(ctx, sqlService, options, NullLoggerFactory.Instance);
        ctx.Response.Body.Position = 0;
        using var reader = new StreamReader(ctx.Response.Body, Encoding.UTF8);
        string responseBody = await reader.ReadToEndAsync();
        return (ctx.Response.StatusCode, responseBody, ctx.Response.Headers);
    }

    // ---------- Parser Tests ----------

    [Fact]
    public void Parser_AcceptsZeroArgPositionalAndNamedCalls()
    {
        WebSqlProcedureCallParser.TryParse("CALL get_orders()", out var zero, out _).ShouldBeTrue();
        zero!.ProcedureName.ShouldBe("get_orders");
        zero.Arguments.ShouldBeEmpty();
        zero.IsNamed.ShouldBeFalse();

        WebSqlProcedureCallParser.TryParse("  call get-orders(@p1, @p2) ; ", out var pos, out _).ShouldBeTrue();
        pos!.ProcedureName.ShouldBe("get-orders");
        pos.IsNamed.ShouldBeFalse();
        pos.Arguments.Select(a => a.PlaceholderName).ShouldBe(["p1", "p2"]);

        WebSqlProcedureCallParser.TryParse("CALL \"get-orders\"(customer_id => @cid, status => @st);", out var named, out _).ShouldBeTrue();
        named!.ProcedureName.ShouldBe("get-orders");
        named.IsNamed.ShouldBeTrue();
        named.Arguments.Count.ShouldBe(2);
        named.Arguments[0].ShouldBe(new ParsedProcedureCallArgument("customer_id", "cid"));
        named.Arguments[1].ShouldBe(new ParsedProcedureCallArgument("status", "st"));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("CALL get_orders(42)")]
    [InlineData("CALL get_orders('open')")]
    [InlineData("CALL get_orders(NULL)")]
    [InlineData("CALL get_orders(customer_id => 42)")]
    [InlineData("CALL get_orders(@p1); SELECT 1")]
    [InlineData("CALL get_orders(@p1); DROP TABLE sales.orders")]
    [InlineData("CALL get_orders(@p1);;")]
    [InlineData("CALL get_orders(@p1) WHERE 1=1")]
    [InlineData("CALL get_orders(@p1, status => @st)")]
    [InlineData("CALL get_orders(a => @p1, a => @p2)")]
    [InlineData("CALL get_orders(@p1, )")]
    [InlineData("CALL get_orders")]
    [InlineData("CALL")]
    [InlineData("CALL get_orders(@p1) -- comment")]
    public void Parser_RejectsLiteralsMultiStatementAndInvalidSyntax(string sql)
    {
        WebSqlProcedureCallParser.IsCallStatement(sql).ShouldBeTrue();
        WebSqlProcedureCallParser.TryParse(sql, out var parsed, out var error).ShouldBeFalse();
        parsed.ShouldBeNull();
        error.ShouldNotBeNullOrWhiteSpace();
    }

    // ---------- WebSQL Endpoint Tests ----------

    [Fact]
    public async Task WebSqlCall_DelegatesToProcedureExecutionService_ReturnsStandardEnvelope()
    {
        var def = MakeReadProcedure();
        var reg = new RegisteredProcedure(def, ProcedureState.Active, ValidResult(def), DateTimeOffset.UtcNow, null);
        var fakeSql = new FakeSqlExecutionService();
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(
                Columns: ["order_id", "amount", "customer_name"],
                Rows:
                [
                    new Dictionary<string, object?> { ["order_id"] = 101, ["amount"] = 49.50m, ["customer_name"] = "Alice" }
                ],
                RowCount: 1,
                Truncated: true,
                ElapsedMilliseconds: 5)));
        var fakeCatalog = new FakeProcedureCatalog([reg]);

        // Positional binding: @p1 -> customer_id, @p2 -> status
        var body = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders(@p1, @p2)",
            parameters = new Dictionary<string, object?> { ["p1"] = 7, ["p2"] = "open" }
        });

        var (status, responseBody, headers) = await InvokeWebSqlAsync(body, fakeSql, fakeProc, fakeCatalog);

        status.ShouldBe(StatusCodes.Status200OK);
        fakeSql.CallCount.ShouldBe(0);
        fakeProc.LastProcedureName.ShouldBe("get_orders");
        fakeProc.LastTransport.ShouldBe(ProcedureCallTransport.WebSql);
        fakeProc.LastInputs.ShouldNotBeNull();
        fakeProc.LastInputs!.ContainsKey("customer_id").ShouldBeTrue();
        fakeProc.LastInputs!.ContainsKey("status").ShouldBeTrue();
        headers["X-Autheris-Truncated"].ToString().ShouldBe("true");
        headers.CacheControl.ToString().ShouldBe("no-store");

        using var doc = JsonDocument.Parse(responseBody);
        var root = doc.RootElement;
        root.GetProperty("columns").GetArrayLength().ShouldBe(3);
        root.GetProperty("columns")[0].GetProperty("name").GetString().ShouldBe("order_id");
        root.GetProperty("rows").GetArrayLength().ShouldBe(1);
        root.GetProperty("rows")[0].GetProperty("order_id").GetInt32().ShouldBe(101);
        root.GetProperty("rows")[0].GetProperty("customer_name").GetString().ShouldBe("Alice");
        root.GetProperty("rowCount").GetInt32().ShouldBe(1);
        root.GetProperty("truncated").GetBoolean().ShouldBeTrue();

        // Named binding + ?format=arrays
        var namedBody = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders(status => @st, customer_id => @cid)",
            parameters = new Dictionary<string, object?> { ["cid"] = 9, ["st"] = "closed" }
        });

        var (arrStatus, arrBody, _) = await InvokeWebSqlAsync(namedBody, fakeSql, fakeProc, fakeCatalog, queryString: "?format=arrays");
        arrStatus.ShouldBe(StatusCodes.Status200OK);
        fakeSql.CallCount.ShouldBe(0);
        using var arrDoc = JsonDocument.Parse(arrBody);
        arrDoc.RootElement.GetProperty("rows")[0].ValueKind.ShouldBe(JsonValueKind.Array);
        arrDoc.RootElement.GetProperty("rows")[0][0].GetInt32().ShouldBe(101);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlCall_UndeclaredProcedure_Returns404Indistinguishable_AndNeverCallsSqlService()
    {
        var fakeSql = new FakeSqlExecutionService();
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) => throw new KeyNotFoundException(GovernedProcedureExecutionService.NotFoundMessage));
        var fakeCatalog = new FakeProcedureCatalog([]);

        var body = JsonSerializer.Serialize(new { sql = "CALL undeclared_proc()" });
        var (status, responseBody, _) = await InvokeWebSqlAsync(body, fakeSql, fakeProc, fakeCatalog);

        status.ShouldBe(StatusCodes.Status404NotFound);
        fakeSql.CallCount.ShouldBe(0);
        responseBody.ShouldNotContain("undeclared_proc");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlCall_ReadOnlyToken_DeniedForWriteModeProcedure()
    {
        var writeDef = MakeWriteProcedure();
        var reg = new RegisteredProcedure(writeDef, ProcedureState.Active, ValidResult(writeDef), DateTimeOffset.UtcNow, null);
        var registry = new InMemoryProcedureRegistry();
        registry.Register(writeDef);
        registry.MarkActive(writeDef.Name, ValidResult(writeDef));

        var audit = new NullAuditLogRepository();
        var options = Options.Create(new GatewayOptions
        {
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true } }
        });
        var realService = new GovernedProcedureExecutionService(
            registry,
            new ThrowingProcedureInvoker(),
            options,
            audit);

        var fakeSql = new FakeSqlExecutionService();
        var body = JsonSerializer.Serialize(new
        {
            sql = "CALL approve_order(@order_id)",
            parameters = new Dictionary<string, object?> { ["order_id"] = 42 }
        });

        var (status, responseBody, _) = await InvokeWebSqlAsync(
            body,
            fakeSql,
            realService,
            new FakeProcedureCatalog([reg]),
            user: AuthenticatedUser(readOnly: true));

        status.ShouldBe(StatusCodes.Status404NotFound);
        fakeSql.CallCount.ShouldBe(0);
        responseBody.ShouldNotContain("approve_order");
        responseBody.ShouldNotContain("write");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlCall_InlineLiteralsMultiStatementAndArbitraryExec_RejectedFailClosed()
    {
        var fakeSql = new FakeSqlExecutionService();
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must never reach procedure execution for invalid syntax."));

        foreach (var badSql in new[] { "CALL get_orders(42)", "CALL get_orders(@p1); SELECT 1" })
        {
            var body = JsonSerializer.Serialize(new { sql = badSql, parameters = new Dictionary<string, object?> { ["p1"] = 1 } });
            var (status, _, _) = await InvokeWebSqlAsync(body, fakeSql, fakeProc, catalog: null);
            status.ShouldBe(StatusCodes.Status400BadRequest);
        }

        // Arbitrary EXEC is never treated as a governed CALL and fails closed in SQL compilation.
        WebSqlProcedureCallParser.IsCallStatement("EXEC api.usp_GetOrders 1").ShouldBeFalse();
        var execBody = JsonSerializer.Serialize(new { sql = "EXEC api.usp_GetOrders 1" });
        var (execStatus, _, _) = await InvokeWebSqlAsync(execBody, fakeSql, fakeProc, catalog: null);
        execStatus.ShouldBe(StatusCodes.Status400BadRequest);
        fakeProc.CallCount.ShouldBe(0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlCall_ReservedParameterPrefix_AndDisabledProcedures_RejectedFailClosed()
    {
        var fakeSql = new FakeSqlExecutionService();
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must never execute."));

        // Reserved gateway parameter prefix
        var reservedBody = JsonSerializer.Serialize(new
        {
            sql = "CALL get_orders(@__gql_1)",
            parameters = new Dictionary<string, object?> { ["__gql_1"] = 1 }
        });
        var (reservedStatus, _, _) = await InvokeWebSqlAsync(reservedBody, fakeSql, fakeProc, catalog: null);
        reservedStatus.ShouldBe(StatusCodes.Status403Forbidden);
        fakeSql.CallCount.ShouldBe(0);

        // Procedures kill switch off
        var disabledBody = JsonSerializer.Serialize(new { sql = "CALL get_orders()" });
        var (disabledStatus, _, _) = await InvokeWebSqlAsync(disabledBody, fakeSql, fakeProc, catalog: null, proceduresEnabled: false);
        disabledStatus.ShouldBe(StatusCodes.Status403Forbidden);
        fakeSql.CallCount.ShouldBe(0);
        fakeProc.CallCount.ShouldBe(0);
    }

    [Fact]
    public async Task WebSqlCall_IncompatibleOptions_RejectedFailClosed()
    {
        var fakeSql = new FakeSqlExecutionService();
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            throw new InvalidOperationException("Must never execute."));

        var withPage = JsonSerializer.Serialize(new { sql = "CALL get_orders()", page = new { size = 10 } });
        var (pageStatus, _, _) = await InvokeWebSqlAsync(withPage, fakeSql, fakeProc, catalog: null);
        pageStatus.ShouldBe(StatusCodes.Status400BadRequest);

        var withMaterialize = JsonSerializer.Serialize(new { sql = "CALL get_orders()", materialize = true });
        var (matStatus, _, _) = await InvokeWebSqlAsync(withMaterialize, fakeSql, fakeProc, catalog: null);
        matStatus.ShouldBe(StatusCodes.Status400BadRequest);
    }

    // ---------- GraphQL Tests ----------

    private static async Task<IRequestExecutor> BuildGraphQlExecutorAsync(
        IProcedureRegistry registry,
        IProcedureExecutionService executionService)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IHttpContextAccessor>(new HttpContextAccessor());
        services.AddSingleton(registry);
        services.AddSingleton(executionService);

        var module = new CatalogGraphQlTypeModule(
            new EmptyTableMetadataRepository(),
            new EmptyTableRelationRepository(),
            metricsEnabled: false,
            procedureRegistry: registry);

        return await services
            .AddGraphQLServer()
            .AddQueryType(d => d.Name("Query").Field("ping").Type<StringType>().Resolve("pong"))
            .AddTypeModule(_ => module)
            .BuildRequestExecutorAsync();
    }

    [Fact]
    public async Task GraphQl_ActiveReadOnlyProcedure_ExposedAsTypedQueryField_AndDelegatesExecution()
    {
        var readDef = MakeReadProcedure();
        var registry = new InMemoryProcedureRegistry();
        registry.Register(readDef);
        registry.MarkActive(readDef.Name, ValidResult(readDef));

        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(
                Columns: ["order_id", "amount", "customer_name", "is_paid"],
                Rows:
                [
                    new Dictionary<string, object?>
                    {
                        ["order_id"] = 500,
                        ["amount"] = 123.45m,
                        ["customer_name"] = "Bob",
                        ["is_paid"] = true
                    }
                ],
                RowCount: 1,
                Truncated: false,
                ElapsedMilliseconds: 3)));

        var executor = await BuildGraphQlExecutorAsync(registry, fakeProc);

        // Verify SDL contains typed query field, required/optional args, and typed row fields.
        string sdl = executor.Schema.ToString();
        sdl.ShouldContain("procedure_get_orders(");
        sdl.ShouldContain("customer_id: Int!");
        sdl.ShouldContain("status: String");
        sdl.ShouldContain("limit: Int");
        sdl.ShouldContain("Procedure_get_orders_Result!");
        sdl.ShouldContain("type Procedure_get_orders_Row");

        var request = OperationRequestBuilder.New()
            .SetDocument("{ procedure_get_orders(customer_id: 42, status: \"open\", limit: 10) { rowCount truncated rows { order_id amount customer_name is_paid } } }")
            .SetGlobalState(nameof(ClaimsPrincipal), AuthenticatedUser("gql-user-1"))
            .Build();

        var result = await executor.ExecuteAsync(request);
        var json = result.ExpectOperationResult().ToJson();

        fakeProc.CallCount.ShouldBe(1);
        fakeProc.LastProcedureName.ShouldBe("get_orders");
        fakeProc.LastTransport.ShouldBe(ProcedureCallTransport.Unspecified);
        fakeProc.LastTenantId.ShouldBe(TestTenant);
        fakeProc.LastInputs!["customer_id"].ShouldBe(42);
        fakeProc.LastInputs!["status"].ShouldBe("open");
        fakeProc.LastInputs!["limit"].ShouldBe(10);

        using var doc = JsonDocument.Parse(json);
        var data = doc.RootElement.GetProperty("data").GetProperty("procedure_get_orders");
        data.GetProperty("rowCount").GetInt32().ShouldBe(1);
        data.GetProperty("truncated").GetBoolean().ShouldBeFalse();
        var row = data.GetProperty("rows")[0];
        row.GetProperty("order_id").GetInt32().ShouldBe(500);
        row.GetProperty("amount").GetDecimal().ShouldBe(123.45m);
        row.GetProperty("customer_name").GetString().ShouldBe("Bob");
        row.GetProperty("is_paid").GetBoolean().ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GraphQl_WritePendingAndDisabledProcedures_ExcludedFromSchema()
    {
        var readActive = MakeReadProcedure("active_read");
        var writeActive = MakeWriteProcedure("active_write");
        var readPending = MakeReadProcedure("pending_read");
        var readDisabled = MakeReadProcedure("disabled_read");

        var registry = new InMemoryProcedureRegistry();
        registry.Register(readActive);
        registry.MarkActive(readActive.Name, ValidResult(readActive));

        registry.Register(writeActive);
        registry.MarkActive(writeActive.Name, ValidResult(writeActive));

        registry.Register(readPending);

        registry.Register(readDisabled);
        registry.MarkDisabled(readDisabled.Name, "validation failed");

        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult([], [], 0, false, 0)));

        var executor = await BuildGraphQlExecutorAsync(registry, fakeProc);
        string sdl = executor.Schema.ToString();

        sdl.ShouldContain("procedure_active_read");
        sdl.ShouldNotContain("procedure_active_write");
        sdl.ShouldNotContain("procedure_pending_read");
        sdl.ShouldNotContain("procedure_disabled_read");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GraphQl_UnauthorizedProcedure_ReturnsNotFound_AndNeverEntersWriteTransport()
    {
        var readDef = MakeReadProcedure();
        var registry = new InMemoryProcedureRegistry();
        registry.Register(readDef);
        registry.MarkActive(readDef.Name, ValidResult(readDef));

        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            throw new KeyNotFoundException(GovernedProcedureExecutionService.NotFoundMessage));

        var executor = await BuildGraphQlExecutorAsync(registry, fakeProc);
        var request = OperationRequestBuilder.New()
            .SetDocument("{ procedure_get_orders(customer_id: 1) { rowCount } }")
            .SetGlobalState(nameof(ClaimsPrincipal), AuthenticatedUser("unauthorized-user"))
            .Build();

        var result = await executor.ExecuteAsync(request);
        var json = result.ExpectOperationResult().ToJson();

        fakeProc.LastTransport.ShouldBe(ProcedureCallTransport.Unspecified);
        using var doc = JsonDocument.Parse(json);
        var errors = doc.RootElement.GetProperty("errors");
        errors.GetArrayLength().ShouldBeGreaterThan(0);
        errors[0].GetProperty("extensions").GetProperty("code").GetString().ShouldBe("NOT_FOUND");
        errors[0].GetProperty("message").GetString().ShouldBe("Procedure endpoint not found.");
    }

    [Fact]
    public async Task GraphQl_MaskedOrPrunedColumn_ResolvesSafelyAsNull()
    {
        var readDef = MakeReadProcedure();
        var registry = new InMemoryProcedureRegistry();
        registry.Register(readDef);
        registry.MarkActive(readDef.Name, ValidResult(readDef));

        // Simulate column pruning (customer_name omitted) and numeric masking (amount redacted to "***").
        var fakeProc = new FakeProcedureExecutionService((_, _, _, _) =>
            Task.FromResult(new GovernedProcedureResult(
                Columns: ["order_id", "amount"],
                Rows: [new Dictionary<string, object?> { ["order_id"] = 7, ["amount"] = "***" }],
                RowCount: 1,
                Truncated: false,
                ElapsedMilliseconds: 1,
                HasMaskedValues: true)));

        var executor = await BuildGraphQlExecutorAsync(registry, fakeProc);
        var request = OperationRequestBuilder.New()
            .SetDocument("{ procedure_get_orders(customer_id: 1) { rows { order_id amount customer_name } } }")
            .SetGlobalState(nameof(ClaimsPrincipal), AuthenticatedUser())
            .Build();

        var result = await executor.ExecuteAsync(request);
        var json = result.ExpectOperationResult().ToJson();

        using var doc = JsonDocument.Parse(json);
        doc.RootElement.TryGetProperty("errors", out _).ShouldBeFalse();
        var row = doc.RootElement.GetProperty("data").GetProperty("procedure_get_orders").GetProperty("rows")[0];
        row.GetProperty("order_id").GetInt32().ShouldBe(7);
        row.GetProperty("amount").ValueKind.ShouldBe(JsonValueKind.Null);
        row.GetProperty("customer_name").ValueKind.ShouldBe(JsonValueKind.Null);
    }

    // ---------- Lightweight Hand-Rolled Fakes ----------

    private sealed class FakeProcedureExecutionService(
        Func<string, IReadOnlyDictionary<string, object?>?, ClaimsPrincipal, TenantId, Task<GovernedProcedureResult>> handler)
        : IProcedureExecutionService
    {
        public int CallCount { get; private set; }
        public string? LastProcedureName { get; private set; }
        public IReadOnlyDictionary<string, object?>? LastInputs { get; private set; }
        public TenantId LastTenantId { get; private set; }
        public ProcedureCallTransport LastTransport { get; private set; }

        public Task<GovernedProcedureResult> ExecuteAsync(
            string name,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            CallCount++;
            LastProcedureName = name;
            LastInputs = rawInputs;
            LastTenantId = tenantId;
            LastTransport = ProcedureCallScope.Transport;
            return handler(name, rawInputs, user, tenantId);
        }

        public Task<bool> IsVisibleAsync(RegisteredProcedure procedure, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.FromResult(procedure.State == ProcedureState.Active);
    }

    private sealed class FakeProcedureCatalog(IReadOnlyList<RegisteredProcedure> visible) : IProcedureCatalog
    {
        public Task<IReadOnlyList<RegisteredProcedure>> ListVisibleAsync(ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            Task.FromResult(visible);

        public Task<RegisteredProcedure?> FindVisibleAsync(string name, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct) =>
            Task.FromResult(visible.FirstOrDefault(p => string.Equals(p.Definition.Name, name, StringComparison.OrdinalIgnoreCase)));
    }

    private sealed class FakeSqlExecutionService : IGovernedSqlExecutionService
    {
        public int CallCount { get; private set; }

        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            Func<DbDataReader, GovernedResultInfo, CancellationToken, Task> rowWriter,
            CancellationToken ct = default)
        {
            CallCount++;
            throw new ArgumentException("Unsupported SQL statement.");
        }

        public Task ExecuteGovernedQueryAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            Func<DbDataReader, CancellationToken, Task> rowWriter,
            CancellationToken ct = default)
        {
            CallCount++;
            throw new ArgumentException("Unsupported SQL statement.");
        }

        public Task<GovernedSqlResult> ExecuteQueryBufferedAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            CancellationToken ct = default)
        {
            CallCount++;
            throw new ArgumentException("Unsupported SQL statement.");
        }

        public async IAsyncEnumerable<IReadOnlyDictionary<string, object?>> StreamRowsAsync(
            GovernedSqlQueryRequest request,
            ClaimsPrincipal user,
            TenantId tenantId,
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct = default)
        {
            CallCount++;
            await Task.CompletedTask;
            throw new ArgumentException("Unsupported SQL statement.");
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, CancellationToken ct = default) =>
            Task.CompletedTask;

        public Task ValidateAsync(string rawSql, ClaimsPrincipal user, TenantId tenantId, string? dataSourceName, CancellationToken ct = default) =>
            Task.CompletedTask;
    }

    private sealed class ThrowingProcedureInvoker : IProcedureInvoker
    {
        public Task<RawProcedureResult> ExecuteReadAsync(
            ProcedureDefinition definition,
            IReadOnlyDictionary<string, object?> parameters,
            ProcedureSecurityContext context,
            int maxRows,
            CancellationToken ct) =>
            throw new InvalidOperationException("Invoker must not be called for denied write procedure.");

        public Task<ProcedureWriteOutcome> ExecuteWriteAsync(
            ProcedureDefinition definition,
            IReadOnlyDictionary<string, object?> parameters,
            ProcedureSecurityContext context,
            CancellationToken ct) =>
            throw new InvalidOperationException("Invoker must not be called for denied write procedure.");
    }

    private sealed class EmptyTableMetadataRepository : ITableMetadataRepository
    {
        public Task<IReadOnlyList<TableMetadata>> GetAllActiveTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<IReadOnlyList<TableMetadata>> GetAllTablesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<TableKeyDefinitionChange?> ReplaceTableKeyDefinitionAsync(
            TableIdentifier identifier,
            IReadOnlyList<string> primaryKeyColumns,
            IReadOnlyList<TableIndexDefinition> indexes,
            IReadOnlyList<KeyColumnDirection>? primaryKeyDirections = null,
            CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableMetadata?> GetTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) =>
            Task.FromResult<TableMetadata?>(null);

        public Task<TableMetadata?> GetTableMetadataByIdAsync(Guid tableId, CancellationToken ct = default) =>
            Task.FromResult<TableMetadata?>(null);

        public Task<IReadOnlyList<TableMetadata>> SearchTablesAsync(string? query, int limit = 50, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<TableMetadata> UpsertTableMetadataAsync(TableMetadata metadata, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task DeleteTableMetadataAsync(TableIdentifier identifier, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<IReadOnlyList<TableMetadata>> GetTablesByDomainAsync(string domain, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<IReadOnlyList<TableMetadata>> GetTablesBySourceNameAsync(string sourceName, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<IReadOnlyList<TableMetadata>> GetTablesByIdsAsync(IReadOnlyCollection<Guid> tableIds, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableMetadata>>([]);

        public Task<IReadOnlyDictionary<TableIdentifier, TableMetadata>> GetTableMetadataBatchAsync(IReadOnlyCollection<TableIdentifier> identifiers, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyDictionary<TableIdentifier, TableMetadata>>(new Dictionary<TableIdentifier, TableMetadata>());

        public Task SetTableActiveAsync(TableIdentifier identifier, bool isActive, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<Autheris.Application.Catalog.CatalogTablePage> GetTablesPageAsync(Autheris.Application.Catalog.CatalogTableQuery query, CancellationToken ct = default) =>
            Task.FromResult(new Autheris.Application.Catalog.CatalogTablePage([], null));

        public Task<Autheris.Application.Catalog.CatalogVersion> GetCatalogVersionAsync(CancellationToken ct = default) =>
            Task.FromResult(new Autheris.Application.Catalog.CatalogVersion(1, 1));
    }

    private sealed class EmptyTableRelationRepository : ITableRelationRepository
    {
        public bool BulkRelationsAuthoritative => true;

        public Task<IReadOnlyList<TableRelation>> GetAllRelationsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableRelation>>([]);

        public Task<IReadOnlyList<TableRelation>> GetRelationsForTableAsync(TableIdentifier tableIdentifier, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<TableRelation>>([]);

        public Task<TableRelation?> GetRelationByIdAsync(Guid relationId, CancellationToken ct = default) =>
            Task.FromResult<TableRelation?>(null);

        public Task<RelationWriteResult> CreateRelationAsync(TableRelation relation, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> SetRelationCrossDataSourceOptInAsync(Guid relationId, bool allowed, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<TableRelation> UpsertRelationAsync(TableRelation relation, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task DeleteRelationAsync(Guid relationId, CancellationToken ct = default) =>
            throw new NotSupportedException();
    }
}

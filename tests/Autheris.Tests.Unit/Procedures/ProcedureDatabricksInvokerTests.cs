namespace Autheris.Tests.Unit.Procedures;

using System.Data.Common;
using System.Text.Json;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Procedures.Interfaces;
using Autheris.Application.Procedures.Services;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Autheris.Tests.Unit.Databricks;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>
/// Stored procedures on Databricks: one <c>CALL</c> statement over validated, quoted identifiers with bound named arguments, sent through
/// the real Databricks facade and REST client against an HTTP fake (no workspace).
/// </summary>
public sealed class ProcedureDatabricksInvokerTests
{
    private const string WriteYaml = """
        name: post_order
        procedure: api.usp_PostOrder
        mode: write
        parameters:
          - name: customer_id
            type: int
          - name: note
            type: nvarchar(40)
            required: false
          - name: actor_sid
            context: user_sid
          - name: purpose_code
            context: purpose
        """;

    private const string ReadYaml = """
        name: open_orders
        procedure: api.usp_OpenOrders
        parameters:
          - name: region
            type: nvarchar(10)
          - name: actor_sid
            context: user_sid
        outputs:
          - id
          - name
        """;

    private static readonly ProcedureSecurityContext Security = new("S-1-5-21-1003", "billing");

    private static string AffectedRows(int count) =>
        "{\"statement_id\":\"" + StatementId + "\",\"status\":{\"state\":\"SUCCEEDED\"}," +
        "\"manifest\":{\"format\":\"JSON_ARRAY\",\"truncated\":false,\"schema\":{\"column_count\":1,\"columns\":[{\"name\":\"num_affected_rows\",\"type_name\":\"LONG\",\"position\":0}]}}," +
        "\"result\":{\"chunk_index\":0,\"row_offset\":0,\"data_array\":[[\"" + count + "\"]]}}";

    private static bool IsStatementPost(RecordedRequest r) => r.Method == HttpMethod.Post && r.Uri.AbsolutePath == "/api/2.0/sql/statements/";

    private static (ProcedureInvoker Invoker, FakeDatabricksHandler Handler, FacadeFactory Factory) Create(
        Func<RecordedRequest, HttpResponseMessage?>? statement = null,
        string catalog = "main")
    {
        var handler = new FakeDatabricksHandler(Router(r => IsStatementPost(r) ? (statement ?? (_ => Ok(AffectedRows(1))))(r) : null));
        var gateway = DatabricksTestSupport.Options(extra: connections =>
        {
            var dbx = connections["dbx"];
            connections["dbx"] = new DataSourceConnectionOptions
            {
                Provider = dbx.Provider,
                CommandTimeoutSeconds = dbx.CommandTimeoutSeconds,
                Databricks = new DatabricksDataSourceOptions
                {
                    Host = dbx.Databricks!.Host,
                    WarehouseId = dbx.Databricks.WarehouseId,
                    Catalog = catalog,
                    Schema = dbx.Databricks.Schema,
                    PollIntervalMilliseconds = dbx.Databricks.PollIntervalMilliseconds,
                    Auth = dbx.Databricks.Auth
                }
            };
        });
        var options = new GatewayOptions
        {
            DataSources = gateway.DataSources,
            SqlEndpoints = new SqlEndpointsOptions { Procedures = new ProcedureEndpointsOptions { Enabled = true, ConnectionName = "dbx" } }
        };
        var factory = new FacadeFactory(handler, options);
        var wrapped = Microsoft.Extensions.Options.Options.Create(options);
        return (new ProcedureInvoker(new ProcedureConnectionProvider(factory, wrapped), wrapped), handler, factory);
    }

    private static JsonElement StatementBody(FakeDatabricksHandler handler) =>
        JsonDocument.Parse(handler.Requests.Single(IsStatementPost).Body).RootElement;

    private static Dictionary<string, (string? Value, string? Type)> Parameters(JsonElement body) =>
        body.GetProperty("parameters").EnumerateArray().ToDictionary(
            p => p.GetProperty("name").GetString()!,
            p => (p.GetProperty("value").ValueKind == JsonValueKind.Null ? null : p.GetProperty("value").GetString(), p.GetProperty("type").GetString()));

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_BuildsQuotedThreePartCall_WithBoundNamedArguments()
    {
        var (invoker, handler, _) = Create();
        var definition = TestProcedureYaml.Definition(WriteYaml);

        var outcome = await invoker.ExecuteWriteAsync(definition, new Dictionary<string, object?> { ["customer_id"] = 7 }, Security, null, CancellationToken.None);

        var body = StatementBody(handler);
        // the omitted optional argument is left out (named notation), so the procedure default applies
        body.GetProperty("statement").GetString().ShouldBe(
            "CALL `main`.`api`.`usp_PostOrder`(customer_id => :customer_id, actor_sid => :actor_sid, purpose_code => :purpose_code)");
        var parameters = Parameters(body);
        parameters.Keys.ShouldBe(["customer_id", "actor_sid", "purpose_code"], ignoreOrder: true);
        parameters["customer_id"].ShouldBe(("7", "INT"));
        parameters["actor_sid"].ShouldBe(("S-1-5-21-1003", "STRING"));
        parameters["purpose_code"].ShouldBe(("billing", "STRING"));
        outcome.RowsAffected.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Call_InjectionValues_AreBoundNeverInlined()
    {
        const string evil = "x'); DROP TABLE main.api.orders; --";
        var (invoker, handler, _) = Create();
        var definition = TestProcedureYaml.Definition(WriteYaml);

        await invoker.ExecuteWriteAsync(
            definition, new Dictionary<string, object?> { ["customer_id"] = 7, ["note"] = evil }, new ProcedureSecurityContext("S-1'; --", evil), null, CancellationToken.None);

        var body = StatementBody(handler);
        var statement = body.GetProperty("statement").GetString()!;
        statement.ShouldNotContain("DROP");
        statement.ShouldNotContain("'");
        statement.ShouldContain("note => :note");
        var parameters = Parameters(body);
        parameters["note"].ShouldBe((evil, "STRING"));
        parameters["purpose_code"].ShouldBe((evil, "STRING"));
        parameters["actor_sid"].ShouldBe(("S-1'; --", "STRING"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Call_OpensNoTransaction_AndSendsNoSessionStatement()
    {
        var (invoker, handler, factory) = Create();

        await invoker.ExecuteWriteAsync(TestProcedureYaml.Definition(WriteYaml), new Dictionary<string, object?> { ["customer_id"] = 1 }, Security, null, CancellationToken.None);

        // exactly one statement: no SET, no session context, no BEGIN/COMMIT (the facade throws on any transaction)
        factory.Opened.ShouldBe(1);
        handler.Requests.Count(IsStatementPost).ShouldBe(1);
        StatementBody(handler).GetProperty("statement").GetString()!.ShouldStartWith("CALL ");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("api.usp_X`; DROP TABLE t; --")]
    [InlineData("api.usp_X(1); SELECT 1")]
    [InlineData("other.api.usp_X")]
    [InlineData("usp_X")]
    [InlineData("api.usp X")]
    [InlineData("api.usp_X--")]
    public async Task Call_InvalidProcedureIdentifier_ThrowsBeforeExecution(string procedureName)
    {
        // the parser already refuses these names; the invoker repeats the check before any text is composed (defense in depth)
        var (invoker, handler, _) = Create();
        var definition = TestProcedureYaml.Definition(WriteYaml) with { ProcedureName = procedureName };

        await Should.ThrowAsync<InvalidOperationException>(() =>
            invoker.ExecuteWriteAsync(definition, new Dictionary<string, object?> { ["customer_id"] = 1 }, Security, null, CancellationToken.None));

        handler.Requests.Any(IsStatementPost).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Write_WithRowCap_ThrowsBeforeExecution()
    {
        // a Databricks call cannot be rolled back, so a capped call never runs uncapped (the caller refuses it earlier; defense in depth)
        var (invoker, handler, _) = Create();

        await Should.ThrowAsync<InvalidOperationException>(() =>
            invoker.ExecuteWriteAsync(TestProcedureYaml.Definition(WriteYaml), new Dictionary<string, object?> { ["customer_id"] = 1 }, Security, 5, CancellationToken.None));

        handler.Requests.Any(IsStatementPost).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("main`; DROP")]
    [InlineData("system")]
    [InlineData("SYSTEM")]
    [InlineData("a b")]
    [InlineData("")]
    public async Task Call_InvalidCatalog_ThrowsBeforeExecution(string catalog)
    {
        var (invoker, handler, factory) = Create(catalog: catalog);

        var ex = await Should.ThrowAsync<InvalidOperationException>(() =>
            invoker.ExecuteWriteAsync(TestProcedureYaml.Definition(WriteYaml), new Dictionary<string, object?> { ["customer_id"] = 1 }, Security, null, CancellationToken.None));

        ex.Message.ShouldBe(ProcedureConnectionProvider.DatabricksCatalogInvalidMessage);
        factory.Opened.ShouldBe(0);
        handler.Requests.Any(IsStatementPost).ShouldBeFalse();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("main", "api.usp_X", "`main`.`api`.`usp_X`")]
    [InlineData("Lake_01", "Sales.Post_Order", "`Lake_01`.`Sales`.`Post_Order`")]
    [InlineData("main`", "api.usp_X", null)]
    [InlineData("main", "api.usp`X", null)]
    [InlineData("main", "api.usp_X.y", null)]
    [InlineData("system", "api.usp_X", null)]
    public void CallTarget_IsQuotedThreePartName_OrRefused(string catalog, string procedure, string? expected)
    {
        if (expected is null)
        {
            Should.Throw<InvalidOperationException>(() => ProcedureInvoker.BuildDatabricksCallTarget(catalog, procedure));
        }
        else
        {
            ProcedureInvoker.BuildDatabricksCallTarget(catalog, procedure).ShouldBe(expected);
        }
    }

    [Fact]
    public async Task Read_CallReturnsRows_WithinTheBudget()
    {
        var (invoker, handler, _) = Create(_ => Ok(Succeeded(StatementId, """[["1","a"],["2","b"],["3","c"]]""")));
        var definition = TestProcedureYaml.Definition(ReadYaml);

        var result = await invoker.ExecuteReadAsync(definition, new Dictionary<string, object?> { ["region"] = "EU" }, Security, rowBudget: 2, CancellationToken.None);

        StatementBody(handler).GetProperty("statement").GetString()
            .ShouldBe("CALL `main`.`api`.`usp_OpenOrders`(region => :region, actor_sid => :actor_sid)");
        result.Columns.ShouldBe(["id", "name"]);
        result.Rows.Count.ShouldBe(2);
        result.MoreRowsAvailable.ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Read_TableValuedFunctionOnDatabricks_RefusedBeforeExecution()
    {
        var (invoker, handler, factory) = Create();
        var definition = TestProcedureYaml.Definition(ReadYaml) with { Kind = Autheris.Domain.Model.ProcedureKind.TableValuedFunction };

        var ex = await Should.ThrowAsync<InvalidOperationException>(() =>
            invoker.ExecuteReadAsync(definition, new Dictionary<string, object?> { ["region"] = "EU" }, Security, 10, CancellationToken.None));

        ex.Message.ShouldBe(ProcedureConnectionProvider.DatabricksProcedureOnlyMessage);
        factory.Opened.ShouldBe(0);
        handler.Requests.Any(IsStatementPost).ShouldBeFalse();
    }

    private sealed class FacadeFactory(FakeDatabricksHandler handler, GatewayOptions options) : ISqlConnectionFactory
    {
        public int Opened { get; private set; }

        public async Task<DbConnection> CreateOpenConnectionAsync(DataSourceConnectionOptions connection, CancellationToken ct = default)
        {
            Opened++;
            var facade = new DatabricksDbConnection(Client(handler, options), connection.Databricks!, "dbx");
            await facade.OpenAsync(ct);
            return facade;
        }
    }
}

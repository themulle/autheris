namespace Autheris.Tests.Unit.Governance.Writes;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Errors;
using Autheris.Api.Middleware;
using Autheris.Api.Security;
using Autheris.Application.Governance.Writes;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.GraphQL.Types;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// #1598: REST row writes on <c>/api/v1/data</c> parse the request and hand it to the bounded row write service, the decision path of
/// the GraphQL row mutations, with the REST transport.
/// </summary>
public sealed partial class TableWritePolicyAndBoundedWriteTests
{
    private const string StampedColumn = "updated_by_sid";

    private sealed class RestHarness
    {
        public required BoundedRowWriteService Service { get; init; }
        public required FakeTableMetadataRepository Metadata { get; init; }
        public required RecordingAuditWriter Audit { get; init; }
        public required RecordingDbConnection Connection { get; init; }
        public required List<AccessRequest> PdpRequests { get; init; }
        public required IOptions<GatewayOptions> Options { get; init; }
    }

    private static async Task<RestHarness> CreateRestHarnessAsync(bool allowDml = true, bool withRowPolicy = false, string provider = "SqlServer")
    {
        var meta = BuildParamsMetadata();
        var metaRepo = new FakeTableMetadataRepository(meta);
        var policyRepo = new InMemoryTableWritePolicyRepository();
        var policy = BuildBoundedPolicy(
            requireRowFilter: withRowPolicy,
            stamped: new Dictionary<string, string> { [StampedColumn] = TableWriteServerStampKinds.CallerSid });
        await policyRepo.UpsertAsync(policy);

        var requests = new List<AccessRequest>();
        var rowPolicy = withRowPolicy ? BuildDepartmentSelectRls("FINANCE") : null;
        var pdp = new FakeAccessDecisionPoint(request =>
        {
            requests.Add(request);
            return BuildAllowedWriteDecision(policy, rowPolicy);
        });
        var audit = new RecordingAuditWriter();
        var conn = new RecordingDbConnection();
        var options = Options.Create(new GatewayOptions
        {
            WebSql = new WebSqlOptions { AllowDml = allowDml },
            DataSources = new SqlDataSourceOptions
            {
                Connections = new Dictionary<string, DataSourceConnectionOptions>(StringComparer.OrdinalIgnoreCase)
                {
                    ["analytics"] = new DataSourceConnectionOptions
                    {
                        Provider = provider,
                        ConnectionString = "Host=read.sql.example",
                        WriteConnectionString = "Host=write.sql.example"
                    }
                }
            }
        });

        var service = new BoundedRowWriteService(
            metaRepo, policyRepo, pdp, audit, options, new FakeConnectionFactory(conn), new NoOpSessionInitializer(),
            idempotencyStore: new InMemoryIdempotencyStore());
        return new RestHarness
        {
            Service = service,
            Metadata = metaRepo,
            Audit = audit,
            Connection = conn,
            PdpRequests = requests,
            Options = options
        };
    }

    private static DefaultHttpContext RestContext(
        string? body,
        string? contentType = "application/json",
        string? idempotencyKey = "rest-key-1",
        string? query = null,
        ClaimsPrincipal? user = null)
    {
        var context = new DefaultHttpContext { User = user ?? CreateUserPrincipal() };
        if (body is not null)
        {
            context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        }

        if (contentType is not null)
        {
            context.Request.ContentType = contentType;
        }

        if (idempotencyKey is not null)
        {
            context.Request.Headers[DatasetRowWriteEndpoints.IdempotencyKeyHeader] = idempotencyKey;
        }

        if (query is not null)
        {
            context.Request.QueryString = new QueryString(query);
        }

        return context;
    }

    private static Task<IResult> PostAsync(RestHarness h, HttpContext context) =>
        DatasetRowWriteEndpoints.HandleInsertAsync("analytics", "main", "report_params", context, h.Service, h.Options, CancellationToken.None);

    private static Task<IResult> PatchAsync(RestHarness h, HttpContext context, string key = "tax_rate") =>
        DatasetRowWriteEndpoints.HandleUpdateAsync("analytics", "main", "report_params", key, context, h.Service, h.Metadata, h.Options, CancellationToken.None);

    private static Task<IResult> DeleteAsync(RestHarness h, HttpContext context, string table = "report_params", string key = "tax_rate") =>
        DatasetRowWriteEndpoints.HandleDeleteAsync("analytics", "main", table, key, context, h.Service, h.Metadata, h.Options, CancellationToken.None);

    private static DatasetRowWriteResponse ShouldBeOk(IResult result) =>
        result.ShouldBeOfType<Ok<DatasetRowWriteResponse>>().Value.ShouldNotBeNull();

    private static (int Status, string Code, string Detail) ShouldBeProblem(IResult result)
    {
        var problem = result.ShouldBeOfType<ProblemHttpResult>();
        return (problem.StatusCode, (string)problem.ProblemDetails.Extensions["code"]!, problem.ProblemDetails.Detail ?? string.Empty);
    }

    private const string FinanceRow = """{"param_id":"tax_rate","department_id":"FINANCE","owner_group_sid":"S-1-5-21-GRP-FINANCE","param_value":"0.19"}""";

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_Post_RoutesThroughBoundedService_WithRestTransport_AndAuditsRest()
    {
        var h = await CreateRestHarnessAsync();

        var inserted = ShouldBeOk(await PostAsync(h, RestContext(FinanceRow)));
        inserted.Operation.ShouldBe("Insert");
        inserted.AffectedRows.ShouldBe(1);
        inserted.Replayed.ShouldBeFalse();
        inserted.IdempotencyKey.ShouldBe("rest-key-1");
        h.Connection.LastConnectionString.ShouldBe("Host=write.sql.example");
        h.Connection.ExecutedCommands[^1].Sql.ShouldStartWith("INSERT INTO");
        h.Connection.ExecutedCommands[^1].Parameters.ShouldContain(AliceSid);

        var upserted = ShouldBeOk(await PostAsync(h, RestContext(FinanceRow, idempotencyKey: "rest-key-2", query: "?upsert=true")));
        upserted.Operation.ShouldBe("Upsert");
        h.Connection.ExecutedCommands[^1].Sql.ShouldContain("MERGE INTO");

        var deleted = ShouldBeOk(await DeleteAsync(h, RestContext(body: null, contentType: null, idempotencyKey: "rest-key-3")));
        deleted.Operation.ShouldBe("DeleteByPk");
        h.Connection.ExecutedCommands[^1].Sql.ShouldStartWith("DELETE FROM ");

        h.PdpRequests.ShouldNotBeEmpty();
        h.PdpRequests.ShouldAllBe(r => r.Transport == AccessTransport.Rest);
        var allowAudits = h.Audit.Entries.Where(e => e.Decision == "ALLOW").ToList();
        allowAudits.ShouldNotBeEmpty();
        allowAudits.ShouldAllBe(e => e.DetailsJson!.Contains("\"transport\":\"REST\""));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_ServiceRejectsUnwiredTransport()
    {
        var h = await CreateRestHarnessAsync();
        var row = new Dictionary<string, object?> { ["param_id"] = "p1", ["param_value"] = "x" };

        foreach (var transport in new[] { AccessTransport.OData, AccessTransport.Mcp, AccessTransport.WebSql, AccessTransport.Internal })
        {
            var ex = await Should.ThrowAsync<BoundedRowWriteException>(() =>
                h.Service.InsertRowAsync(CreateUserPrincipal(), ParamsTable, row, "idem-" + transport, transport));
            ex.Code.ShouldBe(BoundedRowWriteErrorCodes.AccessDenied);
        }

        h.PdpRequests.ShouldBeEmpty();
        h.Connection.ExecutedCommands.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_Disabled_WhenAllowDmlIsFalse()
    {
        var h = await CreateRestHarnessAsync(allowDml: false);

        ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow))).Status.ShouldBe(StatusCodes.Status404NotFound);
        ShouldBeProblem(await PatchAsync(h, RestContext("""{"param_value":"0.2"}"""))).Status.ShouldBe(StatusCodes.Status404NotFound);
        ShouldBeProblem(await DeleteAsync(h, RestContext(null, contentType: null))).Status.ShouldBe(StatusCodes.Status404NotFound);

        h.PdpRequests.ShouldBeEmpty();
        h.Connection.ExecutedCommands.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("text/plain")]
    [InlineData("application/x-www-form-urlencoded")]
    [InlineData("multipart/form-data; boundary=x")]
    [InlineData(null)]
    public async Task RowWrite_RejectsNonJsonContentType(string? contentType)
    {
        var h = await CreateRestHarnessAsync();

        var (status, _, _) = ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow, contentType: contentType)));
        status.ShouldBe(StatusCodes.Status415UnsupportedMediaType);
        var (patchStatus, _, _) = ShouldBeProblem(await PatchAsync(h, RestContext("""{"param_value":"0.2"}""", contentType: contentType)));
        patchStatus.ShouldBe(StatusCodes.Status415UnsupportedMediaType);

        h.PdpRequests.ShouldBeEmpty();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("POST", "/api/v1/data/analytics/main/report_params")]
    [InlineData("PATCH", "/api/v1/data/analytics/main/report_params/tax_rate")]
    [InlineData("DELETE", "/api/v1/data/analytics/main/report_params/tax_rate")]
    public async Task Csrf_RowWrite_BrowserRequestWithoutPreflightHeader_IsRejected(string method, string path)
    {
        var passed = false;
        var middleware = new GatewayCorsCsrfMiddleware(
            _ =>
            {
                passed = true;
                return Task.CompletedTask;
            },
            new GatewayOptions(),
            new HostAllowList(["gateway.example.com"]),
            new ProductionHostEnvironment());
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().BuildServiceProvider() };
        context.Response.Body = new MemoryStream();
        context.Request.Method = method;
        context.Request.Path = path;
        context.Request.Scheme = "https";
        context.Request.Headers.Cookie = "autheris_session=abc";

        await middleware.InvokeAsync(context);

        passed.ShouldBeFalse();
        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_RejectsServerStampedAndUncatalogedColumns()
    {
        var h = await CreateRestHarnessAsync();

        var stamped = ShouldBeProblem(await PostAsync(h, RestContext(
            """{"param_id":"p1","param_value":"x","updated_by_sid":"S-1-5-21-SPOOF"}""", idempotencyKey: "mass-1")));
        stamped.Status.ShouldBe(StatusCodes.Status400BadRequest);
        stamped.Code.ShouldBe(BoundedRowWriteErrorCodes.ServerStampedColumnRejected);

        var unknown = ShouldBeProblem(await PostAsync(h, RestContext(
            """{"param_id":"p1","param_value":"x","computed_secret":"1"}""", idempotencyKey: "mass-2")));
        unknown.Status.ShouldBe(StatusCodes.Status400BadRequest);
        unknown.Code.ShouldBe(BoundedRowWriteErrorCodes.InvalidColumns);
        unknown.Detail.ShouldNotContain("computed_secret");

        var pkPatch = ShouldBeProblem(await PatchAsync(h, RestContext("""{"param_id":"other"}""", idempotencyKey: "mass-4")));
        pkPatch.Status.ShouldBe(StatusCodes.Status403Forbidden);

        h.Connection.ExecutedCommands.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_RejectsDuplicateAndNestedProperties()
    {
        foreach (var body in new[]
        {
            """{"param_value":"a","PARAM_VALUE":"b"}""",
            """{"param_value":{"nested":1}}""",
            """{"param_value":[1,2]}""",
            """[{"param_value":"a"}]""",
            "\"param_value\"",
            """{"param_value":1e400}""",
            """{"param_value":""",
            """{"":"x"}"""
        })
        {
            DatasetRowWriteEndpoints.TryParseRow(body, out _).ShouldBeFalse(body);
        }

        DatasetRowWriteEndpoints.TryParseRow("""{"s":"x","i":42,"f":1.5,"b":true,"n":null}""", out var row).ShouldBeTrue();
        row["s"].ShouldBe("x");
        row["i"].ShouldBe(42L);
        row["f"].ShouldBe(1.5d);
        row["b"].ShouldBe(true);
        row["n"].ShouldBeNull();

        var h = await CreateRestHarnessAsync();
        var duplicate = ShouldBeProblem(await PostAsync(h, RestContext("""{"param_id":"p1","param_value":"a","Param_Value":"b"}""")));
        duplicate.Status.ShouldBe(StatusCodes.Status400BadRequest);
        duplicate.Code.ShouldBe(BoundedRowWriteErrorCodes.ValidationError);
        h.PdpRequests.ShouldBeEmpty();
    }

    [Fact]
    public void RowWrite_DecimalLiteralBeyondDoublePrecision_KeepsItsPrecision()
    {
        DatasetRowWriteEndpoints.TryParseRow("""{"amount":12345678901234567.89,"small":0.5}""", out var row).ShouldBeTrue();

        row["amount"].ShouldBe(12345678901234567.89m);
        row["small"].ShouldBe(0.5d);
    }

    /// <summary>A number is written with the digits the caller sent, as far as a column type can hold them, and never as zero.</summary>
    [Theory]
    [InlineData("6.62607015e-34", 6.62607015e-34)]
    [InlineData("1.23456789012345e-20", 1.23456789012345e-20)]
    [InlineData("-4.9e-324", -4.9e-324)]
    [InlineData("1.5e300", 1.5e300)]
    public void RowWrite_SmallAndLargeNumbers_StayDoubles(string literal, double expected)
    {
        DatasetRowWriteEndpoints.TryParseRow($"{{\"v\":{literal}}}", out var row).ShouldBeTrue();

        row["v"].ShouldBeOfType<double>().ShouldBe(expected);
    }

    [Theory]
    [InlineData("0.1", "0.1")]
    [InlineData("0.0000000000000000000000000001", "0.0000000000000000000000000001")]
    [InlineData("1.0000000000000000000000000000000000", "1.0000000000000000000000000000")]
    [InlineData("0.12345678901234567890123456789012345", "0.1234567890123456789012345679")]
    [InlineData("0.0", "0.0")]
    [InlineData("12300e-2", "123.00")]
    public void RowWrite_DecimalsStayDecimals(string literal, string expected)
    {
        DatasetRowWriteEndpoints.TryParseRow($"{{\"v\":{literal}}}", out var row).ShouldBeTrue();

        row["v"].ShouldBeOfType<decimal>().ShouldBe(decimal.Parse(expected, System.Globalization.CultureInfo.InvariantCulture));
    }

    [Theory]
    [InlineData("1e-400")]
    [InlineData("1e400")]
    [InlineData("1e-99999999999999999999")]
    public void RowWrite_ANumberNoTypeCanHold_IsRefused(string literal) =>
        DatasetRowWriteEndpoints.TryParseRow($"{{\"v\":{literal}}}", out _).ShouldBeFalse();

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("""{"param_id":9223372036854775808}""")]
    [InlineData("""{"param_id":-9223372036854775809}""")]
    [InlineData("""{"param_id":12345678901234567890123}""")]
    public async Task RowWrite_RejectsIntegerOutsideInt64_InsteadOfRoundingToDouble(string body)
    {
        // A rounded double could address or write a different key than the caller sent; the GraphQL Long scalar refuses it too.
        DatasetRowWriteEndpoints.TryParseRow(body, out _).ShouldBeFalse();
        DatasetRowWriteEndpoints.TryParseRow("""{"a":9223372036854775807,"b":-9223372036854775808,"c":1.0,"d":1e3}""", out var row).ShouldBeTrue();
        row["a"].ShouldBe(long.MaxValue);
        row["b"].ShouldBe(long.MinValue);
        row["c"].ShouldBe(1.0d);
        row["d"].ShouldBe(1000d);

        var h = await CreateRestHarnessAsync();
        var refused = ShouldBeProblem(await PostAsync(h, RestContext(body)));
        refused.Status.ShouldBe(StatusCodes.Status400BadRequest);
        refused.Code.ShouldBe(BoundedRowWriteErrorCodes.ValidationError);
        h.PdpRequests.ShouldBeEmpty();
        h.Connection.ExecutedCommands.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_Patch_KeyAndRowPolicyBindTheWhere()
    {
        var h = await CreateRestHarnessAsync(withRowPolicy: true);

        var updated = ShouldBeOk(await PatchAsync(h, RestContext("""{"param_value":"0.20"}"""), key: "foreign_key"));
        updated.Operation.ShouldBe("UpdateByPk");
        var command = h.Connection.ExecutedCommands.ShouldHaveSingleItem();
        command.Sql.ShouldStartWith("UPDATE ");
        var where = command.Sql[command.Sql.IndexOf("WHERE", StringComparison.Ordinal)..];
        where.ShouldContain("param_id");
        where.ShouldContain("department_id");
        command.Parameters.ShouldContain("foreign_key");

        // A row outside the caller's row policy cannot be inserted either: the pre-execution check refuses before the database.
        var outside = ShouldBeProblem(await PostAsync(h, RestContext(
            """{"param_id":"p9","department_id":"HR","owner_group_sid":"S-1-5-21-GRP-FINANCE","param_value":"x"}""", idempotencyKey: "rls-2")));
        outside.Code.ShouldBe(BoundedRowWriteErrorCodes.RowCheckViolation);
        h.Connection.ExecutedCommands.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_IdempotencyKeyRequired_AndConflictIs409()
    {
        var h = await CreateRestHarnessAsync();

        var missing = ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow, idempotencyKey: null)));
        missing.Status.ShouldBe(StatusCodes.Status400BadRequest);
        missing.Code.ShouldBe(BoundedRowWriteErrorCodes.IdempotencyKeyRequired);

        var twice = RestContext(FinanceRow, idempotencyKey: null);
        twice.Request.Headers[DatasetRowWriteEndpoints.IdempotencyKeyHeader] = new Microsoft.Extensions.Primitives.StringValues(["a", "b"]);
        ShouldBeProblem(await PostAsync(h, twice)).Code.ShouldBe(BoundedRowWriteErrorCodes.ValidationError);

        ShouldBeOk(await PostAsync(h, RestContext(FinanceRow, idempotencyKey: "same"))).Replayed.ShouldBeFalse();
        ShouldBeOk(await PostAsync(h, RestContext(FinanceRow, idempotencyKey: "same"))).Replayed.ShouldBeTrue();
        h.Connection.ExecutedCommands.Count.ShouldBe(1);

        var conflict = ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow.Replace("0.19", "0.99", StringComparison.Ordinal), idempotencyKey: "same")));
        conflict.Status.ShouldBe(StatusCodes.Status409Conflict);
        conflict.Code.ShouldBe(BoundedRowWriteErrorCodes.IdempotencyConflict);
        h.Connection.ExecutedCommands.Count.ShouldBe(1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_ReadOnlyToken_IsRejected()
    {
        var h = await CreateRestHarnessAsync();

        var readOnly = ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow, user: CreateUserPrincipal(readOnly: true))));
        readOnly.Status.ShouldBe(StatusCodes.Status403Forbidden);
        readOnly.Code.ShouldBe(BoundedRowWriteErrorCodes.ReadOnlyToken);
        h.Connection.ExecutedCommands.ShouldBeEmpty();

        // As for DML in client SQL, a token that does not carry the write scope is read-only.
        foreach (var scope in new[] { null, "Sql.Read" })
        {
            var withoutScope = ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow, user: CreateUserPrincipal(scope: scope))));
            withoutScope.Status.ShouldBe(StatusCodes.Status403Forbidden);
            withoutScope.Code.ShouldBe(BoundedRowWriteErrorCodes.ReadOnlyToken);
        }

        h.Connection.ExecutedCommands.ShouldBeEmpty();

        // The read-only token middleware only lets read-only tokens POST to the stream/bulk reads, never to the row routes.
        ReadOnlyTokenMiddleware.IsDataBulkStreamPath("/api/v1/data/analytics/main/report_params").ShouldBeFalse();
        ReadOnlyTokenMiddleware.IsDataBulkStreamPath("/api/v1/data/analytics/main/report_params/tax_rate").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RowWrite_ErrorBodies_UseFixedTexts()
    {
        var codes = typeof(BoundedRowWriteErrorCodes).GetFields()
            .Where(f => f.IsLiteral)
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();
        codes.Count.ShouldBeGreaterThan(15);

        foreach (var code in codes)
        {
            ApiErrorCodes.IsGoverned(code).ShouldBeTrue(code);
            var context = new DefaultHttpContext();
            var (status, emitted, detail) = ShouldBeProblem(DatasetRowWriteEndpoints.MapFailure(
                context, new BoundedRowWriteException(code, $"leak: column 'secret_col' of table 'hr.salaries' {code}")));
            emitted.ShouldBe(code);
            detail.ShouldNotContain("secret_col");
            detail.ShouldNotContain("hr.salaries");
            status.ShouldBeGreaterThanOrEqualTo(400);
            if (code == BoundedRowWriteErrorCodes.WriteBudgetExhausted)
            {
                status.ShouldBe(StatusCodes.Status429TooManyRequests);
                context.Response.Headers.RetryAfter.ToString().ShouldBe("60");
            }
        }

        var unknown = ShouldBeProblem(DatasetRowWriteEndpoints.MapFailure(new DefaultHttpContext(), new BoundedRowWriteException("SOMETHING_NEW", "secret_col")));
        unknown.Status.ShouldBe(StatusCodes.Status403Forbidden);
        unknown.Code.ShouldBe(BoundedRowWriteErrorCodes.AccessDenied);
        unknown.Detail.ShouldNotContain("secret_col");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_CompositeOrUnknownKey_DefersToService()
    {
        var intKeyTable = new TableIdentifier("analytics", "main", "counters");
        var intKey = BuildParamsMetadata() with
        {
            Identifier = intKeyTable,
            PrimaryKeyColumns = ["counter_id"],
            Columns = [new TableColumn { ColumnName = "counter_id", DataType = "bigint" }, new TableColumn { ColumnName = "value", DataType = "int" }]
        };
        var intRepo = new FakeTableMetadataRepository(intKey);
        (await DatasetRowWriteEndpoints.ResolvePathKeyAsync(intRepo, intKeyTable, "42", CancellationToken.None))["counter_id"].ShouldBe(42L);
        (await DatasetRowWriteEndpoints.ResolvePathKeyAsync(intRepo, intKeyTable, "4x2", CancellationToken.None)).ShouldBeEmpty();
        (await DatasetRowWriteEndpoints.ResolvePathKeyAsync(intRepo, ParamsTable, "42", CancellationToken.None)).ShouldBeEmpty();

        var composite = new FakeTableMetadataRepository(BuildParamsMetadata() with { PrimaryKeyColumns = ["param_id", "department_id"] });
        (await DatasetRowWriteEndpoints.ResolvePathKeyAsync(composite, ParamsTable, "tax_rate", CancellationToken.None)).ShouldBeEmpty();

        var text = new FakeTableMetadataRepository(BuildParamsMetadata());
        (await DatasetRowWriteEndpoints.ResolvePathKeyAsync(text, ParamsTable, "tax_rate", CancellationToken.None))["param_id"].ShouldBe("tax_rate");

        // The service answers an unknown table with its own code; the route adds nothing in front of it.
        var h = await CreateRestHarnessAsync();
        var unknown = ShouldBeProblem(await DeleteAsync(h, RestContext(null, contentType: null), table: "no_such_table"));
        unknown.Status.ShouldBe(StatusCodes.Status404NotFound);
        unknown.Code.ShouldBe(BoundedRowWriteErrorCodes.TargetNotFound);
        h.PdpRequests.ShouldBeEmpty();
    }

    private sealed class ProductionHostEnvironment : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "Autheris.Tests";
        public string ContentRootPath { get; set; } = Path.GetTempPath();
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } =
            new Microsoft.Extensions.FileProviders.NullFileProvider();
    }

    // ---- #1801: a Databricks source has no transaction, so no row write is admitted on it ----

    [Fact]
    [Trait("Category", "Security")]
    public async Task BoundedRowWrite_OnDatabricks_IsRefusedBeforeAnyConnection_AndAuditedAsPolicyDenial()
    {
        var h = await CreateRestHarnessAsync(provider: "Databricks");
        var alice = CreateUserPrincipal();
        var key = new Dictionary<string, object?> { ["param_id"] = "tax_rate" };
        var row = new Dictionary<string, object?> { ["param_id"] = "tax_rate", ["department_id"] = "FINANCE", ["param_value"] = "0.19" };
        var writes = new Func<Task<BoundedRowWriteResult>>[]
        {
            () => h.Service.InsertRowAsync(alice, ParamsTable, row, "dbx-insert", AccessTransport.Rest),
            () => h.Service.UpsertRowAsync(alice, ParamsTable, row, "dbx-upsert"),
            () => h.Service.UpdateRowByPkAsync(alice, ParamsTable, key, new Dictionary<string, object?> { ["param_value"] = "0.2" }, "dbx-update"),
            () => h.Service.DeleteRowByPkAsync(alice, ParamsTable, key, "dbx-delete", AccessTransport.Rest)
        };

        foreach (var write in writes)
        {
            var ex = await Should.ThrowAsync<BoundedRowWriteException>(write);
            ex.Code.ShouldBe(BoundedRowWriteErrorCodes.DmlNotSupportedForSource);
        }

        h.Connection.LastConnectionString.ShouldBeEmpty();   // no connection was opened
        h.Connection.ExecutedCommands.ShouldBeEmpty();
        h.Audit.Entries.Count.ShouldBe(writes.Length);
        h.Audit.Entries.ShouldAllBe(e =>
            e.EventType == AuditEventTypes.WebSqlDmlRejected &&
            e.Decision == "DENY" &&
            e.DetailsJson!.Contains("\"reason\":\"" + BoundedRowWriteErrorCodes.DmlNotSupportedForSource + "\""));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowWrite_Rest_OnDatabricks_Returns403WithTheSameCodeAsWebSql()
    {
        var h = await CreateRestHarnessAsync(provider: "Databricks");

        var (status, code, detail) = ShouldBeProblem(await PostAsync(h, RestContext(FinanceRow)));

        status.ShouldBe(StatusCodes.Status403Forbidden);
        code.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        detail.ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.DmlNotSupportedForSource));
        h.Connection.ExecutedCommands.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task GraphQlRowMutation_OnDatabricks_CarriesTheSameCodeAsWebSql()
    {
        var h = await CreateRestHarnessAsync(provider: "Databricks");
        var context = new DefaultHttpContext { User = CreateUserPrincipal() };

        var ex = await Should.ThrowAsync<HotChocolate.GraphQLException>(() => new Mutation().UpsertDatasetRowAsync(
            ParamsTable.ToString(),
            [new RowFieldInput("param_id", StringValue: "tax_rate"), new RowFieldInput("param_value", StringValue: "0.19")],
            "gql-dbx",
            h.Service,
            new FakeHttpContextAccessor { HttpContext = context }));

        ex.Errors[0].Code.ShouldBe(GovernedSqlErrorCodes.DmlNotSupportedForSource);
        ex.Errors[0].Message.ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.DmlNotSupportedForSource));
        h.Connection.ExecutedCommands.ShouldBeEmpty();
    }
}

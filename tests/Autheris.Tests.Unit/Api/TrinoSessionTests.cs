namespace Autheris.Tests.Unit.Api;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.DataSources;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>The session of a Trino client: what the request headers mean and what the response headers announce.</summary>
public sealed class TrinoSessionTests
{
    private static async Task<Reply> SendAsync(string sql, Func<GovernedSqlQueryRequest, StatementExecutionStatus>? run = null, params (string Name, string Value)[] headers)
    {
        var manager = new RecordingStatementManager(run ?? (static _ => new StatementExecutionStatus("s", "FINISHED", ["c"], [[1]], 1)));
        var ingress = new IngressTransportContext();
        ingress.Set(DataSourceTransportFlags.Trino);
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection().AddLogging().AddSingleton<IWebSqlStatementManager>(manager).AddSingleton<IIngressTransportContext>(ingress).BuildServiceProvider(),
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-ADA"), new Claim(ClaimTypes.Name, "Ada")], "TestAuth"))
        };
        context.Request.Headers["X-Trino-User"] = "someone-else";
        foreach (var group in headers.GroupBy(static h => h.Name))
        {
            context.Request.Headers[group.Key] = group.Select(static h => h.Value).ToArray();
        }

        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(sql));
        context.Response.Body = new MemoryStream();
        await TrinoProtocolEndpoints.HandleTrinoSubmit(context, null!, Options.Create(new GatewayOptions()), NullLoggerFactory.Instance);

        context.Response.Body.Position = 0;
        return new Reply((await JsonDocument.ParseAsync(context.Response.Body)).RootElement, context.Response.Headers, manager.Last);
    }

    private static string? ErrorName(Reply reply) => reply.Body.TryGetProperty("error", out var error) ? error.GetProperty("errorName").GetString() : null;

    private static (string, string) Prepared(string name, string sql) => ("X-Trino-Prepared-Statement", WebUtility.UrlEncode(name) + "=" + WebUtility.UrlEncode(sql));

    [Fact]
    public async Task Prepare_AnnouncesTheStatement_WithoutRunningIt()
    {
        var reply = await SendAsync("PREPARE statement1 FROM SELECT 'a+b, ü' FROM orders WHERE id = ?");

        reply.Submitted.ShouldBeNull();
        reply.Body.GetProperty("updateType").GetString().ShouldBe("PREPARE");
        reply.Body.GetProperty("columns").GetArrayLength().ShouldBe(0);
        reply.Body.TryGetProperty("data", out _).ShouldBeFalse();
        reply.Headers["X-Trino-Added-Prepare"].ToString().ShouldBe("statement1=SELECT+%27a%2Bb%2C+%C3%BC%27+FROM+orders+WHERE+id+%3D+%3F");
    }

    [Fact]
    public async Task Execute_RunsThePreparedStatementOfTheRequest_WithBoundValuesAndSessionDefaults()
    {
        var reply = await SendAsync(
            "EXECUTE statement2 USING 'x'",
            null,
            Prepared("statement1", "SELECT 1"), Prepared("statement2", "SELECT id FROM orders WHERE name = ?"),
            ("X-Trino-Catalog", "sales"), ("X-Trino-Schema", "dbo"), ("X-Trino-Source", "superset\t" + new string('x', 500)));

        var request = reply.Submitted.ShouldNotBeNull();
        request.Sql.ShouldBe("SELECT id FROM \"dbo\".orders WHERE name = @trino_1");
        request.Parameters!["trino_1"].ShouldBe("x");
        request.DataSourceName.ShouldBe("sales");
        request.Transport.ShouldBe(SqlTransports.Trino);
        request.TrinoSession!.Source!.Length.ShouldBe(TrinoSession.MaxSourceLength);
        request.TrinoSession.Source.ShouldStartWith("supersetx");
        request.TrinoSession.User.ShouldBe("Ada");
    }

    [Theory]
    [InlineData("noseparator")]
    [InlineData("=SELECT+1")]
    [InlineData("a=")]
    [InlineData("a=SELECT%2")]
    [InlineData("a=SELECT%ZZ")]
    [InlineData("a=%C3%28")]
    [InlineData("a=SELECT%00")]
    [InlineData("a=SELECT 1")]
    [InlineData("a=SELECT+1,a=SELECT+2")]
    [Trait("Category", "Security")]
    public async Task MalformedPreparedStatementHeader_RefusesTheRequest(string header)
    {
        var reply = await SendAsync("EXECUTE a", null, ("X-Trino-Prepared-Statement", header));

        ErrorName(reply).ShouldBe("INVALID_ARGUMENTS");
        reply.Submitted.ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PreparedStatements_AreLimitedInNumberAndSize()
    {
        var many = Enumerable.Range(0, TrinoSessionHeaders.MaxPreparedStatements).Select(i => Prepared("p" + i, "SELECT 1")).ToArray();
        ErrorName(await SendAsync("EXECUTE p0", null, many)).ShouldBeNull();
        ErrorName(await SendAsync("EXECUTE p0", null, [.. many, Prepared("extra", "SELECT 1")])).ShouldBe("INVALID_ARGUMENTS");
        ErrorName(await SendAsync("PREPARE extra FROM SELECT 1", null, many)).ShouldBe("INVALID_ARGUMENTS");
        ErrorName(await SendAsync("PREPARE p1 FROM SELECT 2", null, many)).ShouldBeNull();

        var big = "SELECT '" + new string('x', TrinoSessionHeaders.MaxPreparedStatementsLength) + "' FROM t";
        ErrorName(await SendAsync("EXECUTE big", null, Prepared("big", big))).ShouldBe("INVALID_ARGUMENTS");
        var refused = await SendAsync("PREPARE big FROM " + big);
        ErrorName(refused).ShouldBe("INVALID_ARGUMENTS");
        refused.Headers.ContainsKey("X-Trino-Added-Prepare").ShouldBeFalse();
        ErrorName(await SendAsync("EXECUTE IMMEDIATE '" + big.Replace("'", "''", StringComparison.Ordinal) + "'")).ShouldBeNull();
    }

    [Theory]
    [InlineData("EXECUTE IMMEDIATE 'DELETE FROM sales.dbo.orders WHERE id = ?' USING 1")]
    [InlineData("EXECUTE w USING 1")]
    [InlineData("PREPARE w2 FROM UPDATE sales.dbo.orders SET id = 1")]
    [InlineData("DESCRIBE OUTPUT w")]
    [Trait("Category", "Security")]
    public async Task WriteStatement_IsRefusedInEveryForm(string sql)
    {
        var reply = await SendAsync(sql, null, Prepared("w", "DELETE FROM sales.dbo.orders WHERE id = ?"));

        ErrorName(reply).ShouldBe("PERMISSION_DENIED");
        reply.Submitted.ShouldBeNull();
        reply.Headers.ContainsKey("X-Trino-Added-Prepare").ShouldBeFalse();
    }

    [Fact]
    public async Task Deallocate_AnnouncesTheRemoval()
    {
        var reply = await SendAsync("DEALLOCATE PREPARE statement1", null, Prepared("statement1", "SELECT 1"));

        reply.Headers["X-Trino-Deallocated-Prepare"].ToString().ShouldBe("statement1");
        reply.Body.GetProperty("updateType").GetString().ShouldBe("DEALLOCATE");
    }

    [Fact]
    public async Task DescribeInput_ListsThePositions()
    {
        var reply = await SendAsync("DESCRIBE INPUT p", null, Prepared("p", "SELECT 1 FROM t WHERE a = ? AND b = ?"));

        reply.Body.GetProperty("columns")[0].GetProperty("type").GetString().ShouldBe("bigint");
        reply.Body.GetProperty("data").GetRawText().ShouldBe("[[0,\"unknown\"],[1,\"unknown\"]]");
    }

    [Fact]
    public async Task Use_ChangesTheSessionOnlyAfterTheSchemaWasFound()
    {
        var found = await SendAsync("USE hr.dbo", static _ => new StatementExecutionStatus("s", "FINISHED", [], [], 1));
        found.Submitted!.Sql.ShouldBe("USE hr.dbo");
        found.Headers["X-Trino-Set-Catalog"].ToString().ShouldBe("hr");
        found.Headers["X-Trino-Set-Schema"].ToString().ShouldBe("dbo");
        found.Body.GetProperty("updateType").GetString().ShouldBe("USE");

        var missing = await SendAsync("USE hr.none", static _ => new StatementExecutionStatus(
            "s", "FAILED", null, null, 1, SqlFailureClassifier.Classify(TrinoStatementException.SchemaNotFound("hr.none"))));
        ErrorName(missing).ShouldBe("SCHEMA_NOT_FOUND");
        missing.Body.GetProperty("error").GetProperty("errorCode").GetInt32().ShouldBe(45);
        missing.Headers.ContainsKey("X-Trino-Set-Schema").ShouldBeFalse();

        ErrorName(await SendAsync("USE hr.\"a\nb\"")).ShouldBe("NOT_SUPPORTED");
    }

    [Fact]
    public async Task DescribeOutput_AsksForOneRow()
    {
        var reply = await SendAsync("DESCRIBE OUTPUT p", null, Prepared("p", "SELECT id FROM sales.dbo.orders WHERE id = ?"));

        reply.Submitted!.TrinoSession!.DescribeOutput.ShouldBeTrue();
        reply.Submitted.RowLimit.ShouldBe(new SqlRowLimit(1, 1));
        reply.Submitted.Sql.ShouldBe("SELECT id FROM sales.dbo.orders WHERE id = NULL");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DescribeOutput_IsAnotherStepUpOperationThanTheStatement()
    {
        var prepared = Prepared("p", "SELECT id FROM sales.dbo.orders");
        var execute = (await SendAsync("EXECUTE p", null, prepared)).Submitted.ShouldNotBeNull();
        var describe = (await SendAsync("DESCRIBE OUTPUT p", null, prepared)).Submitted.ShouldNotBeNull();

        describe.Sql.ShouldBe(execute.Sql);
        describe.StepUpPayload().ShouldNotBe(execute.StepUpPayload());
    }

    private sealed record Reply(JsonElement Body, IHeaderDictionary Headers, GovernedSqlQueryRequest? Submitted);

    private sealed class RecordingStatementManager(Func<GovernedSqlQueryRequest, StatementExecutionStatus> run) : IWebSqlStatementManager
    {
        public GovernedSqlQueryRequest? Last { get; private set; }

        public Task<StatementExecutionStatus> SubmitOrWaitAsync(
            GovernedSqlQueryRequest request, ClaimsPrincipal user, Sid owner, TimeSpan waitTimeout, DataSourceTransportFlags ingress = DataSourceTransportFlags.None, CancellationToken ct = default)
        {
            Last = request;
            return Task.FromResult(run(request));
        }

        public Task<StatementExecutionStatus> GetStatusOrWaitAsync(
            string statementId, ClaimsPrincipal user, Sid owner, TimeSpan waitTimeout, DataSourceTransportFlags ingress = DataSourceTransportFlags.None, CancellationToken ct = default) =>
            throw new NotSupportedException();

        public Task<bool> CancelStatementAsync(string statementId, ClaimsPrincipal user, Sid owner, CancellationToken ct = default) => Task.FromResult(true);
    }
}

namespace Autheris.Tests.Unit.Sql;

using System.IO;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql;
using Autheris.Domain.Options;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

/// <summary>#1839: a single huge cell on the streaming WebSQL JSON path fails like the buffered path, without being read whole.</summary>
public sealed class WebSqlStreamingCellLimitTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlEndpoint_CellOverThePerValueLimit_AnswersLimitExceeded_WithoutReadingTheValueWhole()
    {
        var context = new DefaultHttpContext();
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"sql\":\"SELECT payload FROM sales.dbo.orders\"}"));
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-1839"), new Claim("tenant_id", "tenant_a")], "TestAuth"));

        long overLimitChars = ResultByteBudget.DefaultBufferedResultMaxBytes / 2 + 1;
        var reader = new ResultByteBudgetBoundedValueTests.SequentialCellReader(new ResultByteBudgetBoundedValueTests.VirtualText(overLimitChars));
        var sqlService = new StubGovernedSqlExecutionService { OnStream = (_, _, writer, ct) => writer(reader, ct) };
        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 1000 } };

        await WebSqlEndpoints.HandleWebSqlRequest(context, sqlService, Options.Create(options), NullLoggerFactory.Instance);

        reader.CharsHandedOut.ShouldBeLessThanOrEqualTo(overLimitChars);
        context.Response.StatusCode.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        string body = await new StreamReader(context.Response.Body).ReadToEndAsync();
        using var json = JsonDocument.Parse(body);
        body.ShouldContain(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded);
        body.ShouldNotContain("\"rows\"");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSqlEndpoint_StreamedValuesOverTheGlobalInFlightBudget_AnswerLimitExceeded_AndReturnTheReservation()
    {
        // #2011: values held before the first flush count in the process-wide in-flight byte budget.
        var budget = new Autheris.Application.Runtime.Budgets.GlobalInFlightByteBudget(1024 * 1024);
        var context = new DefaultHttpContext
        {
            RequestServices = new ServiceCollection()
                .AddSingleton(budget)
                .BuildServiceProvider()
        };
        context.Request.ContentType = "application/json";
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes("{\"sql\":\"SELECT payload FROM sales.dbo.orders\"}"));
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, "S-1-5-21-2011"), new Claim("tenant_id", "tenant_a")], "TestAuth"));

        var table = new System.Data.DataTable();
        table.Columns.Add("payload", typeof(string));
        var value = new string('p', 64 * 1024);
        for (int i = 0; i < 16; i++)
        {
            table.Rows.Add(value);
        }

        var sqlService = new StubGovernedSqlExecutionService { OnStream = (_, _, writer, ct) => writer(table.CreateDataReader(), ct) };
        var options = new GatewayOptions { WebSql = new WebSqlOptions { Enabled = true, DefaultMaxRows = 100, MaxAllowedRows = 1000 } };

        await WebSqlEndpoints.HandleWebSqlRequest(context, sqlService, Options.Create(options), NullLoggerFactory.Instance);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status422UnprocessableEntity);
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        string body = await new StreamReader(context.Response.Body).ReadToEndAsync();
        body.ShouldContain(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.LimitExceeded);
        budget.CurrentBytes.ShouldBe(0);
    }
}

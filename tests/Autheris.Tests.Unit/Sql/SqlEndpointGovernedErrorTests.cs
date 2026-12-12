namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql.Endpoints.Interfaces;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>
/// #1650: a governed SQL error on a named SQL endpoint answers with the mapped code and the fixed message of that code, as WebSQL does,
/// instead of the generic 500; cost figures and the retry delay come along, the operator statement's position and names do not.
/// </summary>
public sealed class SqlEndpointGovernedErrorTests
{
    private const string Leak = "finance.payroll secret_column";

    private sealed class ThrowingExecution(Exception error) : ISqlEndpointExecutionService
    {
        public Task<GovernedSqlResult> ExecuteEndpointAsync(
            string endpointName,
            IReadOnlyDictionary<string, object?>? rawInputs,
            ClaimsPrincipal user,
            TenantId tenantId,
            SqlEndpointInvocation invocation,
            CancellationToken ct = default) => Task.FromException<GovernedSqlResult>(error);
    }

    private static DefaultHttpContext NewContext(string method)
    {
        var context = new DefaultHttpContext { TraceIdentifier = "t" };
        context.Request.Method = method;
        context.Request.Path = "/api/v1/queries/customers";
        context.Response.Body = new MemoryStream();
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-SQL-USER"), new Claim("tenant_id", "tenant-1")], "Test"));
        return context;
    }

    private static async Task<(DefaultHttpContext Context, string Raw, JsonElement Body)> RunAsync(Exception error, bool post = false)
    {
        var context = NewContext(post ? "POST" : "GET");
        var execution = new ThrowingExecution(error);
        var options = Options.Create(new GatewayOptions());
        if (post)
        {
            await SqlEndpointRoutes.HandlePostEndpoint("customers", context, execution, options, NullLoggerFactory.Instance);
        }
        else
        {
            await SqlEndpointRoutes.HandleGetEndpoint("customers", context, execution, options, NullLoggerFactory.Instance);
        }

        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context, raw, JsonDocument.Parse(raw).RootElement.Clone());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CostRejection_AnswersCostCode_WithFigures(bool post)
    {
        var (context, _, body) = await RunAsync(new InvalidOperationException(Leak, new SqlCostExceededException(3051, 2000)), post);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.QueryCostExceeded);
        body.GetProperty("estimatedCost").GetInt32().ShouldBe(3051);
        body.GetProperty("maxAllowedCost").GetInt32().ShouldBe(2000);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task QuotaExhaustion_Answers429_WithRetryAfter(bool post)
    {
        var (context, _, body) = await RunAsync(new SqlQuotaExhaustedException(17), post);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status429TooManyRequests);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("17");
        body.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.RateLimitExceeded);
        body.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(17);
    }

    [Fact]
    public async Task QuotaUnavailable_Answers503_WithRetryAfter()
    {
        var (context, _, body) = await RunAsync(new SqlQuotaUnavailableException());

        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
        body.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.ServiceUnavailable);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GovernedError_AnswersMappedCode_WithoutExceptionText(bool post)
    {
        var (context, raw, body) = await RunAsync(new InvalidOperationException(Leak, new SqlPagingUnsupportedException()), post);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.PagingUnsupported);
        body.GetProperty("detail").GetString().ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.PagingUnsupported));
        raw.ShouldNotContain("finance.payroll");
        raw.ShouldNotContain("secret_column");
        raw.ShouldNotContain(nameof(InvalidOperationException));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task OperatorSqlPosition_IsNotEchoed()
    {
        var (context, raw, body) = await RunAsync(new TrinoSqlEngine.SqlSyntaxErrorException(3, 7, "line 3:6: mismatched input 'secret_column'"));

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.SyntaxError);
        body.TryGetProperty("line", out _).ShouldBeFalse();
        body.TryGetProperty("column", out _).ShouldBeFalse();
        raw.ShouldNotContain("secret_column");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OperatorSqlUnknownColumn_DoesNotEchoNameOrHint(bool post)
    {
        var (context, raw, body) = await RunAsync(
            new SqlUnknownColumnException("secret_column", 2, 9, TrinoSqlEngine.TargetSqlDialect.PostgreSql), post);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        body.GetProperty("code").GetString().ShouldBe(GovernedSqlErrorCodes.UnknownColumn);
        body.TryGetProperty("hint", out _).ShouldBeFalse();
        body.TryGetProperty("line", out _).ShouldBeFalse();
        raw.ShouldNotContain("secret_column");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task UnmappedFailure_StaysGeneric500()
    {
        var (context, raw, body) = await RunAsync(new InvalidOperationException(Leak));

        context.Response.StatusCode.ShouldBe(StatusCodes.Status500InternalServerError);
        body.GetProperty("code").GetString().ShouldBe("INTERNAL_ERROR");
        raw.ShouldNotContain("finance.payroll");
    }

    [Theory]
    [InlineData("[1,2]")]
    [InlineData("{\"a\":")]
    [InlineData("not json")]
    public async Task MalformedJsonBody_Answers400InvalidJson_LoggedBelowError(string payload)
    {
        var context = NewContext("POST");
        var bytes = System.Text.Encoding.UTF8.GetBytes(payload);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        context.Request.ContentType = "application/json";
        var logs = new LevelCapturingLoggerFactory();
        var execution = new ThrowingExecution(new InvalidOperationException("must not run"));

        await SqlEndpointRoutes.HandlePostEndpoint("customers", context, execution, Options.Create(new GatewayOptions()), logs);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status400BadRequest);
        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        var body = JsonDocument.Parse(raw).RootElement;
        body.GetProperty("code").GetString().ShouldBe("INVALID_JSON");
        raw.ShouldNotContain(payload);
        logs.Levels.ShouldNotBeEmpty();
        logs.Levels.ShouldAllBe(level => level < Microsoft.Extensions.Logging.LogLevel.Error);
    }

    private sealed class LevelCapturingLoggerFactory : Microsoft.Extensions.Logging.ILoggerFactory, Microsoft.Extensions.Logging.ILogger
    {
        public List<Microsoft.Extensions.Logging.LogLevel> Levels { get; } = [];
        public void AddProvider(Microsoft.Extensions.Logging.ILoggerProvider provider) { }
        public Microsoft.Extensions.Logging.ILogger CreateLogger(string categoryName) => this;
        public void Dispose() { }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Levels.Add(logLevel);
    }
}

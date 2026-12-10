namespace Autheris.Tests.Unit.Api;

using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Http;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>The failed WebSQL async statement answers with the stable governed code and hint of POST /api/v1/sql, never a collapsed category.</summary>
public sealed class WebSqlStatementErrorTests
{
    private static async Task<JsonElement> ErrorOfAsync(SqlFailure failure)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var status = new StatementExecutionStatus("stmt-async", "FAILED", ["id"], [[1]], 5, Failure: failure);

        await WebSqlEndpoints.WriteWebSqlStatementResponseAsync(context, status, CancellationToken.None);

        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        doc.RootElement.TryGetProperty("data", out _).ShouldBeFalse();
        return doc.RootElement.GetProperty("error").Clone();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StatementError_GovernedCode_KeepsCodeAndHint()
    {
        var filter = await ErrorOfAsync(SqlFailureClassifier.Classify(new RequiredFilterColumnMissingException()));
        filter.GetProperty("errorName").GetString().ShouldBe(GovernedSqlErrorCodes.RequiredFilterColumnMissing);
        filter.GetProperty("errorType").GetString().ShouldBe("USER_ERROR");
        filter.GetProperty("message").GetString().ShouldBe(GovernedSqlErrorCodes.FixedMessage(GovernedSqlErrorCodes.RequiredFilterColumnMissing));

        var function = await ErrorOfAsync(SqlFailureClassifier.Classify(new TrinoSqlEngine.Ast.Security.FunctionNotPermittedException("pg_sleep", 1, 8)));
        function.GetProperty("errorName").GetString().ShouldBe(GovernedSqlErrorCodes.FunctionNotPermitted);
        function.GetProperty("hint").GetString().ShouldBe("The function 'pg_sleep' is not permitted for this data source. Remove it or use a permitted function; SHOW FUNCTIONS FROM <source> lists them.");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StatementError_StepUp_ReturnsTicketWithoutData()
    {
        var error = await ErrorOfAsync(SqlFailureClassifier.Classify(
            new HitLStepUpRequiredException("tkt-0002abcd", new TableIdentifier("pg", "hr", "salaries"))));

        error.GetProperty("errorName").GetString().ShouldBe(HitLStepUpRequiredException.Code);
        error.GetProperty("ticketId").GetString().ShouldBe("tkt-0002abcd");
        error.GetProperty("message").GetString().ShouldBe(HitLStepUpRequiredException.FixedMessage);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StatementError_WrappedStepUp_StillReturnsTicketWithoutData()
    {
        var error = await ErrorOfAsync(SqlFailureClassifier.Classify(new System.InvalidOperationException(
            "wrapped engine text", new HitLStepUpRequiredException("tkt-0006abcd", new TableIdentifier("pg", "hr", "salaries")))));

        error.GetProperty("errorName").GetString().ShouldBe(HitLStepUpRequiredException.Code);
        error.GetProperty("ticketId").GetString().ShouldBe("tkt-0006abcd");
        error.GetProperty("message").GetString().ShouldBe(HitLStepUpRequiredException.FixedMessage);
        error.GetRawText().ShouldNotContain("wrapped engine text");
        error.GetRawText().ShouldNotContain("salaries");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StatementError_Internal_StaysGenericWithoutHint()
    {
        var error = await ErrorOfAsync(new SqlFailure(SqlFailureKind.Internal, "driver text must not leak", "SQL_PROVIDER_ERROR", Hint: "internal hint"));

        error.GetProperty("errorName").GetString().ShouldBe("INTERNAL_ERROR");
        error.GetProperty("message").GetString().ShouldBe(SqlFailureClassifier.GenericServerErrorMessage);
        error.TryGetProperty("hint", out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task StatementStatus_ProductLoadFailed_CarriesProductCodeNotInternal()
    {
        var failure = SqlFailureClassifier.Classify(new Autheris.Application.Products.ProductLoadException(
            Autheris.Application.Products.ProductErrorCodes.LoadFailed, new System.Security.SecurityException("secret-definer-table")));

        var error = await ErrorOfAsync(failure);

        error.GetProperty("errorName").GetString().ShouldBe("PRODUCT_LOAD_FAILED");
        error.GetProperty("errorType").GetString().ShouldBe("EXTERNAL");
        error.GetRawText().ShouldNotContain("secret-definer-table");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task SyncUnavailable_Answers503WithFixedRetryAfterHeaderAndExtension()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var failure = new SqlFailure(SqlFailureKind.Unavailable, "fixed text", "PRODUCT_STALE");

        await WebSqlEndpoints.WriteUnavailableAsync(context, failure, CancellationToken.None);

        context.Response.StatusCode.ShouldBe(StatusCodes.Status503ServiceUnavailable);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("5");
        context.Response.Body.Seek(0, SeekOrigin.Begin);
        using var doc = await JsonDocument.ParseAsync(context.Response.Body);
        doc.RootElement.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5);
        doc.RootElement.GetProperty("code").GetString().ShouldBe("PRODUCT_STALE");
    }
}

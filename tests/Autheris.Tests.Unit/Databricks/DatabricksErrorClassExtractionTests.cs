namespace Autheris.Tests.Unit.Databricks;

using System.Net;
using System.Net.Http;
using System.Security;
using System.Text.Json;
using Autheris.Application.Security;
using Autheris.Domain.Options;
using Autheris.Infrastructure.Databricks;
using Autheris.Tests.Common;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Http;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using NSubstitute;
using Shouldly;
using Xunit;
using static Autheris.Tests.Unit.Databricks.DatabricksTestSupport;

/// <summary>The Databricks error class comes only from a strict leading bracketed token of the failure message.</summary>
public sealed class DatabricksErrorClassExtractionTests
{
    private static async Task<DatabricksStatementFailedException> FailWithAsync(string errorJson)
    {
        var handler = new FakeDatabricksHandler(Router(_ => Ok("{\"statement_id\":\"" + StatementId + "\",\"status\":{\"state\":\"FAILED\",\"error\":" + errorJson + "}}")));
        var ex = await CaptureAsync(() => Client(handler).ExecuteAsync(Request(), CancellationToken.None));
        return ex.ShouldBeOfType<DatabricksStatementFailedException>();
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("[PARSE_SYNTAX_ERROR] Syntax error at or near 'x'. SQLSTATE: 42601", "PARSE_SYNTAX_ERROR")]
    [InlineData("[UNRESOLVED_COLUMN.WITH_SUGGESTION] A column cannot be resolved", "UNRESOLVED_COLUMN")]
    [InlineData("[INVALID_LIMIT_LIKE_EXPRESSION.IS_UNFOLDABLE] The limit expression must be constant", "INVALID_LIMIT_LIKE_EXPRESSION")]
    [InlineData("[PARSE_SYNTAX_ERROR] secret tok-leak", "PARSE_SYNTAX_ERROR")]
    public async Task DatabricksErrorClass_ExtractsOnlyBracketedToken(string message, string expectedClass)
    {
        var ex = await FailWithAsync("{\"error_code\":\"BAD_REQUEST\",\"message\":\"" + message + "\"}");

        ex.ErrorClass.ShouldBe(expectedClass);
        ex.Message.ShouldBe($"The Databricks statement failed (error code {expectedClass}).");
        ex.Message.ShouldNotContain("secret");
        ex.Message.ShouldNotContain("tok-leak");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("org.apache.spark.SparkException at /internal/path tok-leak")]
    [InlineData("see [PARSE_SYNTAX_ERROR] later")]
    [InlineData("[lower_case] tok-leak")]
    [InlineData("[BAD CLASS] tok-leak")]
    [InlineData("[A..B] tok-leak")]
    [InlineData("[] tok-leak")]
    [InlineData("[UNTERMINATED tok-leak")]
    public async Task DatabricksErrorClass_MessageWithoutLeadingClass_FallsBackToServiceCode(string message)
    {
        var ex = await FailWithAsync("{\"error_code\":\"BAD_REQUEST\",\"message\":\"" + message + "\"}");

        ex.ErrorClass.ShouldBe("BAD_REQUEST");
        ex.Message.ShouldNotContain("tok-leak");
        ex.Message.ShouldNotContain("/internal/path");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksErrorClass_OversizedToken_IsIgnored()
    {
        var ex = await FailWithAsync("{\"error_code\":\"BAD_REQUEST\",\"message\":\"[" + new string('A', 200) + "] x\"}");

        ex.ErrorClass.ShouldBe("BAD_REQUEST");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task DatabricksErrorClass_NoErrorObject_IsUnknown()
    {
        var ex = await FailWithAsync("null");

        ex.ErrorClass.ShouldBe("UNKNOWN");
    }
}

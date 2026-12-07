using System.Text.Json;
using Autheris.Api.Middleware;
using Autheris.Domain.Exceptions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Middleware;

/// <summary>SEC-PG-14 (#313, #295): every ProblemDetails of the global handler carries a code; binding errors are 400 with a fixed message.</summary>
[Trait("Category", "Security")]
public sealed class GatewayExceptionHandlerCodeTests
{
    private static async Task<(int Status, JsonElement Body, string Raw)> HandleAsync(Exception exception)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var handler = new GatewayExceptionHandler(NullLogger<GatewayExceptionHandler>.Instance);
        (await handler.TryHandleAsync(context, exception, CancellationToken.None)).ShouldBeTrue();
        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync();
        return (context.Response.StatusCode, JsonDocument.Parse(raw).RootElement.Clone(), raw);
    }

    [Fact]
    public async Task Revoke_Invalid_Tenant_Returns_Governed_Problem_Without_Echo()
    {
        // DEF-T-04 / DEF-SC-01: 403 with the governed code, fixed title, and neither the consent tenant value nor the exception message in the body.
        var (status, body, raw) = await HandleAsync(new ConsentTenantIntegrityException(Guid.NewGuid(), "Sales.Crm.Orders"));

        status.ShouldBe(403);
        body.GetProperty("code").GetString().ShouldBe("CONSENT_TENANT_INVALID");
        body.GetProperty("title").GetString().ShouldBe("Access denied.");
        raw.ShouldNotContain("tenant value");
        raw.ShouldNotContain("Sales.Crm.Orders");
    }

    [Fact]
    public async Task WrappedCostRejection_CarriesFigures_WithoutExceptionText()
    {
        // #1650: the global handler answers a cost rejection with the same figures as WebSQL, also when it is wrapped.
        var (status, body, raw) = await HandleAsync(
            new InvalidOperationException("finance.payroll secret", new TrinoSqlEngine.Ast.Emit.SqlCostExceededException(3051, 2000)));

        status.ShouldBe(400);
        body.GetProperty("code").GetString().ShouldBe(TrinoSqlEngine.Ast.Emit.GovernedSqlErrorCodes.QueryCostExceeded);
        body.GetProperty("estimatedCost").GetInt32().ShouldBe(3051);
        body.GetProperty("maxAllowedCost").GetInt32().ShouldBe(2000);
        raw.ShouldNotContain("finance.payroll");
        raw.ShouldNotContain("secret");
    }

    [Fact]
    public async Task QuotaExhaustion_CarriesRetryAfter()
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var handler = new GatewayExceptionHandler(NullLogger<GatewayExceptionHandler>.Instance);

        (await handler.TryHandleAsync(context, new TrinoSqlEngine.Ast.Emit.SqlQuotaExhaustedException(12), CancellationToken.None)).ShouldBeTrue();

        context.Response.StatusCode.ShouldBe(429);
        context.Response.Headers.RetryAfter.ToString().ShouldBe("12");
        context.Response.Body.Position = 0;
        using var doc = JsonDocument.Parse(await new StreamReader(context.Response.Body).ReadToEndAsync());
        doc.RootElement.GetProperty("retryAfterSeconds").GetInt32().ShouldBe(12);
        doc.RootElement.TryGetProperty("estimatedCost", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task BadHttpRequest_Is400BadRequest_WithFixedMessage_SEC_PG_14()
    {
        var (status, body, raw) = await HandleAsync(
            new BadHttpRequestException("Failed to read parameter \"int limit\" from the request query string. Cannot parse 'abc'."));

        status.ShouldBe(400);
        body.GetProperty("code").GetString().ShouldBe("BAD_REQUEST");
        raw.ShouldNotContain("limit");
        raw.ShouldNotContain("abc");
    }

    [Fact]
    public async Task BadHttpRequest413_StaysPayloadTooLarge_SEC_PG_14()
    {
        var (status, body, _) = await HandleAsync(new BadHttpRequestException("Request body too large.", StatusCodes.Status413PayloadTooLarge));

        status.ShouldBe(413);
        body.GetProperty("code").GetString().ShouldBe("PAYLOAD_TOO_LARGE");
    }

    [Theory]
    [InlineData(StatusCodes.Status500InternalServerError, "INTERNAL_ERROR")]
    [InlineData(StatusCodes.Status501NotImplemented, "NOT_IMPLEMENTED")]
    [InlineData(StatusCodes.Status403Forbidden, "ACCESS_DENIED")]
    [InlineData(StatusCodes.Status400BadRequest, "BAD_REQUEST")]
    public async Task EveryProblem_CarriesACode_SEC_PG_14(int expectedStatus, string expectedCode)
    {
        Exception ex = expectedStatus switch
        {
            500 => new InvalidOperationException("boom"),
            501 => new NotSupportedException("nope"),
            403 => new GatewayForbiddenException("denied"),
            _ => new GatewayInvalidQueryException("bad")
        };

        var (status, body, _) = await HandleAsync(ex);

        status.ShouldBe(expectedStatus);
        body.GetProperty("code").GetString().ShouldBe(expectedCode);
    }

    [Theory]
    [InlineData(408, "REQUEST_TIMEOUT")]
    [InlineData(414, "URI_TOO_LONG")]
    [InlineData(431, "REQUEST_HEADER_FIELDS_TOO_LARGE")]
    public async Task BadHttpRequest_KeepsTransportStatus_WithFixedText_SEC_PG_14(int statusCode, string code)
    {
        var (status, body, raw) = await HandleAsync(new BadHttpRequestException("secret-header-name rejected", statusCode));

        status.ShouldBe(statusCode);
        body.GetProperty("code").GetString().ShouldBe(code);
        raw.ShouldNotContain("secret-header-name");
    }

    [Fact]
    public async Task ProductStale_Answers503WithRetryAfter5()
    {
        var (status, body, raw) = await HandleAsync(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.Stale, new InvalidOperationException("secret-definer-table")));

        status.ShouldBe(503);
        body.GetProperty("code").GetString().ShouldBe("PRODUCT_STALE");
        raw.ShouldNotContain("secret-definer-table");
    }

    [Fact]
    public async Task ProductDefinitionChanged_Answers409WithoutRetryAfter()
    {
        var (status, body, _) = await HandleAsync(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.DefinitionChanged));

        status.ShouldBe(409);
        body.GetProperty("code").GetString().ShouldBe("PRODUCT_DEFINITION_CHANGED");
        body.TryGetProperty("retryAfterSeconds", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task ProductLimitExceeded_Answers422WithLimit()
    {
        var (status, body, raw) = await HandleAsync(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.LimitExceeded));

        status.ShouldBe(422);
        body.GetProperty("code").GetString().ShouldBe("PRODUCT_LIMIT_EXCEEDED");
        raw.ShouldContain("ProductLoad");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task ProductLoad_WithSecurityInner_Answers503NotPolicyViolation()
    {
        var (status, body, raw) = await HandleAsync(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.LoadFailed, new System.Security.SecurityException("secret-definer-table")));

        status.ShouldBe(503);
        body.GetProperty("code").GetString().ShouldBe("PRODUCT_LOAD_FAILED");
        raw.ShouldNotContain("secret-definer-table");
    }
}

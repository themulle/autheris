namespace Autheris.Tests.Unit.Mcp;

using TrinoSqlEngine.Ast.Security;
using System.Security;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using Xunit;

/// <summary>query_dataset failures answer with the code the HTTP dataset endpoint returns for the same input, and a denied dataset is one answer.</summary>
public sealed class McpToolErrorMappingTests
{
    private static string Mapped(Exception ex)
    {
        McpToolError.TryMapQueryDatasetFailure(ex, out var envelope).ShouldBeTrue(ex.GetType().Name);
        return envelope;
    }

    [Fact]
    public async Task QueryDataset_FilterSyntaxError_InvalidQuery()
    {
        Exception? parseFailure = null;
        try
        {
            await FastSqlEngine.Default.AnalyzeAsync("SELECT FROM WHERE".AsMemory(), null, CancellationToken.None);
        }
        catch (Exception ex)
        {
            parseFailure = ex;
        }

        parseFailure.ShouldNotBeNull();
        var json = Mapped(parseFailure);
        McpErrorEnvelopeAssert.Code(json).ShouldBe("INVALID_QUERY");
        json.ShouldNotContain("FROM WHERE");
    }

    [Fact]
    public void QueryDataset_ArgumentException_InvalidQuery()
    {
        var json = Mapped(new ArgumentException("The property 'ssn' does not exist or is not accessible."));

        McpErrorEnvelopeAssert.Code(json).ShouldBe("INVALID_QUERY");
        McpErrorEnvelopeAssert.Message(json).ShouldBe("The query parameters are invalid.");
        json.ShouldNotContain("ssn");
    }

    [Fact]
    public void QueryDataset_RequiredFilterColumnMissing_HttpCode()
    {
        var json = Mapped(new TrinoSqlEngine.Ast.Emit.RequiredFilterColumnMissingException("column region is required"));

        McpErrorEnvelopeAssert.Code(json).ShouldBe("REQUIRED_FILTER_COLUMN_MISSING");
        json.ShouldNotContain("region");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void QueryDataset_TableNotFoundAndForbidden_ByteIdentical_DatasetNotFound()
    {
        var results = new[]
        {
            Mapped(new TableNotFoundException(new Autheris.Domain.Common.TableIdentifier("sales", "public", "ghost"))),
            Mapped(new GatewayForbiddenException("policy detail")),
            Mapped(new GatewayUnauthorizedException("who are you")),
            Mapped(new UnauthorizedAccessException("denied by rule 7")),
            Mapped(new SecurityException("denied"))
        };

        McpErrorEnvelopeAssert.Code(results[0]).ShouldBe("DATASET_NOT_FOUND");
        results.ShouldAllBe(r => r == results[0]);
        results[0].ShouldNotContain("ghost");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void QueryDataset_LimitRefusal_SqlLimitExceededWithKindOnly()
    {
        var json = Mapped(new TrinoSqlEngine.Ast.Capabilities.SqlLimitExceededException(
            TrinoSqlEngine.Ast.Capabilities.SqlLimitKind.InListItems, TargetSqlDialect.Ansi, 98765, 4321));

        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var error = doc.RootElement.GetProperty("error");
        error.GetProperty("code").GetString().ShouldBe("SQL_LIMIT_EXCEEDED");
        error.GetProperty("limit").GetString().ShouldBe("InListItems");
        json.ShouldNotContain("98765");
        json.ShouldNotContain("4321");
        json.ShouldNotContain("Ansi");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void QueryDataset_AccessDenials_StillDatasetNotFound()
    {
        var expected = Mapped(new TableNotFoundException(new Autheris.Domain.Common.TableIdentifier("sales", "public", "ghost")));
        var denials = new Exception[]
        {
            new SecurityException("denied by rule 7"),
            new Autheris.Application.Sql.WebSqlTableDeniedException("table sales.public.secret denied"),
            new Autheris.Application.Sql.WebSqlSecurityException("cross-source disabled"),
            new InvalidOperationException("wrapped", new SecurityException("inner denial"))
        };

        foreach (var denial in denials)
        {
            var json = Mapped(denial);
            json.ShouldBe(expected, denial.GetType().Name);
            json.ShouldNotContain("secret");
            json.ShouldNotContain("rule 7");
        }
    }

    [Fact]
    public void QueryDataset_TimeoutAndConcurrency_NotMappedHere()
    {
        foreach (var ex in new Exception[] { new OperationCanceledException(), new TimeoutException(), new ScopeConcurrencyExceededException(2), new TransportNotAllowedException("t", default) })
        {
            McpToolError.TryMapQueryDatasetFailure(ex, out var envelope).ShouldBeFalse(ex.GetType().Name);
            envelope.ShouldBeEmpty();
        }
    }

    [Fact]
    public void QueryDataset_UnknownException_NotMapped()
    {
        McpToolError.TryMapQueryDatasetFailure(new InvalidOperationException("password=p"), out _).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FromSql_FunctionRefusal_ExposesOnlyFunctionAndFixedReason()
    {
        var federated = new FunctionNotPermittedException("DateAdd", 1, 8, FunctionNotPermittedException.FederatedReason);
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(federated, out var mapped).ShouldBeTrue();
        var json = McpToolError.Serialize(McpToolError.FromSql(federated, mapped));

        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var error = doc.RootElement.GetProperty("error");
        error.GetProperty("code").GetString().ShouldBe("SQL_FUNCTION_NOT_PERMITTED");
        error.GetProperty("function").GetString().ShouldBe("dateadd");
        error.GetProperty("reason").GetString().ShouldBe("federated");

        var plain = new FunctionNotPermittedException("count_if", 1, 8);
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(plain, out var plainMapped).ShouldBeTrue();
        using var plainDoc = System.Text.Json.JsonDocument.Parse(McpToolError.Serialize(McpToolError.FromSql(plain, plainMapped)));
        plainDoc.RootElement.GetProperty("error").TryGetProperty("reason", out _).ShouldBeFalse();
        plainDoc.RootElement.GetProperty("error").GetProperty("function").GetString().ShouldBe("count_if");

        var other = new McpToolErrorBody("SQL_POLICY_DENIED", "x") { Function = "count_if", Reason = "federated" };
        McpToolError.Serialize(other).ShouldNotContain("\"function\":");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProductUnavailable_EnvelopeHasCodeAndRetryAfterSeconds5()
    {
        var json = Mapped(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.Unavailable, new InvalidOperationException("secret-definer-table")));

        McpErrorEnvelopeAssert.Code(json).ShouldBe("PRODUCT_UNAVAILABLE");
        McpErrorEnvelopeAssert.Error(json).GetProperty("retryAfterSeconds").GetInt32().ShouldBe(5);
        json.ShouldNotContain("secret-definer-table");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProductDefinitionChanged_EnvelopeHasNoRetryAfter()
    {
        var json = Mapped(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.DefinitionChanged));

        McpErrorEnvelopeAssert.Code(json).ShouldBe("PRODUCT_DEFINITION_CHANGED");
        McpErrorEnvelopeAssert.Error(json).TryGetProperty("retryAfterSeconds", out _).ShouldBeFalse();
    }
}

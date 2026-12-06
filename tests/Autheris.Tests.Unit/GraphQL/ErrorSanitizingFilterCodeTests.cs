namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Api.Middleware;
using Autheris.Tests.Common;
using HotChocolate;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>#294 GAP-003 (SEC-PG-12): code-less engine validation and coercion errors get a stable code and a fixed message.</summary>
[Trait("Category", "Security")]
public sealed class ErrorSanitizingFilterCodeTests
{
    private static ErrorSanitizingFilter CreateFilter(string envName)
    {
        IHostEnvironment env = new TestHostEnvironment(envName);
        return new ErrorSanitizingFilter(env, NullLogger<ErrorSanitizingFilter>.Instance);
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void ValidationError_GetsValidationCode(string env)
    {
        var error = ErrorBuilder.New().SetMessage("The field `secretTable` does not exist on the type `Query`.").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("GRAPHQL_VALIDATION_FAILED");
        result.Message.ShouldNotContain("secretTable");
        result.Message.ShouldNotContain("Query");
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void EngineCodedValidationError_IsReplaced(string env)
    {
        var error = ErrorBuilder.New().SetMessage("Unknown argument `hiddenArg` on field `Query.t`.").SetCode("HC0021").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("GRAPHQL_VALIDATION_FAILED");
        result.Message.ShouldNotContain("hiddenArg");
        result.Message.ShouldNotContain("HC0021");
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void VariableCoercion_GetsVariableCode(string env)
    {
        var error = ErrorBuilder.New().SetMessage("Variable `$amount` got an invalid value for type `Decimal`.").SetCode("HC0016").SetExtension("variable", "amount").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("GRAPHQL_VARIABLE_INVALID");
        result.Message.ShouldNotContain("amount");
        result.Message.ShouldNotContain("Decimal");
    }

    [Fact]
    public void ParseError_GetsParseCode()
    {
        var error = ErrorBuilder.New().SetMessage("Expected a `Name`-token, but found a `RightBrace`-token.").SetCode("HC0011").Build();

        CreateFilter("Production").OnError(error).Code.ShouldBe("GRAPHQL_PARSE_FAILED");
    }

    [Fact]
    public void WhitelistedCodes_AreAcceptedByTheParityReflectionSeam()
    {
        var field = typeof(ErrorSanitizingFilter).GetField("WhitelistedSafeCodes", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);

        field.ShouldNotBeNull();
        var codes = ((IEnumerable<string>)field!.GetValue(null)!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        codes.ShouldContain("GRAPHQL_VALIDATION_FAILED");
        codes.ShouldContain("GRAPHQL_VARIABLE_INVALID");
        codes.ShouldContain("GRAPHQL_PARSE_FAILED");
        codes.ShouldContain("REQUIRED_FILTER_COLUMN_MISSING");
        codes.ShouldNotContain("REQUIRED_FILTER_MISSING");
    }

    [Theory]
    [InlineData("Development", "AGGREGATION_INVALID_FUNCTION_FOR_TYPE")]
    [InlineData("Production", "AGGREGATION_INVALID_FUNCTION_FOR_TYPE")]
    [InlineData("Production", "AGGREGATION_ROW_CAP_EXCEEDED")]
    [InlineData("Production", "REQUIRED_FILTER_COLUMN_MISSING")]
    [InlineData("Production", "AGGREGATION_PRIVACY_RESTRICTED")]
    [InlineData("Production", "AGGREGATION_NOT_SUPPORTED")]
    [InlineData("Production", "AGG_NEGATED_FILTER_REJECTED")]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "I389-T-05")]
    public void TypedFixedMessageCodes_PassThroughInEveryEnvironment(string env, string code)
    {
        var error = ErrorBuilder.New().SetMessage("Thrower text.").SetCode(code).Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe(code);
        result.Message.ShouldNotBe("Thrower text.");
        result.Message.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "I389-T-05")]
    public void Sanitizer_NewCodes_NotExpectedOutcome_UnknownCode_StillSanitized()
    {
        var expected = typeof(ErrorSanitizingFilter).GetField("ExpectedOutcomeCodes", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static);
        expected.ShouldNotBeNull();
        var codes = ((IEnumerable<string>)expected!.GetValue(null)!).ToHashSet(StringComparer.OrdinalIgnoreCase);
        codes.ShouldNotContain("AGGREGATION_PRIVACY_RESTRICTED");
        codes.ShouldNotContain("AGGREGATION_NOT_SUPPORTED");

        var error = ErrorBuilder.New().SetMessage("secret column amount").SetCode("AGGREGATION_SOMETHING_ELSE").Build();
        var result = CreateFilter("Production").OnError(error);
        result.Code.ShouldNotBe("AGGREGATION_SOMETHING_ELSE");
        result.Message.ShouldNotContain("secret");
    }

    [Fact]
    [Trait("Category", "Security")]
    [Trait("SecurityCondition", "I389-SC-01")]
    public void NewAggregationCodes_FixedMessagesContainNoThrowerText()
    {
        foreach (var code in new[] { "AGGREGATION_PRIVACY_RESTRICTED", "AGGREGATION_NOT_SUPPORTED" })
        {
            var error = ErrorBuilder.New().SetMessage("Thrower text amount_column.").SetCode(code).Build();
            var result = CreateFilter("Production").OnError(error);
            result.Message.ShouldNotContain("Thrower");
            result.Message.ShouldNotContain("amount");
        }
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void Gql17_MaskedCode_PassesWithFixedMessage(string env)
    {
        var error = ErrorBuilder.New().SetMessage("Column 'ssn' is masked.").SetCode("MASKED").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("MASKED");
        result.Message.ShouldBe(ErrorSanitizingFilter.MaskedMessage);
    }

    [Fact]
    public void Gql17_MaskedMessage_ContainsNoValue()
    {
        var error = ErrorBuilder.New().SetMessage("Column 'ssn' value '123-45-6789' hash abc is masked.").SetCode("MASKED").Build();

        var result = CreateFilter("Production").OnError(error);

        result.Message.ShouldNotContain("ssn");
        result.Message.ShouldNotContain("123-45-6789");
        result.Message.ShouldNotContain("abc");
    }

    [Fact]
    public void Gql17_MaskedCode_NotLoggedAtErrorLevel()
    {
        var logger = Substitute.For<Microsoft.Extensions.Logging.ILogger<ErrorSanitizingFilter>>();
        logger.IsEnabled(Arg.Any<Microsoft.Extensions.Logging.LogLevel>()).Returns(true);
        IHostEnvironment env = new TestHostEnvironment("Production");
        var filter = new ErrorSanitizingFilter(env, logger);

        filter.OnError(ErrorBuilder.New().SetMessage("Column 'ssn' is masked.").SetCode("MASKED").Build());

        logger.ReceivedCalls().Count(c => c.GetArguments().Length > 0
            && c.GetArguments()[0] is Microsoft.Extensions.Logging.LogLevel l
            && l >= Microsoft.Extensions.Logging.LogLevel.Error).ShouldBe(0);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public void Gql17_UnlistedCode_StillMaskedAsInternal(string env)
    {
        var error = ErrorBuilder.New().SetMessage("secret detail").SetCode("SOME_UNLISTED_CODE").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("INTERNAL_SERVER_ERROR");
        result.Message.ShouldNotContain("secret");
    }

    [Theory]
    [InlineData("MASKED_COLUMN")]
    [InlineData("masked")]
    [InlineData("Masked")]
    public void Gql17_SimilarCodes_StillMasked(string code)
    {
        var error = ErrorBuilder.New().SetMessage("Column 'ssn' is masked.").SetCode(code).Build();

        var result = CreateFilter("Production").OnError(error);

        result.Code.ShouldBe("INTERNAL_SERVER_ERROR");
        result.Message.ShouldNotContain("ssn");
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public void TimeBucketUnsupported_SanitizerPassesOutsideDevelopment(string env)
    {
        var error = ErrorBuilder.New().SetMessage("secret internal type leak").SetCode("AGGREGATION_TIME_BUCKET_UNSUPPORTED").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("AGGREGATION_TIME_BUCKET_UNSUPPORTED");
        result.Message.ShouldBe("Time bucketing is not supported for this column.");
        result.Message.ShouldNotContain("secret");
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Development")]
    public void Issue1107_TimeBucketLimitExceeded_PassesWithFixedMessageNamingTheMax(string env)
    {
        var error = ErrorBuilder.New().SetMessage("limit 5000 for table secret_tbl").SetCode("AGGREGATION_TIME_BUCKET_LIMIT_EXCEEDED").Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("AGGREGATION_TIME_BUCKET_LIMIT_EXCEEDED");
        result.Message.ShouldBe(Autheris.GraphQL.Catalog.AggregateErrors.TimeBucketLimitExceededMessage);
        result.Message.ShouldContain("1000");
        result.Message.ShouldNotContain("secret_tbl");
        result.Message.ShouldNotContain("5000");
    }

    /// <summary>#1168: the REST-only <c>requestId</c> of the duplicated request never reaches the GraphQL error.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public void GraphQl_DuplicatePending_ErrorDoesNotContainRequestId()
    {
        var pendingId = Guid.NewGuid();
        var ex = new Autheris.Application.ConsentRequests.ConsentRequestException(
            "DUPLICATE_PENDING_REQUEST", "A duplicate pending permission request already exists.", pendingRequestId: pendingId);
        var error = ErrorBuilder.New().SetMessage(ex.Message).SetCode(ex.Code).SetException(ex).Build();

        var result = CreateFilter("Production").OnError(error);

        result.Code.ShouldBe("DUPLICATE_PENDING_REQUEST");
        result.Message.ShouldNotContain(pendingId.ToString("D"));
        (result.Extensions ?? new Dictionary<string, object?>()).Values
            .Select(v => v?.ToString() ?? string.Empty)
            .ShouldAllBe(v => !v.Contains(pendingId.ToString("D")));
        result.Exception.ShouldBeNull();
    }

    /// <summary>
    /// #1009 (Mega-PR 3C): GraphQL <c>requestTableAccess</c> submits through the permission request engine. Its expected refusals keep their
    /// stable code with a fixed message (never the thrower text, never an internal server error); a hidden and an unknown target share one code.
    /// </summary>
    [Theory]
    [InlineData("Development", "TARGET_NOT_FOUND")]
    [InlineData("Production", "TARGET_NOT_FOUND")]
    [InlineData("Production", "DUPLICATE_PENDING_REQUEST")]
    [InlineData("Production", "PENDING_REQUEST_LIMIT_EXCEEDED")]
    [InlineData("Production", "BUNDLE_LIMIT_EXCEEDED")]
    [InlineData("Production", "UNAUTHENTICATED")]
    [InlineData("Production", "INVALID_TENANT")]
    [InlineData("Production", "INVALID_COLUMNS")]
    [InlineData("Production", "COLUMN_METADATA_UNAVAILABLE")]
    [Trait("Category", "Security")]
    public void PermissionRequestRefusalCodes_KeepCodeWithFixedMessage(string env, string code)
    {
        var error = ErrorBuilder.New().SetMessage("Thrower text sales.hr.salaries ssn.").SetCode(code).Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe(code);
        result.Message.ShouldNotBeNullOrWhiteSpace();
        result.Message.ShouldNotContain("Thrower");
        result.Message.ShouldNotContain("salaries");
        result.Message.ShouldNotContain("ssn");
        result.Message.ShouldNotBe("An internal server error occurred.");
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void ProductLoadException_KeepsWhitelistedCodeAndFixedMessage(string env)
    {
        var error = ErrorBuilder.New().SetMessage("raw message").SetException(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.Stale)).Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("PRODUCT_STALE");
        result.Message.ShouldNotBe("raw message");
        result.Extensions!["retryAfterSeconds"].ShouldBe(5);
    }

    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public void ProductLoadException_WithInnerMessage_DoesNotLeakInner(string env)
    {
        var error = ErrorBuilder.New().SetMessage("secret-definer-table")
            .SetException(new Autheris.Application.Products.ProductLoadException("PRODUCT_UNKNOWN_NEW", new System.Security.SecurityException("secret-definer-table"))).Build();

        var result = CreateFilter(env).OnError(error);

        result.Code.ShouldBe("PRODUCT_LOAD_FAILED");
        result.Message.ShouldNotContain("secret-definer-table");
        result.Message.ShouldNotContain("PRODUCT_UNKNOWN_NEW");
    }

    [Fact]
    public void ProductLimitExceeded_HasNoRetryAfterExtension()
    {
        var error = ErrorBuilder.New().SetMessage("x").SetException(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.LimitExceeded)).Build();

        var result = CreateFilter("Production").OnError(error);

        result.Code.ShouldBe("PRODUCT_LIMIT_EXCEEDED");
        (result.Extensions?.ContainsKey("retryAfterSeconds") ?? false).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void AggregateErrors_ProductLoadWithTimeoutInner_IsLeftToTheErrorFilter()
    {
        Autheris.GraphQL.Catalog.AggregateFailureMapper.ForAggregate(new TimeoutException()).ShouldNotBeNull();
        Autheris.GraphQL.Catalog.AggregateFailureMapper.ForAggregate(new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.Stale, new TimeoutException())).ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FindProductLoad_ReturnsFirstProductExceptionOfTheChain()
    {
        var product = new Autheris.Application.Products.ProductLoadException(Autheris.Application.Products.ProductErrorCodes.Stale);
        var chain = new InvalidOperationException("outer", new TimeoutException("mid", product));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(chain).ShouldBeSameAs(product);
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(new TimeoutException()).ShouldBeNull();
        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.FindProductLoad(null).ShouldBeNull();
    }
}

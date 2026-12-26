namespace Autheris.Tests.Unit.Security;

using System.Text.Json;
using Autheris.Api.Middleware;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using HotChocolate;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1556 (A4): GraphQL and OData answer governance and limit failures with the fixed text of their code, never the thrower's
/// text (table, column, relation and join key names, native types, row counts, limits), in every environment.
/// </summary>
[Trait("Category", "Security")]
public sealed class ErrorMessageIdentifierLeakTests
{
    private const string LeakyText =
        "Cross-source relation 'secret_rel' from hr.salaries to vault.ssn_registry joins on masked key 'ssn_hash' (nvarchar); parent row count of 12345 exceeds 500.";

    private static readonly string[] Identifiers = ["secret_rel", "salaries", "ssn_registry", "ssn_hash", "nvarchar", "12345", "500", "geography", "location"];

    public static TheoryData<string, string> FixedMessageCodes()
    {
        var data = new TheoryData<string, string>();
        foreach (var env in new[] { Environments.Development, Environments.Production })
        {
            foreach (var code in new[]
                     {
                         CostLimitExceededException.Code, RowLimitExceededException.Code,
                         CrossSourceRelationErrorCodes.RelationKeyMasked, CrossSourceRelationErrorCodes.CrossSourceKeyMasked,
                         CrossSourceRelationErrorCodes.CrossSourceRelationNotEnabled, CrossSourceRelationErrorCodes.CrossSourceRelationKeyNotClear,
                         CrossSourceRelationErrorCodes.CrossSourceSortNotSupported, "RESPONSE_TOO_LARGE", "COLUMN_NOT_RELEASED"
                     })
            {
                data.Add(code, env);
            }
        }

        return data;
    }

    private static ErrorSanitizingFilter Filter(string env) => new(new TestHostEnvironment(env), NullLogger<ErrorSanitizingFilter>.Instance);

    private static void ShouldNotLeak(string? message)
    {
        message.ShouldNotBeNullOrWhiteSpace();
        foreach (var identifier in Identifiers)
        {
            message.ShouldNotContain(identifier, Case.Insensitive);
        }
    }

    [Theory]
    [MemberData(nameof(FixedMessageCodes))]
    public void GraphQl_FixedMessageCodes_NeverEchoThrowerText(string code, string env)
    {
        // The exception reaches the filter unhandled (the resolver did not catch it).
        var thrown = code switch
        {
            CostLimitExceededException.Code => new CostLimitExceededException(LeakyText),
            RowLimitExceededException.Code => new RowLimitExceededException(LeakyText),
            _ when code.StartsWith("CROSS_SOURCE", StringComparison.Ordinal) || code == CrossSourceRelationErrorCodes.RelationKeyMasked
                => new CrossSourceRelationException(code, LeakyText),
            _ => new GatewaySecurityException(LeakyText, code)
        };
        var unhandled = Filter(env).OnError(ErrorBuilder.New().SetMessage(thrown.Message).SetException(thrown).Build());

        // The resolver caught it and raised a coded GraphQL error that still carries the thrower's text.
        var coded = Filter(env).OnError(ErrorBuilder.New().SetMessage(LeakyText).SetCode(code).Build());

        foreach (var result in new[] { unhandled, coded })
        {
            result.Code.ShouldBe(code);
            ShouldNotLeak(result.Message);
        }

        unhandled.Message.ShouldBe(coded.Message);
    }

    [Fact]
    public void GraphQl_CrossSourceRelationCodes_HaveDistinctFixedMessages()
    {
        var codes = new[]
        {
            CrossSourceRelationErrorCodes.RelationKeyMasked, CrossSourceRelationErrorCodes.CrossSourceKeyMasked,
            CrossSourceRelationErrorCodes.CrossSourceRelationNotEnabled, CrossSourceRelationErrorCodes.CrossSourceRelationKeyNotClear,
            CrossSourceRelationErrorCodes.CrossSourceSortNotSupported
        };

        var messages = codes.Select(CrossSourceRelationErrorCodes.FixedMessage).ToList();

        messages.ShouldAllBe(m => !string.IsNullOrWhiteSpace(m) && !m.Contains('\''));
        messages.Distinct(StringComparer.Ordinal).Count().ShouldBe(codes.Length);
    }

    public static TheoryData<Exception, int, string, string> ODataFailures()
    {
        var data = new TheoryData<Exception, int, string, string>();
        foreach (var env in new[] { Environments.Development, Environments.Production })
        {
            data.Add(new GatewayInvalidQueryException("The property 'ssn_hash' of hr.salaries does not exist or is not accessible."), 400, ODataErrorCodes.InvalidQueryOption, env);
            data.Add(new GatewayNotImplementedException("Function geo.distance on column 'location' (geography) of hr.salaries is not supported."), 501, ODataErrorCodes.NotImplemented, env);
            data.Add(new GatewayUnsupportedColumnTypeException("location", "geography"), 501, ODataErrorCodes.UnsupportedColumnType, env);
            data.Add(new GatewayUnauthorizedException("Principal S-1-5-21 is not mapped to hr.salaries (ssn_hash)."), 401, "UNAUTHORIZED", env);
            data.Add(new GatewaySecurityException("Response size (12345 bytes) of hr.salaries exceeds 500.", "RESPONSE_TOO_LARGE"), 400, ODataErrorCodes.ResponseTooLarge, env);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(ODataFailures))]
    public async Task OData_CatchLadder_NeverEchoesIdentifiersOrNativeTypes(Exception failure, int status, string code, string env)
    {
        var handler = ODataHandlerTestFactory.Create(
            new InMemoryTableMetadataRepository(),
            StubGatewayExecutionService.Throwing(failure),
            environment: new TestHostEnvironment(env));

        var result = await handler.ExecuteEntitySetQueryAsync(
            null, "https://gateway/odata/v4", new TableIdentifier("hr", "dbo", "salaries"), 10, 0, null, false, null);

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(status);
        result.ErrorCode.ShouldBe(code);
        ShouldNotLeak(result.ErrorMessage);
        var payload = JsonSerializer.Serialize(result.Payload);
        foreach (var identifier in Identifiers)
        {
            payload.ShouldNotContain(identifier, Case.Insensitive);
        }
    }

    /// <summary>The one executor text that is shown: it names the table the caller reads and its two paging settings, nothing else.</summary>
    [Theory]
    [InlineData("HTTP_PAGE_LIMIT_EXCEEDED", "table 'crm.api.customers' (maxPages 50, defaultPageSize 100)")]
    [InlineData("HTTP_STAGING_LIMIT_EXCEEDED", "table 'crm.api.customers' (maxStagedRows 100000)")]
    public async Task PageLimitOfAnHttpTable_NamesItsSettingsOnEveryChannel(string code, string cause)
    {
        var table = new TableIdentifier("crm", "api", "customers");
        var failure = code == "HTTP_PAGE_LIMIT_EXCEEDED" ? HttpTableLimitExceededException.Pages(table, 50, 100) : HttpTableLimitExceededException.Rows(table, 100_000);

        var graphQl = Filter(Environments.Production).OnError(ErrorBuilder.New().SetMessage("x").SetException(failure).Build());
        (graphQl.Code, graphQl.Message.Contains(cause, StringComparison.Ordinal)).ShouldBe((code, true));

        var odata = await ODataHandlerTestFactory.Create(new InMemoryTableMetadataRepository(), StubGatewayExecutionService.Throwing(failure), environment: new TestHostEnvironment(Environments.Production))
            .ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", table, 10, 0, null, false, null);
        (odata.StatusCode, odata.ErrorCode, odata.ErrorMessage!.Contains(cause, StringComparison.Ordinal)).ShouldBe((400, code, true));

        Autheris.Application.Sql.Errors.SqlCompilerErrorMapper.TryMap(failure, out var sql).ShouldBeTrue();
        (sql.Status, sql.Code, sql.Hint!.Contains(cause, StringComparison.Ordinal)).ShouldBe((400, code, true));
        Autheris.Application.Mcp.Services.McpErrorCodes.IsCatalogueCode(sql.Code).ShouldBeTrue();
    }
}

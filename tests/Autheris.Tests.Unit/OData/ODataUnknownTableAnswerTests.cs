namespace Autheris.Tests.Unit.OData;

using System.Threading.Tasks;
using Autheris.Application.OData;
using Autheris.Domain.Model;
using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class ODataUnknownTableAnswerTests
{
    /// <summary>
    /// CH-5: an unknown table and a table of a source that is not usable (not enabled, removed from the allowlist, not allowed for the tenant)
    /// answer exactly like an unresolved (hidden) entity set in every environment, Development included: 403 ACCESS_DENIED with the fixed text,
    /// never 404 RESOURCE_NOT_FOUND and never the exception text.
    /// </summary>
    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public async Task ODataHandler_UnknownTableAndUnusableSource_AnswerLikeAHiddenEntitySet_InEveryEnvironment(string environment)
    {
        var execService = new StubGatewayExecutionService
        {
            OnExecutePage = (_, table, _, _) => table.TableName == "missing"
                ? Task.FromException<TableQueryPage>(new Autheris.Domain.Exceptions.TableNotFoundException(new TableIdentifier("acme", "dbo", "missing")))
                : Task.FromException<TableQueryPage>(Autheris.Application.Sql.Services.SqlDataSourceResolver.TableDenied(
                    new TrinoSqlEngine.Analysis.TableAccessTarget("src_off", "dbo", "orders", null, "src_off.dbo.orders"),
                    Autheris.Application.Sql.DmlDenyCodes.DataSourceNotAllowed))
        };
        var handler = ODataHandlerTestFactory.Create(new InMemoryTableMetadataRepository(), execService, NullLogger<ODataHandler>.Instance, new TestHostEnvironment(environment));

        var missing = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("acme", "dbo", "missing"), 10, 0, null, false, null);
        var disabled = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("src_off", "dbo", "orders"), 10, 0, null, false, null);

        foreach (var result in new[] { missing, disabled })
        {
            result.Success.ShouldBeFalse();
            result.StatusCode.ShouldBe(403);
            result.ErrorCode.ShouldBe(ODataErrorCodes.AccessDenied);
            result.ErrorMessage.ShouldBe(ODataErrorCodes.AccessDeniedMessage);
            var payload = System.Text.Json.JsonSerializer.Serialize(result.Payload);
            payload.ShouldNotContain("acme");
            payload.ShouldNotContain("src_off");
            payload.ShouldNotContain("RESOURCE_NOT_FOUND");
        }

        System.Text.Json.JsonSerializer.Serialize(disabled.Payload).ShouldBe(System.Text.Json.JsonSerializer.Serialize(missing.Payload));
    }

    private static Task<ODataQueryResult> ReadAsync(string environment, Exception failure, out Task<ODataQueryResult> missing)
    {
        var execService = new StubGatewayExecutionService
        {
            OnExecutePage = (_, table, _, _) => table.TableName == "missing"
                ? Task.FromException<TableQueryPage>(new Autheris.Domain.Exceptions.TableNotFoundException(new TableIdentifier("acme", "dbo", "missing")))
                : Task.FromException<TableQueryPage>(failure)
        };
        var handler = ODataHandlerTestFactory.Create(new InMemoryTableMetadataRepository(), execService, NullLogger<ODataHandler>.Instance, new TestHostEnvironment(environment));
        missing = handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("acme", "dbo", "missing"), 10, 0, null, false, null);
        return handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("src_off", "dbo", "orders"), 10, 0, null, false, null);
    }

    /// <summary>
    /// #1772 (orchestrator add-on): the transport gate's denial of a source that is not usable (removed from DataSources:Allowlist, unknown)
    /// answers byte-identically to an unknown entity set in every environment, so it is no existence oracle.
    /// </summary>
    [Theory]
    [InlineData("Development")]
    [InlineData("Production")]
    public async Task DisabledSourceTransportDenial_AnswersLikeAnUnknownEntitySet(string environment)
    {
        var disabledTask = ReadAsync(
            environment,
            new Autheris.Domain.Exceptions.TransportNotAllowedException("src_off", Autheris.Domain.Options.DataSources.DataSourceTransportFlags.OData) { SourceNotUsable = true },
            out var missingTask);
        var disabled = await disabledTask;
        var missing = await missingTask;

        disabled.StatusCode.ShouldBe(missing.StatusCode);
        disabled.ErrorCode.ShouldBe(ODataErrorCodes.AccessDenied);
        disabled.ErrorMessage.ShouldBe(missing.ErrorMessage);
        var payload = System.Text.Json.JsonSerializer.Serialize(disabled.Payload);
        payload.ShouldBe(System.Text.Json.JsonSerializer.Serialize(missing.Payload));
        payload.ShouldNotContain("TRANSPORT_NOT_ALLOWED");
        payload.ShouldNotContain("src_off");
    }

    /// <summary>A transport refusal of an enabled source (reached only after an allowed access decision) keeps its stable code.</summary>
    [Fact]
    public async Task TransportRefusalOfAnEnabledSource_KeepsItsCode()
    {
        var refused = await ReadAsync(
            "Production",
            new Autheris.Domain.Exceptions.TransportNotAllowedException("src_on", Autheris.Domain.Options.DataSources.DataSourceTransportFlags.OData),
            out _);

        refused.StatusCode.ShouldBe(403);
        refused.ErrorCode.ShouldBe(Autheris.Domain.Exceptions.TransportNotAllowedException.Code);
        System.Text.Json.JsonSerializer.Serialize(refused.Payload).ShouldNotContain("src_on");
    }
}

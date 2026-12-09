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
}

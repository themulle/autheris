namespace Autheris.Tests.Unit.Catalog;

using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("true")]
    [InlineData("\"true\"")]
    [InlineData("\"yes\"")]
    [InlineData("\"on\"")]
    [InlineData("1")]
    [InlineData("\"maybe\"")]
    [InlineData("{}")]
    public async Task SEC_SensitiveMarker_WithAnythingButAnExplicitNegative_ClassifiesTheColumn(string value)
    {
        var table = await SyncCustomerWithSensitiveMarkerAsync(value);

        ClassificationMetadata.IsColumnSensitive(table, "email").ShouldBeTrue();
    }

    [Theory]
    [InlineData("false")]
    [InlineData("\"false\"")]
    [InlineData("\"no\"")]
    [InlineData("0")]
    [InlineData("null")]
    public async Task SensitiveMarker_WithAnExplicitNegative_LeavesTheColumnUnclassified(string value)
    {
        var table = await SyncCustomerWithSensitiveMarkerAsync(value);

        ClassificationMetadata.IsColumnSensitive(table, "email").ShouldBeFalse();
    }

    private static async Task<TableMetadata> SyncCustomerWithSensitiveMarkerAsync(string markerValue)
    {
        var (service, repo, _) = CreateHarness();
        var spec = SampleOpenApiJson.Replace("\"x-sensitive\": true", "\"x-sensitive\": " + markerValue, System.StringComparison.Ordinal);

        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", spec)
            ]));

        return repo.Tables[new TableIdentifier("default", "crm", "customer")];
    }
}

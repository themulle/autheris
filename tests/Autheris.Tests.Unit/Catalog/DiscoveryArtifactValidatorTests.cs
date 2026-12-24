namespace Autheris.Tests.Unit.Catalog;

using System.Text;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class DiscoveryArtifactValidatorTests
{
    [Theory]
    [InlineData("{\"\\ud800\":1}")]
    [InlineData("{\"schemaVersion\":1,\"samples\":{\"rows\":[{\"\\ud800\":1}]}}")]
    [InlineData("{\"schemaVersion\":1,\"statistics\":{\"columns\":{\"\\udc00\":{}}}}")]
    public void ValidateRawUtf8_LoneSurrogateEscape_IsReportedAsInvalidJson(string json)
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "orders"),
            Table = new Table { TableName = "orders", SchemaName = "dbo", SourceName = "sales" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "int" }]
        };

        var result = DiscoveryArtifactValidator.ValidateRawUtf8(Encoding.UTF8.GetBytes(json), table, new CatalogDiscoverySettings());

        result.IsValid.ShouldBeFalse();
        result.ViolationCode.ShouldBe("INVALID_JSON");
    }
}

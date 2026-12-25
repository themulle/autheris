namespace Autheris.Modules.Lakehouse.Tests;

using System.Text.Json;
using Autheris.Modules.Lakehouse.Models;
using Shouldly;
using Xunit;

public sealed class IcebergMetadataWireNamesTests
{
    [Fact]
    public void Table_metadata_is_written_with_the_names_of_the_Iceberg_REST_specification()
    {
        var metadata = new IcebergTableMetadata(
            "uuid-1", 2, "s3://b/t", 1, 2, 3,
            new IcebergSchema(0, [new IcebergField(1, "id", "long", true)]),
            new IcebergPartitionSpec(0, []),
            [new IcebergSnapshot(3, 4, "s3://b/t/snap.avro")]);

        var json = JsonSerializer.Serialize(metadata);

        json.ShouldContain("\"table-uuid\":\"uuid-1\"");
        json.ShouldContain("\"format-version\":2");
        json.ShouldContain("\"snapshot-id\":3");
        json.ShouldContain("\"manifest-list\"");
    }
}

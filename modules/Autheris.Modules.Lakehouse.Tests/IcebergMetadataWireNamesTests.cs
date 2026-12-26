namespace Autheris.Modules.Lakehouse.Tests;

using System.IO;
using System.Threading;
using System.Threading.Tasks;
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

    private const string MetadataFile = """
        {
          "format-version": 2, "table-uuid": "uuid-1", "location": "s3://b/t", "last-sequence-number": 0, "last-updated-ms": 5, "last-column-id": 7,
          "current-schema-id": 3,
          "schemas": [
            { "type": "struct", "schema-id": 0, "fields": [ { "id": 1, "name": "old", "required": false, "type": "string" } ] },
            { "type": "struct", "schema-id": 3, "fields": [
              { "id": 1, "name": "id", "required": true, "type": "long" },
              { "id": 2, "name": "tags", "required": false, "type": { "type": "list", "element-id": 7, "element-required": true, "element": "string" } } ] }
          ],
          "default-spec-id": 2,
          "partition-specs": [ { "spec-id": 2, "fields": [ { "source-id": 1, "field-id": 1001, "name": "id", "transform": "identity" } ] } ],
          "current-snapshot-id": null,
          "snapshots": [ { "snapshot-id": 4, "timestamp-ms": 5 } ]
        }
        """;

    [Fact]
    public async Task Loaded_metadata_is_written_as_the_table_metadata_of_the_specification()
    {
        var reader = new Autheris.Extensions.Lakehouse.Services.IcebergMetadataReader(new TextStorage(MetadataFile), Microsoft.Extensions.Logging.Abstractions.NullLogger<Autheris.Extensions.Lakehouse.Services.IcebergMetadataReader>.Instance);

        var metadata = await reader.LoadTableMetadataAsync("s3://b/t/metadata/v1.metadata.json");

        metadata.CurrentSnapshotId.ShouldBe(-1);
        metadata.Snapshots.ShouldHaveSingleItem().ManifestListLocation.ShouldBeEmpty();
        var json = JsonSerializer.SerializeToElement(metadata);
        json.GetProperty("last-column-id").GetInt32().ShouldBe(7);
        json.GetProperty("current-schema-id").GetInt32().ShouldBe(3);
        json.GetProperty("default-spec-id").GetInt32().ShouldBe(2);
        json.GetProperty("last-partition-id").GetInt32().ShouldBe(1001);
        json.GetProperty("default-sort-order-id").GetInt32().ShouldBe(0);
        json.GetProperty("sort-orders")[0].GetProperty("fields").GetArrayLength().ShouldBe(0);
        json.TryGetProperty("current-schema", out _).ShouldBeFalse("the specification has a list of schemas");
        var schema = json.GetProperty("schemas")[0];
        (schema.GetProperty("type").GetString(), schema.GetProperty("schema-id").GetInt32()).ShouldBe(("struct", 3));
        var fields = schema.GetProperty("fields");
        (fields[0].GetProperty("name").GetString(), fields[0].GetProperty("type").GetString(), fields[0].GetProperty("required").GetBoolean()).ShouldBe(("id", "long", true));
        fields[1].GetProperty("type").GetProperty("element").GetString().ShouldBe("string");
        json.GetProperty("partition-specs")[0].GetProperty("fields")[0].GetProperty("transform").GetString().ShouldBe("identity");
    }

    private sealed class TextStorage(string text) : Autheris.Extensions.Lakehouse.Interfaces.ILakehouseStorageProvider
    {
        public ValueTask<string> ReadTextAsync(string location, CancellationToken cancellationToken = default) => ValueTask.FromResult(text);

        public ValueTask<Stream> OpenReadStreamAsync(string location, CancellationToken cancellationToken = default) => ValueTask.FromResult<Stream>(new MemoryStream());

        public ValueTask<bool> ExistsAsync(string location, CancellationToken cancellationToken = default) => ValueTask.FromResult(true);
    }
}

namespace Autheris.Tests.Unit.Cdc;

using System;
using Autheris.Domain.Model;
using Autheris.Application.Streaming;
using Shouldly;
using Xunit;

public sealed class DebeziumCdcParserTests
{
    [Fact]
    public void Parse_StandardDebeziumUpdate_MapsPropertiesCorrectly()
    {
        var json = """
        {
            "before": { "id": 42, "name": "Old Name", "tenant_id": "tenant-corp" },
            "after": { "id": 42, "name": "New Name", "tenant_id": "tenant-corp" },
            "source": {
                "version": "2.5.0",
                "connector": "postgresql",
                "name": "salesdb",
                "ts_ms": 1727400000000,
                "schema": "crm",
                "table": "accounts"
            },
            "op": "u",
            "ts_ms": 1727400000100
        }
        """;

        var cdcEvent = DebeziumCdcParser.Parse(json);

        cdcEvent.ShouldNotBeNull();
        cdcEvent.Operation.ShouldBe(CdcOperation.Update);
        cdcEvent.Table.Domain.ShouldBe("salesdb");
        cdcEvent.Table.Schema.ShouldBe("crm");
        cdcEvent.Table.TableName.ShouldBe("accounts");
        cdcEvent.Before.ShouldNotBeNull();
        cdcEvent.Before["name"].ShouldBe("Old Name");
        cdcEvent.After.ShouldNotBeNull();
        cdcEvent.After["name"].ShouldBe("New Name");
    }

    [Fact]
    public void Parse_KafkaConnectEnvelope_MapsCorrectly()
    {
        var json = """
        {
            "schema": { "type": "struct" },
            "payload": {
                "before": null,
                "after": { "id": 101, "email": "lead@customer.com", "tenant_id": "tenant-1" },
                "source": { "schema": "public", "table": "leads", "name": "marketing" },
                "op": "c"
            }
        }
        """;

        var cdcEvent = DebeziumCdcParser.Parse(json);

        cdcEvent.ShouldNotBeNull();
        cdcEvent.Operation.ShouldBe(CdcOperation.Insert);
        cdcEvent.Table.Schema.ShouldBe("public");
        cdcEvent.Table.TableName.ShouldBe("leads");
        cdcEvent.After.ShouldNotBeNull();
        cdcEvent.After["email"].ShouldBe("lead@customer.com");
    }

    [Fact]
    public void Parse_DeleteOperation_MappedToCdcOperationDelete()
    {
        var json = """
        {
            "before": { "id": 55, "deleted_by": "admin" },
            "after": null,
            "source": { "schema": "public", "table": "sessions" },
            "op": "d"
        }
        """;

        var cdcEvent = DebeziumCdcParser.Parse(json);

        cdcEvent.Operation.ShouldBe(CdcOperation.Delete);
        cdcEvent.Before.ShouldNotBeNull();
        cdcEvent.Before["id"].ShouldBe(55);
    }

    [Theory]
    [InlineData("hr", "hr")]
    [InlineData("sales", "sales")]
    public void Parse_EventWithDatabaseAndNoSchema_UsesTheDatabaseAsSchema(string db, string expectedSchema)
    {
        var json = $$"""
        {
            "before": null,
            "after": { "id": 1, "name": "x" },
            "source": { "connector": "mysql", "name": "erp", "db": "{{db}}", "table": "employees" },
            "op": "c"
        }
        """;

        var cdcEvent = DebeziumCdcParser.Parse(json);

        cdcEvent.Table.Schema.ShouldBe(expectedSchema);
        cdcEvent.Table.TableName.ShouldBe("employees");
    }

    [Fact]
    public void Parse_EventWithSchemaAndDatabase_KeepsTheSchema()
    {
        var json = """
        { "after": { "id": 1 }, "source": { "name": "salesdb", "db": "salesdb", "schema": "crm", "table": "accounts" }, "op": "c" }
        """;

        DebeziumCdcParser.Parse(json).Table.Schema.ShouldBe("crm");
    }
}

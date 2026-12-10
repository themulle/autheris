namespace Autheris.Tests.Unit.OData;

using Autheris.Tests.Common;
using Autheris.Tests.Common.Fakes;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.OData;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

public sealed class ODataTests
{
    private static TableMetadata CreateSampleTable()
    {
        return new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "invoices"),
            Table = new Table { SchemaName = "dbo", TableName = "invoices", IsActive = true },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "integer" },
                new TableColumn { ColumnName = "customer", DataType = "varchar" },
                new TableColumn { ColumnName = "amount", DataType = "decimal" },
                new TableColumn { ColumnName = "invoice_date", DataType = "date" },
                new TableColumn { ColumnName = "created_at", DataType = "timestamp" }
            ]
        };
    }

    [Fact]
    public void ODataCsdlGenerator_GeneratesValidEdmxXmlWithCorrectTypeMappings()
    {
        var tables = new List<TableMetadata> { CreateSampleTable() };
        var xml = ODataCsdlGenerator.GenerateMetadataXml(tables);

        xml.ShouldContain("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
        xml.ShouldContain("<edmx:Edmx Version=\"4.0\"");
        xml.ShouldContain("<EntityType Name=\"sales_dbo_invoices\">");
        xml.ShouldContain("<PropertyRef Name=\"id\" />");
        xml.ShouldContain("<Property Name=\"id\" Type=\"Edm.Int32\" Nullable=\"false\" />");
        xml.ShouldContain("<Property Name=\"customer\" Type=\"Edm.String\" />");
        xml.ShouldContain("<Property Name=\"amount\" Type=\"Edm.Decimal\" />");
        xml.ShouldContain("<Property Name=\"invoice_date\" Type=\"Edm.Date\" />");
        xml.ShouldContain("<Property Name=\"created_at\" Type=\"Edm.DateTimeOffset\" />");
        xml.ShouldContain("<EntitySet Name=\"sales_dbo_invoices\" EntityType=\"Autheris.OData.sales_dbo_invoices\" />");
    }

    [Fact]
    public void ODataCsdlGenerator_IncludesCoreVocabularyReference_ForExcelCompatibility()
    {
        var tables = new List<TableMetadata> { CreateSampleTable() };
        var xml = ODataCsdlGenerator.GenerateMetadataXml(tables);

        xml.ShouldContain("<edmx:Reference Uri=\"https://oasis-tcs.github.io/odata-vocabularies/vocabularies/Org.OData.Core.V1.xml\">");
        xml.ShouldContain("<edmx:Include Namespace=\"Org.OData.Core.V1\" Alias=\"Core\" />");
    }

    [Fact]
    public void ODataCsdlGenerator_MetadataConformsToOasisXsdSchemas()
    {
        var schemas = new System.Xml.Schema.XmlSchemaSet();
        var edmPath = Path.Combine(AppContext.BaseDirectory, "OData", "Schemas", "edm.xsd");
        var edmxPath = Path.Combine(AppContext.BaseDirectory, "OData", "Schemas", "edmx.xsd");

        File.Exists(edmPath).ShouldBeTrue();
        File.Exists(edmxPath).ShouldBeTrue();

        schemas.Add("http://docs.oasis-open.org/odata/ns/edm", edmPath);
        schemas.Add("http://docs.oasis-open.org/odata/ns/edmx", edmxPath);
        schemas.Compile();

        var sampleTable = CreateSampleTable();
        var telemetryTable = new TableMetadata
        {
            Identifier = new TableIdentifier("lwetem_prod", "fms", "air1"),
            Table = new Table { SchemaName = "fms", TableName = "air1" },
            PrimaryKeyColumns = [],
            Columns =
            [
                new TableColumn { ColumnName = "timestamp", DataType = "timestamp" },
                new TableColumn { ColumnName = "vehicle_id", DataType = "varchar" },
                new TableColumn { ColumnName = "pressure", DataType = "double" }
            ]
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml([sampleTable, telemetryTable]);

        var settings = new System.Xml.XmlReaderSettings
        {
            ValidationType = System.Xml.ValidationType.Schema,
            Schemas = schemas
        };

        var errors = new List<string>();
        settings.ValidationEventHandler += (sender, args) =>
        {
            errors.Add($"{args.Severity}: {args.Message} (Line {args.Exception?.LineNumber})");
        };

        using var stringReader = new StringReader(xml);
        using var xmlReader = System.Xml.XmlReader.Create(stringReader, settings);
        while (xmlReader.Read()) { }

        errors.ShouldBeEmpty();
    }

    [Fact]
    public void ODataCsdlGenerator_WhenTableHasNoPrimaryKeyAndNoIdColumn_UsesExistingColumnsAsKeyWithNullableFalse()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("lwetem_prod", "fms", "air1"),
            Table = new Table { SchemaName = "fms", TableName = "air1" },
            PrimaryKeyColumns = [],
            Columns =
            [
                new TableColumn { ColumnName = "timestamp", DataType = "timestamp" },
                new TableColumn { ColumnName = "vehicle_id", DataType = "varchar" },
                new TableColumn { ColumnName = "pressure", DataType = "double" }
            ]
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml([table]);

        xml.ShouldNotContain("<PropertyRef Name=\"id\" />");
        xml.ShouldContain("<PropertyRef Name=\"timestamp\" />");
        xml.ShouldContain("<PropertyRef Name=\"vehicle_id\" />");
        xml.ShouldContain("<PropertyRef Name=\"pressure\" />");
        xml.ShouldContain("<Property Name=\"timestamp\" Type=\"Edm.DateTimeOffset\" Nullable=\"false\" />");
        xml.ShouldContain("<Property Name=\"vehicle_id\" Type=\"Edm.String\" Nullable=\"false\" />");
        xml.ShouldContain("<Property Name=\"pressure\" Type=\"Edm.Double\" Nullable=\"false\" />");

        var doc = System.Xml.Linq.XDocument.Parse(xml);
        var edmNs = System.Xml.Linq.XNamespace.Get("http://docs.oasis-open.org/odata/ns/edm");
        var entityType = doc.Descendants(edmNs + "EntityType").First();
        var keyPropertyRefs = entityType.Element(edmNs + "Key")!.Elements(edmNs + "PropertyRef").Select(p => p.Attribute("Name")!.Value).ToList();
        var definedProperties = entityType.Elements(edmNs + "Property").Select(p => p.Attribute("Name")!.Value).ToHashSet();

        foreach (var keyRef in keyPropertyRefs)
        {
            definedProperties.ShouldContain(keyRef);
        }
    }

    [Fact]
    public void ODataCsdlGenerator_WhenPrimaryKeyColumnDoesNotExistInTable_FallsBackToAllColumnsAsCompositeKey()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "records"),
            Table = new Table { SchemaName = "dbo", TableName = "records" },
            PrimaryKeyColumns = ["ghost_col"], // declared PK that does not exist in Columns
            Columns =
            [
                new TableColumn { ColumnName = "id", DataType = "integer" },
                new TableColumn { ColumnName = "name", DataType = "varchar" }
            ]
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml([table]);

        xml.ShouldNotContain("<PropertyRef Name=\"ghost_col\" />");
        // Issue #94: no subset and no `id` guess; without a resolvable full key every property forms the key.
        xml.ShouldContain("<PropertyRef Name=\"id\" />");
        xml.ShouldContain("<PropertyRef Name=\"name\" />");
        xml.ShouldContain("<Property Name=\"id\" Type=\"Edm.Int32\" Nullable=\"false\" />");
        xml.ShouldContain("<Property Name=\"name\" Type=\"Edm.String\" Nullable=\"false\" />");
    }

    [Fact]
    public void ODataResponseFormatter_FormatsServiceDocumentCorrectly()
    {
        var tables = new List<TableMetadata> { CreateSampleTable() };
        var doc = ODataResponseFormatter.FormatServiceDocument("https://gateway.corp.local/odata/v4", tables);

        doc.ShouldNotBeNull();
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_WhenAllowed_Returns200WithRows()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var logger = NullLogger<ODataHandler>.Instance;

        var sampleRows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["customer"] = "ACME Corp", ["amount"] = 1500.50m }
        };

        var decision = TableAccessDecision.Allowed(
            new TableIdentifier("sales", "dbo", "invoices"),
            new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear, ["customer"] = ColumnAccessLevel.Clear, ["amount"] = ColumnAccessLevel.Clear },
            hasUnconstrainedColumnAllow: true
        );

        var execService = new StubGatewayExecutionService
        {
            OnExecutePage = (_, table, _, _) => table.TableName == "invoices"
                ? Task.FromResult(new TableQueryPage(sampleRows, decision, null))
                : Task.FromResult(new TableQueryPage([], TableAccessDecision.Denied(table, "Not found"), null))
        };

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 50,
            skip: 0,
            select: "id,customer,amount",
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeTrue();
        result.StatusCode.ShouldBe(200);
        result.Payload.ShouldNotBeNull();

        // Verify execution service was called with parsed select fields
        execService.PageCalls.Count.ShouldBe(1);
        var call = execService.PageCalls[0];
        call.Table.TableName.ShouldBe("invoices");
        call.Request.First.ShouldBe(51);
        call.Request.After.ShouldBe(0);
        call.Request.RequestHeaders.ShouldBeNull();
        call.Request.RequestedFields.ShouldNotBeNull().ShouldBe(["id", "customer", "amount"]);
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_WhenMoreRowsExistThanTop_EmitsNextLink()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var logger = NullLogger<ODataHandler>.Instance;

        var sampleRows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["customer"] = "Customer A" },
            new Dictionary<string, object?> { ["id"] = 2, ["customer"] = "Customer B" },
            new Dictionary<string, object?> { ["id"] = 3, ["customer"] = "Customer C" }
        };

        var decision = TableAccessDecision.Allowed(
            new TableIdentifier("sales", "dbo", "invoices"),
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true
        );

        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(sampleRows, decision, null));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 2,
            skip: 0,
            select: "id,customer",
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeTrue();
        result.StatusCode.ShouldBe(200);

        var payload = result.Payload.ShouldBeOfType<Dictionary<string, object?>>();
        var rows = (payload["value"] as System.Collections.IEnumerable)?.Cast<object?>().ToList();
        rows.ShouldNotBeNull();
        rows.Count.ShouldBe(2);

        payload.ShouldContainKey("@odata.nextLink");
        payload["@odata.nextLink"]!.ToString().ShouldBe("https://gateway/odata/v4/sales/dbo/invoices?$skip=2&$top=2&$select=id%2Ccustomer");
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_WhenDenied_Returns403WithODataError()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var logger = NullLogger<ODataHandler>.Instance;

        var decision = TableAccessDecision.Denied(
            new TableIdentifier("sales", "dbo", "invoices"),
            "No active consent granted for user SID"
        );

        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(Array.Empty<IReadOnlyDictionary<string, object?>>(), decision, null));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger, DevEnv());

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 10,
            skip: 0,
            select: null,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe("ACCESS_DENIED");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("No active consent");
    }

    private static Microsoft.Extensions.Hosting.IHostEnvironment DevEnv(string name = "Development")
    {
        Microsoft.Extensions.Hosting.IHostEnvironment env = new TestHostEnvironment(name);
        return env;
    }

    [Fact]
    public async Task ODataHandler_OutsideDevelopment_DeniedAndNotFoundAreGeneric403()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var decision = TableAccessDecision.Denied(new TableIdentifier("sales", "dbo", "invoices"), "Casbin: sid S-1-5-21-1 tenant acme denied");
        var execService = new StubGatewayExecutionService
        {
            OnExecutePage = (_, table, _, _) => table.TableName == "invoices"
                ? Task.FromResult(new TableQueryPage(Array.Empty<IReadOnlyDictionary<string, object?>>(), decision, null))
                : Task.FromException<TableQueryPage>(new Autheris.Domain.Exceptions.TableNotFoundException(new TableIdentifier("acme", "dbo", "missing")))
        };

        foreach (var handler in new[]
        {
            ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, DevEnv("Production")),
            ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, DevEnv("Staging"))
        })
        {
            var denied = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, null);
            var missing = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "missing"), 10, 0, null, false, null);

            denied.StatusCode.ShouldBe(403);
            missing.StatusCode.ShouldBe(403);
            denied.ErrorMessage.ShouldBe(missing.ErrorMessage);
            denied.ErrorMessage.ShouldNotBeNull().ShouldNotContain("Casbin");
            missing.ErrorMessage.ShouldNotBeNull().ShouldNotContain("acme");
        }
    }

    [Theory]
    [InlineData("int", "Edm.Int32")]
    [InlineData("integer", "Edm.Int32")]
    [InlineData("int4", "Edm.Int32")]
    [InlineData("serial", "Edm.Int32")]
    [InlineData("bigint", "Edm.Int64")]
    [InlineData("int8", "Edm.Int64")]
    [InlineData("bigserial", "Edm.Int64")]
    [InlineData("smallint", "Edm.Int16")]
    [InlineData("int2", "Edm.Int16")]
    [InlineData("decimal", "Edm.Decimal")]
    [InlineData("numeric", "Edm.Decimal")]
    [InlineData("money", "Edm.Decimal")]
    [InlineData("float", "Edm.Single")]
    [InlineData("real", "Edm.Single")]
    [InlineData("float4", "Edm.Single")]
    [InlineData("double", "Edm.Double")]
    [InlineData("float8", "Edm.Double")]
    [InlineData("double precision", "Edm.Double")]
    [InlineData("bool", "Edm.Boolean")]
    [InlineData("boolean", "Edm.Boolean")]
    [InlineData("bit", "Edm.Boolean")]
    [InlineData("date", "Edm.Date")]
    [InlineData("timestamp", "Edm.DateTimeOffset")]
    [InlineData("timestamptz", "Edm.DateTimeOffset")]
    [InlineData("datetime", "Edm.DateTimeOffset")]
    [InlineData("datetime2", "Edm.DateTimeOffset")]
    [InlineData("datetimeoffset", "Edm.DateTimeOffset")]
    [InlineData("guid", "Edm.Guid")]
    [InlineData("uuid", "Edm.Guid")]
    [InlineData("varchar", "Edm.String")]
    [InlineData("text", "Edm.String")]
    [InlineData("custom_geometry", "Edm.String")]
    [InlineData(null, "Edm.String")]
    [InlineData("", "Edm.String")]
    [InlineData("   ", "Edm.String")]
    public void ODataCsdlGenerator_AllDataTypes_MappedToExpectedEdmTypes(string? inputType, string expectedEdmType)
    {
        ODataCsdlGenerator.MapToEdmType(inputType).ShouldBe(expectedEdmType);
    }

    [Fact]
    public void ODataCsdlGenerator_EscapesXmlSpecialCharacters()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "special_chars"),
            Table = new Table
            {
                SchemaName = "dbo",
                TableName = "special_chars",
                Description = "Table & data <with> special \"quotes\" and 'apostrophes'",
                LongDescription = "Long & detailed <analysis> with 'special' \"symbols\""
            },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn
                {
                    ColumnName = "col_one",
                    DataType = "varchar",
                    Description = "Col & <one> 'desc' \"quote\"",
                    LongDescription = "Long & <desc> 'test' \"here\""
                }
            ]
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml(new[] { table });

        xml.ShouldContain("Table &amp; data &lt;with&gt; special &quot;quotes&quot; and &apos;apostrophes&apos;");
        xml.ShouldContain("Long &amp; detailed &lt;analysis&gt; with &apos;special&apos; &quot;symbols&quot;");
        xml.ShouldContain("Col &amp; &lt;one&gt; &apos;desc&apos; &quot;quote&quot;");
        xml.ShouldContain("Long &amp; &lt;desc&gt; &apos;test&apos; &quot;here&quot;");
    }

    [Fact]
    public void ODataCsdlGenerator_CompositePrimaryKey_RendersMultipleKeyRefs()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("logistics", "shipping", "deliveries"),
            Table = new Table { SchemaName = "shipping", TableName = "deliveries" },
            PrimaryKeyColumns = ["tenant_id", "delivery_id"],
            Columns =
            [
                new TableColumn { ColumnName = "tenant_id", DataType = "integer" },
                new TableColumn { ColumnName = "delivery_id", DataType = "bigint" },
                new TableColumn { ColumnName = "status", DataType = "varchar" }
            ]
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml(new[] { table });

        xml.ShouldContain("<PropertyRef Name=\"tenant_id\" />");
        xml.ShouldContain("<PropertyRef Name=\"delivery_id\" />");
        xml.ShouldContain("<Property Name=\"tenant_id\" Type=\"Edm.Int32\" Nullable=\"false\" />");
        xml.ShouldContain("<Property Name=\"delivery_id\" Type=\"Edm.Int64\" Nullable=\"false\" />");
        xml.ShouldContain("<Property Name=\"status\" Type=\"Edm.String\" />");
    }

    [Fact]
    public void ODataCsdlGenerator_TableWithoutColumns_RendersFallbackId()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "empty_table"),
            Table = new Table { SchemaName = "dbo", TableName = "empty_table" },
            Columns = Array.Empty<TableColumn>()
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml(new[] { table });

        xml.ShouldContain("<Property Name=\"id\" Type=\"Edm.Int32\" Nullable=\"false\" />");
    }

    [Fact]
    public void ODataResponseFormatter_FormatServiceDocument_HandlesTrailingSlashInRoot()
    {
        var tables = new List<TableMetadata> { CreateSampleTable() };

        var doc1 = (Dictionary<string, object?>)ODataResponseFormatter.FormatServiceDocument("https://gateway/odata/v4", tables);
        var doc2 = (Dictionary<string, object?>)ODataResponseFormatter.FormatServiceDocument("https://gateway/odata/v4/", tables);

        doc1["@odata.context"].ShouldBe("https://gateway/odata/v4/$metadata");
        doc2["@odata.context"].ShouldBe("https://gateway/odata/v4/$metadata");

        var value1 = (List<object>)doc1["value"]!;
        value1.Count.ShouldBe(1);
        var entry = (Dictionary<string, object?>)value1[0];
        entry["name"].ShouldBe("sales_dbo_invoices");
        entry["kind"].ShouldBe("EntitySet");
        entry["url"].ShouldBe("sales/dbo/invoices");
    }

    [Fact]
    public void ODataResponseFormatter_FormatEntitySetResponse_WithAndWithoutCount()
    {
        var table = new TableIdentifier("sales", "dbo", "invoices");
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["amount"] = 99.9m }
        };

        var respWithCount = (Dictionary<string, object?>)ODataResponseFormatter.FormatEntitySetResponse("https://gateway/odata/v4/", table, rows, totalCount: 1);
        respWithCount["@odata.context"].ShouldBe("https://gateway/odata/v4/$metadata#sales_dbo_invoices");
        respWithCount["@odata.count"].ShouldBe(1);
        respWithCount["value"].ShouldBe(rows);

        var respWithoutCount = (Dictionary<string, object?>)ODataResponseFormatter.FormatEntitySetResponse("https://gateway/odata/v4", table, rows, totalCount: null);
        respWithoutCount.ContainsKey("@odata.count").ShouldBeFalse();
        respWithoutCount["value"].ShouldBe(rows);
    }

    [Fact]
    public void ODataResponseFormatter_FormatErrorResponse_StructuresODataV4Envelope()
    {
        var errorObj = ODataResponseFormatter.FormatErrorResponse("INVALID_QUERY_OPTION", "Detailed message");
        var json = System.Text.Json.JsonSerializer.Serialize(errorObj);

        json.ShouldContain("\"error\":{\"code\":\"INVALID_QUERY_OPTION\",\"message\":\"Detailed message\"}");
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_DefaultPagination_Applies100And0()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var logger = NullLogger<ODataHandler>.Instance;

        var decision = TableAccessDecision.Allowed(
            new TableIdentifier("sales", "dbo", "invoices"),
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true
        );

        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(Array.Empty<IReadOnlyDictionary<string, object?>>(), decision, null));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: null,
            skip: null,
            select: null,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeTrue();
        execService.PageCalls.Count.ShouldBe(1);
        var req = execService.LastPageRequest!;
        req.First.ShouldBe(101);
        req.After.ShouldBe(0);
        req.RequestedFields.ShouldBeNull();
        req.RequestHeaders.ShouldBeNull();
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_ClampsLargeTopTo1000()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var logger = NullLogger<ODataHandler>.Instance;

        var decision = TableAccessDecision.Allowed(
            new TableIdentifier("sales", "dbo", "invoices"),
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true
        );

        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(Array.Empty<IReadOnlyDictionary<string, object?>>(), decision, null));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 5000,
            skip: 10,
            select: null,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeTrue();
        execService.PageCalls.Count.ShouldBe(1);
        var req = execService.LastPageRequest!;
        req.First.ShouldBe(1001);
        req.After.ShouldBe(10);
        req.RequestedFields.ShouldBeNull();
        req.RequestHeaders.ShouldBeNull();
    }

    [Theory]
    [InlineData(-1, 0, "$top")]
    [InlineData(10, -5, "$skip")]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_NegativeTopOrSkip_Returns400(int? top, int? skip, string paramName)
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = new StubGatewayExecutionService();
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: top,
            skip: skip,
            select: null,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(400);
        result.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain(paramName);
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_SelectParsingAndTrimming()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var decision = TableAccessDecision.Allowed(
            new TableIdentifier("sales", "dbo", "invoices"),
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true
        );

        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(Array.Empty<IReadOnlyDictionary<string, object?>>(), decision, null));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 10,
            skip: 0,
            select: "  id ,   customer , amount  ",
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeTrue();
        execService.PageCalls.Count.ShouldBe(1);
        execService.LastPageRequest!.RequestedFields.ShouldNotBeNull().ShouldBe(["id", "customer", "amount"]);
    }

    [Theory]
    [InlineData("id; DROP TABLE users")]
    [InlineData("id--")]
    [InlineData("id/*comment*/")]
    [InlineData("user name")]
    [InlineData("col@domain")]
    [InlineData("table.col")]
    [InlineData("amount+1")]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_SelectWithInvalidCharacters_Returns400(string invalidSelect)
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = new StubGatewayExecutionService();
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 10,
            skip: 0,
            select: invalidSelect,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(400);
        result.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("contains invalid characters");
    }

    private sealed class TestDbTimeoutException(string message) : System.Data.Common.DbException(message);

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_TimeoutException_Returns504()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = StubGatewayExecutionService.Throwing(new TimeoutException("Database command timed out."));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 10,
            skip: 0,
            select: null,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(504);
        result.ErrorCode.ShouldBe("GATEWAY_TIMEOUT");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("execution time limit");
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_DbTimeoutException_Returns504()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = StubGatewayExecutionService.Throwing(new TestDbTimeoutException("SqlException: Execution Timeout Expired. The timeout period elapsed."));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        var result = await handler.ExecuteEntitySetQueryAsync(
            principal: null,
            serviceRootUrl: "https://gateway/odata/v4",
            table: new TableIdentifier("sales", "dbo", "invoices"),
            top: 10,
            skip: 0,
            select: null,
            includeCount: false,
            headers: null
        );

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(504);
        result.ErrorCode.ShouldBe("GATEWAY_TIMEOUT");
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_UnexpectedException_Returns500()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = StubGatewayExecutionService.Throwing(new InvalidOperationException("Fatal unexpected engine crash"));

        var handlerDev = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, DevEnv("Development"));
        var resultDev = await handlerDev.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, null);

        resultDev.Success.ShouldBeFalse();
        resultDev.StatusCode.ShouldBe(500);
        resultDev.ErrorCode.ShouldBe("INTERNAL_ERROR");
        resultDev.ErrorMessage.ShouldNotBeNull().ShouldContain("Fatal unexpected engine crash");

        var handlerProd = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, DevEnv("Production"));
        var resultProd = await handlerProd.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, null);

        resultProd.Success.ShouldBeFalse();
        resultProd.StatusCode.ShouldBe(500);
        resultProd.ErrorCode.ShouldBe("INTERNAL_ERROR");
        resultProd.ErrorMessage.ShouldNotBeNull().ShouldNotContain("Fatal unexpected engine crash");
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_UnauthorizedException_Returns401()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = StubGatewayExecutionService.Throwing(new Autheris.Domain.Exceptions.GatewayUnauthorizedException("Authentication required"));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        var result = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, null);

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(401);
        result.ErrorCode.ShouldBe("UNAUTHORIZED");
        result.ErrorMessage.ShouldBe(ODataErrorCodes.UnauthorizedMessage);
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_SecurityException_Returns403()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = StubGatewayExecutionService.Throwing(new Autheris.Domain.Exceptions.GatewaySecurityException("Zero-Trust policy violation"));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, DevEnv("Development"));

        var result = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, null);

        result.Success.ShouldBeFalse();
        result.StatusCode.ShouldBe(403);
        result.ErrorCode.ShouldBe("ACCESS_DENIED");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("Zero-Trust policy violation");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_NullOrEmptyServiceRoot_Throws(string? rootUrl)
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var execService = new StubGatewayExecutionService();
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);

        await Should.ThrowAsync<ArgumentException>(() =>
            handler.ExecuteEntitySetQueryAsync(null, rootUrl!, new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, null));
    }

    [Fact]
    public async Task ODataHandler_ExecuteEntitySetQueryAsync_ForwardsHeaders()
    {
        var metadataRepo = new InMemoryTableMetadataRepository();
        var decision = TableAccessDecision.Allowed(
            new TableIdentifier("sales", "dbo", "invoices"),
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true
        );

        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(Array.Empty<IReadOnlyDictionary<string, object?>>(), decision, null));

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance);
        var headers = new Dictionary<string, string[]> { ["X-Tenant-ID"] = ["tenant_abc"] };

        var result = await handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("sales", "dbo", "invoices"), 10, 0, null, false, headers);

        result.Success.ShouldBeTrue();
        execService.PageCalls.Count.ShouldBe(1);
        execService.LastPageRequest!.RequestHeaders.ShouldBe(headers);
    }

    // ---- OData-Härtung (docs/plans/rls-subquery-in-strategy.md, O1-O12) ----

    private sealed class FakeSqlException(int number, string message) : System.Data.Common.DbException(message)
    {
        public int Number { get; } = number;
    }

    private static ODataHandler CreateHandlerThrowing(Exception exception, IGatewayExecutionService? execService = null) =>
        ODataHandlerTestFactory.Create(
            new InMemoryTableMetadataRepository(),
            execService ?? StubGatewayExecutionService.Throwing(exception),
            NullLogger<ODataHandler>.Instance,
            DevEnv("Production"));

    private static Task<ODataQueryResult> QueryAsync(ODataHandler handler, int? skip = 0, bool includeCount = false, CancellationToken ct = default) =>
        handler.ExecuteEntitySetQueryAsync(null, "https://gateway/odata/v4", new TableIdentifier("lwetem_prod", "fms", "air1"), 10, skip, null, includeCount, null, ct: ct);

    [Fact]
    public async Task ODataHandler_InvalidQueryException_Returns400InvalidQueryOption()
    {
        var handler = CreateHandlerThrowing(new Autheris.Domain.Exceptions.GatewayInvalidQueryException("The property 'amount' does not exist or is not accessible."));

        var result = await QueryAsync(handler);

        result.StatusCode.ShouldBe(400);
        result.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
        result.ErrorMessage.ShouldBe(ODataErrorCodes.InvalidQueryMessage); // #1556 (A4): fixed text, no property name
    }

    [Fact]
    public async Task ODataHandler_CountTrue_WithoutTotalFromSource_Returns501_InsteadOfPageCount()
    {
        // 4a.3: $count is the total of the data source; without it the page size is never reported as count.
        var rows = new List<IReadOnlyDictionary<string, object?>> { new Dictionary<string, object?> { ["id"] = 1 } };
        var decision = TableAccessDecision.Allowed(new TableIdentifier("lwetem_prod", "fms", "air1"), new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true);
        var execService = StubGatewayExecutionService.WithPage(new TableQueryPage(rows, decision, TotalCount: null));
        var handler = ODataHandlerTestFactory.Create(new InMemoryTableMetadataRepository(), execService, NullLogger<ODataHandler>.Instance);

        var result = await QueryAsync(handler, includeCount: true);

        result.StatusCode.ShouldBe(501);
        result.ErrorCode.ShouldBe("NOT_IMPLEMENTED");
        execService.PageCalls.Count.ShouldBe(1);
        execService.LastPageRequest!.IncludeTotalCount.ShouldBeTrue();
    }

    [Fact]
    public async Task ODataHandler_SkipAboveMaximum_Returns400()
    {
        var execService = new StubGatewayExecutionService();
        var handler = ODataHandlerTestFactory.Create(new InMemoryTableMetadataRepository(), execService, NullLogger<ODataHandler>.Instance);

        var result = await QueryAsync(handler, skip: ODataHandler.MaxSkip + 1);

        result.StatusCode.ShouldBe(400);
        result.ErrorCode.ShouldBe("INVALID_QUERY_OPTION");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("$skip");
        execService.PageCallCount.ShouldBe(0);
    }

    [Fact]
    public async Task ODataHandler_Throttled_Returns429WithRetryAfter()
    {
        var handler = CreateHandlerThrowing(new Autheris.Domain.Exceptions.GatewayThrottledException(2));

        var result = await QueryAsync(handler);

        result.StatusCode.ShouldBe(429);
        result.ErrorCode.ShouldBe("TOO_MANY_REQUESTS");
        result.RetryAfterSeconds.ShouldBe(2);
    }

    [Theory]
    [InlineData(1205)]
    [InlineData(40613)]
    public async Task ODataHandler_TransientDatabaseError_Returns503WithRetryAfter(int number)
    {
        var handler = CreateHandlerThrowing(new FakeSqlException(number, "transient"));

        var result = await QueryAsync(handler);

        result.StatusCode.ShouldBe(503);
        result.ErrorCode.ShouldBe("SERVICE_UNAVAILABLE");
        result.RetryAfterSeconds.ShouldNotBeNull();
        result.ErrorMessage.ShouldNotBeNull().ShouldNotContain("transient");
    }

    [Fact]
    public async Task ODataHandler_SqlTimeoutByNumber_Returns504()
    {
        var handler = CreateHandlerThrowing(new FakeSqlException(-2, "anything"));

        var result = await QueryAsync(handler);

        result.StatusCode.ShouldBe(504);
        result.ErrorCode.ShouldBe("GATEWAY_TIMEOUT");
    }

    [Fact]
    public async Task ODataHandler_ClientAbort_Returns499_NotAnError()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        // SqlClient reports a cancelled command as SqlException, not OperationCanceledException.
        var handler = CreateHandlerThrowing(new FakeSqlException(0, "Operation cancelled by user."));

        var result = await QueryAsync(handler, ct: cts.Token);

        result.StatusCode.ShouldBe(499);
        result.ErrorCode.ShouldBe("CLIENT_CLOSED_REQUEST");
    }

    [Fact]
    public async Task ODataHandler_ResponseTooLarge_Returns400_NotAccessDenied()
    {
        var handler = CreateHandlerThrowing(new Autheris.Domain.Exceptions.GatewaySecurityException("Antwortgröße überschreitet das Limit.", "RESPONSE_TOO_LARGE"));

        var result = await QueryAsync(handler);

        result.StatusCode.ShouldBe(400);
        result.ErrorCode.ShouldBe("RESPONSE_TOO_LARGE");
        result.ErrorMessage.ShouldNotBeNull().ShouldContain("$select");
    }

    [Fact]
    public async Task ODataHandler_UnsupportedColumnType_Returns501WithoutColumnOrNativeType()
    {
        var handler = CreateHandlerThrowing(new Autheris.Domain.Exceptions.GatewayUnsupportedColumnTypeException("location", "geography"));

        var result = await QueryAsync(handler);

        result.StatusCode.ShouldBe(501);
        result.ErrorCode.ShouldBe("UNSUPPORTED_COLUMN_TYPE");
        result.ErrorMessage.ShouldBe(ODataErrorCodes.UnsupportedColumnTypeMessage);
        result.ErrorMessage!.ShouldNotContain("location");
    }

    private static ClaimsPrincipal CreateAuthenticatedUser(string tenant = "sales")
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.PrimarySid, "S-1-5-21-USER-1"),
            new("tenant_id", tenant)
        };
        return new ClaimsPrincipal(new ClaimsIdentity(claims, "TestAuth"));
    }

    [Fact]
    public async Task ODataHandler_GetMetadataCsdlAsync_ZeroTrust_OmitsDeniedColumns()
    {
        var sampleTable = CreateSampleTable();
        var metadataRepo = new InMemoryTableMetadataRepository(sampleTable);
        var user = CreateAuthenticatedUser("sales");

        // Decision: allow id, customer, amount; deny invoice_date, created_at
        var decision = TableAccessDecision.Allowed(
            sampleTable.Identifier,
            new Dictionary<string, ColumnAccessLevel>
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["customer"] = ColumnAccessLevel.Clear,
                ["amount"] = ColumnAccessLevel.Clear,
                ["invoice_date"] = ColumnAccessLevel.Deny,
                ["created_at"] = ColumnAccessLevel.Deny
            }
        );

        var execService = new StubGatewayExecutionService();
        var policyEnforcer = PolicyOf(m => m.Identifier == sampleTable.Identifier ? decision : TableAccessDecision.Denied(m.Identifier, "Denied"));
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, policyEnforcer: policyEnforcer);

        var xml = await handler.GetMetadataCsdlAsync(user);

        xml.ShouldContain("<Property Name=\"id\"");
        xml.ShouldContain("<Property Name=\"customer\"");
        xml.ShouldContain("<Property Name=\"amount\"");
        xml.ShouldNotContain("<Property Name=\"invoice_date\"");
        xml.ShouldNotContain("<Property Name=\"created_at\"");
    }

    [Fact]
    public async Task ODataHandler_GetServiceDocumentAsync_ZeroTrust_ExcludesDeniedTables()
    {
        var table1 = CreateSampleTable();
        var table2 = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "salaries"),
            Table = new Table { SchemaName = "dbo", TableName = "salaries" },
            Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }]
        };
        var metadataRepo = new InMemoryTableMetadataRepository(table1, table2);
        var user = CreateAuthenticatedUser("sales");

        // table1 allowed, table2 denied
        var execService = new StubGatewayExecutionService();
        var policyEnforcer = PolicyOf(m => m.Identifier == table1.Identifier
            ? TableAccessDecision.Allowed(table1.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            : TableAccessDecision.Denied(table2.Identifier, "Forbidden"));
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, policyEnforcer: policyEnforcer);

        var doc = (Dictionary<string, object?>)await handler.GetServiceDocumentAsync("https://gateway/odata/v4", user);

        var value = (List<object>)doc["value"]!;
        value.Count.ShouldBe(1);
        var entry = (Dictionary<string, object?>)value[0];
        entry["name"].ShouldBe("sales_dbo_invoices");
    }

    [Fact]
    public async Task SR_M_16_Metadata_AccessCheckThrows_TableOmitted_AndNotCached()
    {
        var sampleTable = CreateSampleTable();
        var metadataRepo = new InMemoryTableMetadataRepository(sampleTable);
        var shouldThrow = true;
        var execService = new StubGatewayExecutionService();
        var policyEnforcer = new DelegatingODataQueryPolicyEnforcer((_, _, _, _) => shouldThrow
            ? ValueTask.FromException<TableAccessDecision>(new InvalidOperationException("boom"))
            : ValueTask.FromResult(TableAccessDecision.Allowed(sampleTable.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)));
        using var memoryCache = new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions { SizeLimit = 1024 * 1024 });

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, memoryCache: memoryCache, policyEnforcer: policyEnforcer);
        var user = CreateAuthenticatedUser("sales");

        var xml = await handler.GetMetadataCsdlAsync(user);
        xml.ShouldNotContain("sales_dbo_invoices");
        var doc = (Dictionary<string, object?>)await handler.GetServiceDocumentAsync("https://gateway/odata/v4", user);
        ((List<object>)doc["value"]!).Count.ShouldBe(0);

        // Failure must not be cached: once the check recovers, the table appears.
        shouldThrow = false;
        (await handler.GetMetadataCsdlAsync(user)).ShouldContain("sales_dbo_invoices");
    }

    [Fact]
    public async Task SR_M_16_Metadata_NullDecision_TableOmitted()
    {
        var metadataRepo = new InMemoryTableMetadataRepository(CreateSampleTable());
        var execService = new StubGatewayExecutionService();
        var policyEnforcer = new DelegatingODataQueryPolicyEnforcer((_, _, _, _) => ValueTask.FromResult<TableAccessDecision>(null!));
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, policyEnforcer: policyEnforcer);
        var xml = await handler.GetMetadataCsdlAsync(CreateAuthenticatedUser("sales"));
        xml.ShouldNotContain("sales_dbo_invoices");
    }

    [Fact]
    public async Task OData_Caching_WithSizeLimitedSharedCache_DoesNotThrow()
    {
        var sampleTable = CreateSampleTable();
        var metadataRepo = new InMemoryTableMetadataRepository(sampleTable);
        var execService = new StubGatewayExecutionService();
        var policyEnforcer = PolicyOf(m => m.Identifier == sampleTable.Identifier
            ? TableAccessDecision.Allowed(sampleTable.Identifier, new Dictionary<string, ColumnAccessLevel>(), hasUnconstrainedColumnAllow: true)
            : TableAccessDecision.Denied(m.Identifier, "Denied"));
        using var memoryCache = new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions { SizeLimit = 1024 * 1024 });
        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, NullLogger<ODataHandler>.Instance, memoryCache: memoryCache, policyEnforcer: policyEnforcer);
        var user = CreateAuthenticatedUser("sales");

        (await handler.GetMetadataCsdlAsync(user)).ShouldContain("sales_dbo_invoices");
        await handler.GetServiceDocumentAsync("https://gateway/odata/v4", user);
    }

    [Fact]
    public void ODataCsdlGenerator_MultiLineDescriptions_EncodesNewlinesAndTabsAsEntityReferences_ForExcelCompatibility()
    {
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "dbo", "notes"),
            Table = new Table
            {
                SchemaName = "dbo",
                TableName = "notes",
                Description = "**Protobuf-Quelle:** `protos/v1`\n**Go-Modell:** `conf.Note`",
                LongDescription = "Line 1\r\n\tTabbed Line 2\r\nLine 3"
            },
            PrimaryKeyColumns = ["id"],
            Columns =
            [
                new TableColumn
                {
                    ColumnName = "id",
                    DataType = "integer",
                    Description = "Primary identifier.\nSecond line explanation.",
                    LongDescription = "Detailed description with\ttab and\nnewline."
                }
            ]
        };

        var xml = ODataCsdlGenerator.GenerateMetadataXml([table]);

        // Must not contain raw unescaped newlines in attributes
        xml.ShouldNotContain("String=\"**Protobuf-Quelle:** `protos/v1`\n");
        xml.ShouldNotContain("String=\"Line 1\r\n");

        // Must contain entity references
        xml.ShouldContain("&#10;");
        xml.ShouldContain("&#9;");
        xml.ShouldContain("String=\"**Protobuf-Quelle:** `protos/v1`&#10;**Go-Modell:** `conf.Note`\"");
        xml.ShouldContain("String=\"Line 1&#10;&#9;Tabbed Line 2&#10;Line 3\"");

        // Must still be well-formed XML parseable by System.Xml.Linq
        var xDoc = System.Xml.Linq.XDocument.Parse(xml);
        xDoc.Root.ShouldNotBeNull();
    }

    [Theory]
    [InlineData("Simple text", "Simple text")]
    [InlineData("Line1\nLine2", "Line1&#10;Line2")]
    [InlineData("Line1\r\nLine2", "Line1&#10;Line2")]
    [InlineData("Col1\tCol2", "Col1&#9;Col2")]
    [InlineData("<tag attr=\"val\"> & 'quote'", "&lt;tag attr=&quot;val&quot;&gt; &amp; &apos;quote&apos;")]
    public void ODataCsdlGenerator_EscapeAttribute_ProperlyEscapesAllSpecialCharacters(string input, string expected)
    {
        var result = ODataCsdlGenerator.EscapeAttribute(input);
        result.ShouldBe(expected);
    }

    [Fact]
    public async Task ODataHandler_GetMetadataCsdlAsync_UsesFastPathWithoutPerTableAudit_AndCachesResult()
    {
        var sampleTable = CreateSampleTable();
        var metadataRepo = new InMemoryTableMetadataRepository(sampleTable);
        var logger = NullLogger<ODataHandler>.Instance;
        var memoryCache = new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions());

        var decision = TableAccessDecision.Allowed(
            sampleTable.Identifier,
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true);

        var execService = new StubGatewayExecutionService();
        var enforcerCalls = 0;
        var policyEnforcer = PolicyOf(m => { enforcerCalls++; return m.Identifier == sampleTable.Identifier ? decision : TableAccessDecision.Denied(m.Identifier, "Denied"); });

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger, memoryCache: memoryCache, policyEnforcer: policyEnforcer);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-12345678-500"), new Claim("tenant", "sales")], "TestAuth"));

        // First call: resolves via policy enforcer without execution-path per-table audit
        var xml1 = await handler.GetMetadataCsdlAsync(principal);
        xml1.ShouldContain("EntityType Name=\"sales_dbo_invoices\"");

        enforcerCalls.ShouldBe(1);
        execService.MetadataAccessCalls.Count.ShouldBe(0);

        // Second call: served directly from IMemoryCache without re-evaluating access
        var xml2 = await handler.GetMetadataCsdlAsync(principal);
        xml2.ShouldBe(xml1);

        // Verify EnforceAsync was NOT called a second time
        enforcerCalls.ShouldBe(1);
    }

    [Fact]
    public async Task ODataHandler_GetServiceDocumentAsync_UsesFastPathWithoutPerTableAudit_AndCachesResult()
    {
        var sampleTable = CreateSampleTable();
        var metadataRepo = new InMemoryTableMetadataRepository(sampleTable);
        var logger = NullLogger<ODataHandler>.Instance;
        var memoryCache = new Microsoft.Extensions.Caching.Memory.MemoryCache(new Microsoft.Extensions.Caching.Memory.MemoryCacheOptions());

        var decision = TableAccessDecision.Allowed(
            sampleTable.Identifier,
            new Dictionary<string, ColumnAccessLevel>(),
            hasUnconstrainedColumnAllow: true);

        var execService = new StubGatewayExecutionService();
        var enforcerCalls = 0;
        var policyEnforcer = PolicyOf(m => { enforcerCalls++; return m.Identifier == sampleTable.Identifier ? decision : TableAccessDecision.Denied(m.Identifier, "Denied"); });

        var handler = ODataHandlerTestFactory.Create(metadataRepo, execService, logger, memoryCache: memoryCache, policyEnforcer: policyEnforcer);
        var principal = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.PrimarySid, "S-1-5-21-12345678-500"), new Claim("tenant", "sales")], "TestAuth"));

        // First call
        var doc1 = await handler.GetServiceDocumentAsync("https://gateway/odata/v4", principal);
        doc1.ShouldNotBeNull();

        enforcerCalls.ShouldBe(1);
        execService.MetadataAccessCalls.Count.ShouldBe(0);

        // Second call should hit the cache
        var doc2 = await handler.GetServiceDocumentAsync("https://gateway/odata/v4", principal);
        doc2.ShouldBeSameAs(doc1);

        // Still only 1 invocation to EnforceAsync
        enforcerCalls.ShouldBe(1);
    }

    private static DelegatingODataQueryPolicyEnforcer PolicyOf(Func<TableMetadata, TableAccessDecision> decide) =>
        new((_, m, _, _) => ValueTask.FromResult(decide(m)));
}


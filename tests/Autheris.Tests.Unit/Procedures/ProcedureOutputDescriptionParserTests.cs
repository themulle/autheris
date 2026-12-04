namespace Autheris.Tests.Unit.Procedures;

using System;
using System.Text.Json;
using Autheris.Application.Procedures.Services;
using Autheris.Application.Products;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

public sealed class ProcedureOutputDescriptionParserTests
{
    private static readonly JsonSerializerOptions WebJson = new(JsonSerializerDefaults.Web);
    [Fact]
    public void ParseYaml_OutputsDescription_IsAcceptedTrimmedSanitizedAndProjectedOntoColumns()
    {
        const string yaml = """
            name: get_orders
            data_source: erp
            procedure: dbo.usp_GetOrders
            result_table: dbo.orders
            referenced_tables:
              - dbo.orders
              - dbo.customers
            outputs:
              - name: order_id
                type: int
                description: "  Primary\norder\tidentifier  "
                source_table: dbo.orders
                source_column: id
              - name: customer_email
                type: varchar(255)
                description: Customer notification address
                source: dbo.customers.email
              - name: note
                type: nvarchar(200)
                description: "   "
              - raw_col
            """;

        var def = ProcedureDefinitionParser.ParseYaml(yaml, "get_orders", allowRlsNone: false, maxTimeoutSeconds: 60);

        def.DeclaredOutputs.ShouldBe(["order_id", "customer_email", "note", "raw_col"]);
        def.DeclaredOutputDescriptions["order_id"].ShouldBe("Primary order identifier");
        def.DeclaredOutputDescriptions["customer_email"].ShouldBe("Customer notification address");
        def.DeclaredOutputDescriptions.ContainsKey("note").ShouldBeFalse();
        def.DeclaredOutputDescriptions.ContainsKey("raw_col").ShouldBeFalse();

        def.DeclaredOutputSources["order_id"].ShouldBe(new ResultColumnSource("dbo", "orders", "id"));
        def.DeclaredOutputSources["customer_email"].ShouldBe(new ResultColumnSource("dbo", "customers", "email"));

        var product = new DataProduct(
            Id: Guid.NewGuid(),
            Tenant: new TenantId("tenant-a"),
            Schema: "sales",
            Name: "get_orders",
            Kind: DataProductKind.Procedure,
            Definition: "erp.dbo.usp_GetOrders",
            DefinitionHash: "hash-1",
            BaseObjects: [new TableIdentifier("erp", "dbo", "usp_GetOrders")],
            Columns: [],
            CreatedBy: new Sid("S-1-5-21-1"),
            Authority: ProductCreatorAuthority.DataProductAdmin,
            Status: DataProductStatus.Active,
            ManagedBy: "Git",
            Load: LoadSettings.Default,
            Limits: ProductLimits.Default,
            Description: "Orders procedure",
            OwnerGroupSid: new Sid("S-1-5-21-2"),
            Visibility: CatalogVisibilityMode.Open);

        var projected = ProductCatalogProjector.Project(
            product,
            loadedAt: null,
            now: new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero),
            procedure: def);

        projected.Columns.Single(c => c.ColumnName == "order_id").Description.ShouldBe("Primary order identifier");
        projected.Columns.Single(c => c.ColumnName == "customer_email").Description.ShouldBe("Customer notification address");
        projected.Columns.Single(c => c.ColumnName == "note").Description.ShouldBeNull();
        projected.Columns.Single(c => c.ColumnName == "raw_col").Description.ShouldBeNull();
    }

    [Fact]
    public void ParseYaml_OutputsUnknownKey_IsStillRejectedWithAllowedKeyList()
    {
        const string yaml = """
            name: get_orders
            procedure: dbo.usp_GetOrders
            outputs:
              - name: order_id
                type: int
                description: Valid description
                bogus_key: nope
            """;

        var ex = Should.Throw<FormatException>(() =>
            ProcedureDefinitionParser.ParseYaml(yaml, "get_orders", allowRlsNone: false, maxTimeoutSeconds: 60));

        ex.Message.ShouldContain("bogus_key");
        ex.Message.ShouldContain("description");
    }

    [Fact]
    public void ParseYaml_OutputsNonScalarDescription_IsRejected()
    {
        const string yaml = """
            name: get_orders
            procedure: dbo.usp_GetOrders
            outputs:
              - name: order_id
                type: int
                description:
                  nested: value
            """;

        Should.Throw<FormatException>(() =>
            ProcedureDefinitionParser.ParseYaml(yaml, "get_orders", allowRlsNone: false, maxTimeoutSeconds: 60));
    }

    [Fact]
    public void ProcedureDefinition_DeserializesPersistedJsonWithoutDeclaredOutputDescriptions()
    {
        const string legacyJson = """
            {
              "name": "legacy_proc",
              "summary": "Legacy summary",
              "procedureName": "dbo.usp_Legacy",
              "mode": 0,
              "dataSource": "erp",
              "parameters": [],
              "contextBindings": [],
              "rlsMode": 0,
              "resultTable": "dbo.orders",
              "clearedResultColumns": [],
              "requiredRoles": [],
              "timeoutSeconds": 30,
              "declaredOutputs": ["order_id"]
            }
            """;

        var deserialized = JsonSerializer.Deserialize<ProcedureDefinition>(legacyJson, WebJson);

        deserialized.ShouldNotBeNull();
        deserialized!.DeclaredOutputDescriptions.ShouldNotBeNull();
        deserialized.DeclaredOutputDescriptions.ShouldBeEmpty();
        deserialized.DeclaredOutputs.ShouldBe(["order_id"]);
    }
}

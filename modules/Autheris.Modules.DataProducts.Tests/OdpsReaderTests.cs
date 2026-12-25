namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common.Yaml;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Odps;
using Shouldly;

public sealed class OdpsReaderTests
{
    private const string Marker = "SECRETMARKER";

    private static readonly DocumentReadOptions Default = new();

    public static IEnumerable<object[]> OfficialExamples() => FixtureFiles.ExampleCases("odps");

    [Theory]
    [MemberData(nameof(OfficialExamples))]
    public void Official_examples_are_read(string file)
    {
        var yaml = FixtureFiles.Read(file);

        var result = OdpsReader.Read(yaml, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray()));

        result.Product.ApiVersion.ShouldBe("v1.1.0");
        result.Product.Id.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public void The_customer_example_keeps_ports_and_links()
    {
        var yaml = FixtureFiles.Read("odps/examples/customer-data-product.odps.yaml");

        var product = OdpsReader.Read(yaml, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray())).Product;

        product.OutputPorts.ShouldNotBeEmpty();
        product.OutputPorts.ShouldAllBe(p => p.Name.Length > 0);
        product.Name.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Official_examples_with_custom_properties_are_refused_until_the_keys_are_listed()
    {
        var yaml = FixtureFiles.Read("odps/examples/vendor-custom-properties.odps.yaml");

        Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, FixtureFiles.Options())).Code.ShouldBe(DocumentRejection.UnknownCustomProperty);
        Should.NotThrow(() => OdpsReader.Read(yaml, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray())));
    }

    [Fact]
    public void A_v1_1_0_product_with_the_autheris_controls_is_read()
    {
        var yaml = Product(extra: """
            name: orders
            domain: sales
            status: active
            deprecated: true
            customProperties:
              - property: autheris_schema
                value: sales
              - property: autheris_replacementProduct
                value: sales.orders_v2
              - property: autheris_sunsetAt
                value: 2027-06-30
            outputPorts:
              - name: main
                version: 1.0.0
                contractId: c-1
                inputContracts:
                  - id: c-0
                    version: 1.0.0
            """);

        var product = OdpsReader.Read(yaml, Default).Product;

        product.Name.ShouldBe("orders");
        product.Status.ShouldBe(DocumentStatus.Active);
        product.Deprecated.ShouldBeTrue();
        product.Controls.ProductSchema.ShouldBe("sales");
        product.Controls.ReplacementProduct.ShouldBe("sales.orders_v2");
        product.Controls.SunsetAt.ShouldBe(new DateTimeOffset(2027, 6, 30, 0, 0, 0, TimeSpan.Zero));
        var port = product.OutputPorts.ShouldHaveSingleItem();
        port.ContractId.ShouldBe("c-1");
        port.InputContracts.ShouldHaveSingleItem().Id.ShouldBe("c-0");
    }

    [Fact]
    public void A_v1_0_0_product_is_read_and_requires_status_and_port_versions()
    {
        var yaml = Product(version: "v1.0.0", extra: """
            status: draft
            inputPorts:
              - name: in
                version: 1.0.0
                contractId: c-0
            outputPorts:
              - name: out
                version: 1.0.0
            """);

        var product = OdpsReader.Read(yaml, Default).Product;

        product.ApiVersion.ShouldBe("v1.0.0");
        product.Status.ShouldBe(DocumentStatus.Draft);
        product.InputPorts.ShouldHaveSingleItem().ContractId.ShouldBe("c-0");

        Reject(Product(version: "v1.0.0"), DocumentRejection.MissingField, "$.status");
        Reject(Product(version: "v1.0.0", extra: "status: draft\noutputPorts:\n  - name: out"), DocumentRejection.MissingField, "$.outputPorts[0].version");
        Reject(Product(version: "v1.0.0", extra: "status: draft\ninputPorts:\n  - name: in\n    version: 1"), DocumentRejection.MissingField, "$.inputPorts[0].contractId");
        Should.NotThrow(() => OdpsReader.Read(Product(extra: "outputPorts:\n  - name: out"), Default));
    }

    [Theory]
    [InlineData("deprecated: true", "$")]
    [InlineData("type: x", "$")]
    [InlineData("synonyms:\n  - synonym: a", "$")]
    [InlineData("context:\n  instructions: i", "$")]
    [InlineData("outputPorts:\n  - name: o\n    version: 1\n    id: x", "$.outputPorts[0]")]
    [InlineData("outputPorts:\n  - name: o\n    version: 1\n    deprecated: true", "$.outputPorts[0]")]
    [InlineData("outputPorts:\n  - name: o\n    version: 1\n    context:\n      instructions: i", "$.outputPorts[0]")]
    [InlineData("customProperties:\n  - property: p\n    value: 1\n    vendor: v", "$.customProperties[0]")]
    [InlineData("customProperties:\n  - id: i\n    property: p\n    value: 1", "$.customProperties[0]")]
    [InlineData("authoritativeDefinitions:\n  - id: i\n    url: https://example.org/a\n    type: t", "$.authoritativeDefinitions[0]")]
    [InlineData("support:\n  - id: i\n    channel: c\n    url: https://example.org/a", "$.support[0]")]
    [Trait("Category", "Security")]
    public void Fields_of_v1_1_0_are_refused_in_a_v1_0_0_document(string extra, string path)
    {
        var yaml = Product(version: "v1.0.0", extra: "status: active\n" + extra);

        var ex = Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, FixtureFiles.Options("p")));

        ex.Code.ShouldBe(DocumentRejection.UnknownField);
        ex.Path.ShouldBe(path);
        Should.NotThrow(() => OdpsReader.Read(Product(extra: extra), FixtureFiles.Options("p")));
    }

    [Theory]
    [InlineData("v0.9.0")]
    [InlineData("v1.2.0")]
    [InlineData("v2.0.0")]
    [InlineData("1.1.0")]
    [Trait("Category", "Security")]
    public void Other_api_versions_are_refused(string version)
    {
        Reject(Product(version: version), DocumentRejection.UnsupportedApiVersion, "$.apiVersion");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Wrong_kind_and_missing_required_fields_are_refused()
    {
        Reject(Product(kind: "DataContract"), DocumentRejection.UnsupportedKind, "$.kind");
        Reject(Product(without: "id: p-1"), DocumentRejection.MissingField, "$.id");
        Reject(Product(without: "kind: DataProduct"), DocumentRejection.MissingField, "$.kind");
        Reject("- a\n", DocumentRejection.NotAMapping, "$");
    }

    [Theory]
    [InlineData("bogus: 1", "$")]
    [InlineData("description:\n  purpose: p\n  bogus: 1", "$.description")]
    [InlineData("inputPorts:\n  - name: i\n    bogus: 1", "$.inputPorts[0]")]
    [InlineData("outputPorts:\n  - name: o\n    bogus: 1", "$.outputPorts[0]")]
    [InlineData("outputPorts:\n  - name: o\n    inputContracts:\n      - id: a\n        version: 1\n        bogus: 1", "$.outputPorts[0].inputContracts[0]")]
    [InlineData("outputPorts:\n  - name: o\n    sbom:\n      - url: https://example.org/s\n        bogus: 1", "$.outputPorts[0].sbom[0]")]
    [InlineData("managementPorts:\n  - name: m\n    content: c\n    bogus: 1", "$.managementPorts[0]")]
    [InlineData("support:\n  - channel: c\n    url: https://example.org/a\n    bogus: 1", "$.support[0]")]
    [InlineData("team:\n  name: n\n  bogus: 1", "$.team")]
    [InlineData("team:\n  members:\n    - username: u\n      bogus: 1", "$.team.members[0]")]
    [InlineData("tags: [a]\nbogus: 1", "$")]
    [Trait("Category", "Security")]
    public void Unknown_fields_reject_the_document_at_every_level(string extra, string path)
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(Product(extra: extra), Default));

        ex.Code.ShouldBe(DocumentRejection.UnknownField);
        ex.Path.ShouldBe(path);
    }

    [Theory]
    [InlineData("autheris_schema", "Sales", "$")]
    [InlineData("autheris_replacementProduct", "orders", "$")]
    [InlineData("autheris_replacementProduct", "a.b.c", "$")]
    [InlineData("autheris_sunsetAt", "tomorrow", "$")]
    [InlineData("autheris_sunsetAt", "2027-13-40", "$")]
    [InlineData("autheris_sunsetAt", "2027-06-30T10:00:00", "$")]
    [Trait("Category", "Security")]
    public void Product_controls_of_the_wrong_shape_reject_the_document(string key, string value, string level)
    {
        _ = level;
        var yaml = Product(extra: $"customProperties:\n  - property: {key}\n    value: \"{value}\"");

        Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.InvalidCustomPropertyValue);
    }

    [Theory]
    [InlineData("autheris_enforcement", "BLOCK")]
    [InlineData("autheris_protectionClass", "SECRET")]
    [InlineData("autheris_resultMaxAgeMinutes", "5")]
    [Trait("Category", "Security")]
    public void Contract_and_table_controls_are_misplaced_in_a_product(string key, string value)
    {
        var yaml = Product(extra: $"customProperties:\n  - property: {key}\n    value: {value}");

        Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.MisplacedCustomProperty);
    }

    [Theory]
    [InlineData("autheris_unknown")]
    [InlineData("autheris_Schema")]
    [InlineData("lwe_unlisted")]
    [Trait("Category", "Security")]
    public void Unknown_and_unlisted_custom_property_keys_reject_the_document(string key)
    {
        var yaml = Product(extra: $"customProperties:\n  - property: {key}\n    value: 1");

        var ex = Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, FixtureFiles.Options("lwe_listed")));

        ex.Code.ShouldBe(DocumentRejection.UnknownCustomProperty);
        ex.Message.ShouldNotContain(key);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Autheris_controls_in_ports_reject_the_document()
    {
        var yaml = Product(extra: "outputPorts:\n  - name: o\n    customProperties:\n      - property: autheris_schema\n        value: sales");

        Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.MisplacedCustomProperty);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Team_ports_and_sbom_are_dropped_with_findings_and_never_reach_the_model()
    {
        var yaml = Product(extra: $"""
            team:
              name: {Marker}-team
              members:
                - username: {Marker}-alice
            managementPorts:
              - name: {Marker}-m
                content: discoverability
                url: https://example.org/{Marker}
            outputPorts:
              - name: o
                sbom:
                  - type: spdx
                    url: https://example.org/{Marker}-sbom
            """);

        var result = OdpsReader.Read(yaml, Default);

        result.Findings.Select(f => f.Code).Order().ShouldBe([DocumentFindingCode.IgnoredTeam, DocumentFindingCode.IgnoredPortDetails, DocumentFindingCode.IgnoredPortDetails]);
        JsonSerializer.Serialize(result).ShouldNotContain(Marker);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Links_must_be_https_or_mailto_without_credentials()
    {
        foreach (var url in new[] { "http://example.org/a", "javascript:alert(1)", "https://u:p@example.org/a", "file:///etc/passwd" })
        {
            var yaml = Product(extra: $"support:\n  - channel: c\n    url: \"{url}\"");
            Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.InvalidValue, url);
        }

        Should.NotThrow(() => OdpsReader.Read(Product(extra: "support:\n  - channel: mail\n    url: mailto:team@example.org"), Default));
    }

    [Theory]
    [InlineData("status: live")]
    [InlineData("status: [active]")]
    [Trait("Category", "Security")]
    public void Unknown_status_is_refused(string line)
    {
        Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(Product(extra: line), Default));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Errors_never_repeat_keys_or_values_taken_from_the_document()
    {
        string[] hostile =
        [
            $"{Marker}: 1",
            $"status: {Marker}",
            $"outputPorts:\n  - name: {Marker}\n    {Marker}: 1",
            $"customProperties:\n  - property: autheris_{Marker}\n    value: 1",
            $"customProperties:\n  - property: {Marker}\n    value: 1",
            $"support:\n  - channel: c\n    url: https://{Marker}@example.org",
        ];

        foreach (var extra in hostile)
        {
            var ex = Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(Product(extra: extra), Default));
            ex.ToString().ShouldNotContain(Marker);
            ex.Path.ShouldNotContain(Marker);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Yaml_level_refusals_surface_as_invalid_yaml()
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdpsReader.Read("a: 1\n---\nb: 2\n", Default));

        ex.Code.ShouldBe(DocumentRejection.InvalidYaml);
        ex.YamlError.ShouldBe(StrictYamlError.MultipleDocuments);
    }

    [Fact]
    public void Reading_is_deterministic_for_the_same_input()
    {
        var yaml = FixtureFiles.Read("odps/examples/customer-data-product.odps.yaml");
        var options = FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray());

        var first = JsonSerializer.Serialize(OdpsReader.Read(yaml, options));

        JsonSerializer.Serialize(OdpsReader.Read(yaml, options)).ShouldBe(first);
        JsonSerializer.Serialize(OdpsReader.Read(Encoding.UTF8.GetBytes(yaml), options)).ShouldBe(first);
    }

    private static string Product(string version = "v1.1.0", string kind = "DataProduct", string extra = "", string? without = null)
    {
        var lines = new List<string> { $"apiVersion: {version}", $"kind: {kind}", "id: p-1" };
        if (without is not null)
        {
            lines.RemoveAll(l => l == without);
        }

        var text = string.Join('\n', lines) + "\n";
        return extra.Length == 0 ? text : text + extra.TrimEnd() + "\n";
    }

    private static void Reject(string yaml, DocumentRejection code, string path)
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdpsReader.Read(yaml, Default));

        ex.Code.ShouldBe(code);
        ex.Path.ShouldBe(path);
    }
}

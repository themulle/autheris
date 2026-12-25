namespace Autheris.Modules.DataProducts.Tests.Glossaries;

using System;
using System.Linq;
using Autheris.Application.Common.Yaml;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Glossaries;
using Autheris.Modules.DataProducts.Odcs;
using Shouldly;

public sealed class GlossaryReaderTests
{
    internal const string Head = "apiVersion: autheris.glossary/v1\nkind: Glossary\nid: Enterprise-Glossary\nversion: 1.0.0\nconcepts:\n";

    private static GlossaryReadResult Read(string concepts) => GlossaryReader.Read(Head + concepts, DocumentReadOptions.From(new DataProductsModuleOptions()));

    private static DocumentRejectedException Refused(string concepts) => Should.Throw<DocumentRejectedException>(() => Read(concepts));

    [Fact]
    public void A_glossary_is_read_with_every_field()
    {
        var result = Read("""
              - id: crane_position
                status: confirmed
                domain: machine_data
                prefLabel: { de: Kranposition, EN: Crane Position }
                altLabel: [Kranstandort, GPS-Position, kranstandort]
                hiddenLabel: [gps_pos]
                definition: { de: "Gemeldeter Standort." }
                broader: position
                related: [geofence]
              - { id: position, prefLabel: { de: Position } }
            """);

        (result.Glossary.Id, result.Glossary.Version, result.Glossary.Concepts.Count).ShouldBe(("enterprise-glossary", "1.0.0", 2));
        var concept = result.Glossary.Concepts[0];
        (concept.Id, concept.Status, concept.Domain, concept.Broader).ShouldBe(("crane_position", GlossaryTermStatus.Confirmed, "machine_data", "position"));
        concept.PrefLabel.ShouldBe(new Dictionary<string, string> { ["de"] = "Kranposition", ["en"] = "Crane Position" }, ignoreOrder: true);
        concept.AltLabel.ShouldBe(["Kranstandort", "GPS-Position"]);
        concept.HiddenLabel.ShouldBe(["gps_pos"]);
        concept.Definition["de"].ShouldBe("Gemeldeter Standort.");
        result.Glossary.Concepts[1].Status.ShouldBe(GlossaryTermStatus.Proposed);
        result.Findings.Select(f => (f.Code, f.Path)).ShouldBe([(DocumentFindingCode.UnknownTerm, "$.concepts[0].related")]);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("  - { id: a, prefLabel: { en: A } }\n  - { id: A, prefLabel: { en: B } }", DocumentRejection.DuplicateTerm, "$.concepts[1]")]
    [InlineData("  - { id: a, prefLabel: { en: Order } }\n  - { id: b, prefLabel: { en: order } }", DocumentRejection.DuplicatePreferredLabel, "$.concepts[1].prefLabel")]
    [InlineData("  - { id: a, prefLabel: { en: A }, broader: a }", DocumentRejection.BroaderCycle, "$.concepts[0].broader")]
    [InlineData("  - { id: x, prefLabel: { en: X }, broader: a }\n  - { id: a, prefLabel: { en: A }, broader: b }\n  - { id: b, prefLabel: { en: B }, broader: c }\n  - { id: c, prefLabel: { en: C }, broader: a }", DocumentRejection.BroaderCycle, "$.concepts[3].broader")]
    [InlineData("  - { id: a, prefLabel: { en: A }, broader: [b, c] }", DocumentRejection.WrongType, "$.concepts[0].broader")]
    [InlineData("  - { id: a, prefLabel: { en: A }, exactMatch: b }", DocumentRejection.UnknownField, "$.concepts[0]")]
    [InlineData("  - { id: a, prefLabel: { en: A }, status: approved }", DocumentRejection.InvalidStatus, "$.concepts[0].status")]
    [InlineData("  - { id: a, prefLabel: { en: A }, status: 1 }", DocumentRejection.InvalidStatus, "$.concepts[0].status")]
    [InlineData("  - { id: a }", DocumentRejection.MissingField, "$.concepts[0].prefLabel")]
    [InlineData("  - { id: a, prefLabel: { en: \"\\u200B\" } }", DocumentRejection.MissingField, "$.concepts[0].prefLabel")]
    [InlineData("  - { id: a, prefLabel: { not_a_language: A } }", DocumentRejection.InvalidValue, "$.concepts[0].prefLabel")]
    [InlineData("  - { id: \"a b\", prefLabel: { en: A } }", DocumentRejection.InvalidValue, "$.concepts[0].id")]
    [InlineData("  - &x { id: a, prefLabel: { en: A } }", DocumentRejection.InvalidYaml, "$")]
    public void A_document_that_breaks_a_rule_is_refused_as_a_whole(string concepts, DocumentRejection code, string path)
    {
        var refused = Refused(concepts);

        (refused.Code, refused.Path).ShouldBe((code, path));
    }

    [Fact]
    public void The_head_names_the_format_and_the_list_of_terms_is_required()
    {
        var options = new DocumentReadOptions();
        Should.Throw<DocumentRejectedException>(() => GlossaryReader.Read(Head.Replace("/v1", "/v2", StringComparison.Ordinal) + "  []", options)).Code.ShouldBe(DocumentRejection.UnsupportedApiVersion);
        Should.Throw<DocumentRejectedException>(() => GlossaryReader.Read(Head.Replace("kind: Glossary", "kind: DataContract", StringComparison.Ordinal) + "  []", options)).Code.ShouldBe(DocumentRejection.UnsupportedKind);
        Should.Throw<DocumentRejectedException>(() => GlossaryReader.Read(Head, options)).Path.ShouldBe("$.concepts");
        GlossaryReader.Read(Head + "  []", options).Glossary.Concepts.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_limits_of_the_yaml_reader_hold_and_a_long_chain_of_broader_terms_is_read()
    {
        Should.Throw<DocumentRejectedException>(() => GlossaryReader.Read(Head + "  []", new DocumentReadOptions { Limits = new StrictYamlLimits { MaxDocumentBytes = 10 } })).YamlError.ShouldNotBeNull();

        var chain = string.Join('\n', Enumerable.Range(0, 5000).Select(i => $"  - {{ id: t{i}, prefLabel: {{ en: Term {i} }}, broader: t{i + 1} }}"));
        Read(chain).Findings.Single().Path.ShouldBe("$.concepts[4999].broader");
    }

    [Fact]
    public void A_contract_binds_terms_roles_and_the_main_copy()
    {
        static OdcsContract Contract(string table, string column) => OdcsReader.Read(
            $$"""
            apiVersion: v3.2.0
            kind: DataContract
            id: orders
            version: 1.0.0
            schema:
              - name: orders
                customProperties: [{{table}}]
                properties:
                  - name: id
                    customProperties: [{{column}}]
            """,
            new DocumentReadOptions()).Contract;

        var schema = Contract(
            "{ property: autheris_terms, value: [sales_order] }, { property: autheris_tableRole, value: main }, { property: autheris_mainTable, value: orders }",
            "{ property: autheris_terms, value: [sales_order, order_id] }").Schema[0];
        schema.Controls.Terms.ShouldBe(["sales_order"]);
        (schema.Controls.TableRole, schema.Controls.MainTable).ShouldBe((GlossaryTableRole.Main, "orders"));
        schema.Properties[0].Controls.Terms.ShouldBe(["sales_order", "order_id"]);

        const string none = "";
        foreach (var (table, column, code) in new[]
        {
            (none, "{ property: autheris_tableRole, value: main }", DocumentRejection.MisplacedCustomProperty),
            ("{ property: autheris_tableRole, value: backup }", none, DocumentRejection.InvalidCustomPropertyValue),
            ("{ property: autheris_tableRole, value: 0 }", none, DocumentRejection.InvalidCustomPropertyValue),
            ("{ property: autheris_terms, value: [a, A] }", none, DocumentRejection.InvalidCustomPropertyValue),
            ("{ property: autheris_terms, value: a }", none, DocumentRejection.InvalidCustomPropertyValue),
        })
        {
            Should.Throw<DocumentRejectedException>(() => Contract(table, column)).Code.ShouldBe(code);
        }
    }
}

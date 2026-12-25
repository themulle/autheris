namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json;
using Autheris.Application.Common.Yaml;
using Autheris.Domain.Security;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Odcs;
using Shouldly;

public sealed class OdcsReaderTests
{
    private const string Marker = "SECRETMARKER";

    private static readonly DocumentReadOptions Default = new();

    public static IEnumerable<object[]> OfficialExamples() => FixtureFiles.ExampleCases("odcs");

    [Theory]
    [MemberData(nameof(OfficialExamples))]
    public void Official_examples_of_the_supported_versions_are_read(string file)
    {
        var yaml = AdaptClassifications(FixtureFiles.Read(file), file);
        var version = ((YamlScalar)((YamlMapping)StrictYamlReader.Read(yaml, FixtureFiles.Options().Limits)).Entries.First(e => e.Key == "apiVersion").Value).Value;
        var options = FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray());

        if (version is "v3.2.0" or "v3.1.0")
        {
            var result = OdcsReader.Read(yaml, options);

            result.Contract.ApiVersion.ShouldBe(version);
            result.Contract.Id.ShouldNotBeNullOrWhiteSpace();
        }
        else
        {
            var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, options));
            ex.Code.ShouldBe(DocumentRejection.UnsupportedApiVersion);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_official_full_example_is_refused_as_published_for_its_classification_and_its_non_https_link()
    {
        var yaml = FixtureFiles.Read("odcs/examples/all/full-example.odcs.yaml");

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray())));

        ex.Code.ShouldBe(DocumentRejection.UnknownClassification);

        var withClass = yaml.Replace("classification: restricted", "classification: confidential", StringComparison.Ordinal);
        var link = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(withClass, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray())));
        link.Code.ShouldBe(DocumentRejection.InvalidValue);
        link.Path.ShouldEndWith(".url");
    }

    [Fact]
    public void The_full_official_example_keeps_the_fields_the_plan_needs()
    {
        var yaml = FullExample();
        var result = OdcsReader.Read(yaml, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray()));

        var contract = result.Contract;
        contract.Schema.ShouldNotBeEmpty();
        contract.Servers.ShouldNotBeEmpty();
        contract.Servers.ShouldAllBe(s => s.Name.Length > 0 && s.Type.Length > 0);
        contract.SlaProperties.ShouldNotBeEmpty();
        contract.Schema.SelectMany(s => s.Properties).ShouldAllBe(p => p.Name.Length > 0);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Official_examples_with_custom_properties_are_refused_until_the_keys_are_listed()
    {
        var yaml = FixtureFiles.Read("odcs/examples/custom-other-properties/custom-properties.odcs.yaml");

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options()));

        ex.Code.ShouldBe(DocumentRejection.UnknownCustomProperty);
        Should.NotThrow(() => OdcsReader.Read(yaml, FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray())));
    }

    [Fact]
    public void A_minimal_contract_is_read_with_its_typed_fields()
    {
        var result = OdcsReader.Read(
            """
            apiVersion: v3.2.0
            kind: DataContract
            id: c-1
            version: 1.2.0
            name: Orders
            domain: sales
            status: Active
            tags: [a, b]
            schema:
              - name: orders
                physicalName: ORDERS
                properties:
                  - name: id
                    logicalType: integer
                    primaryKey: true
                    primaryKeyPosition: 1
                    required: true
                  - name: email
                    logicalType: string
                    classification: pii
                    logicalTypeOptions:
                      maxLength: 120
            """,
            Default);

        var c = result.Contract;
        c.Id.ShouldBe("c-1");
        c.Version.ShouldBe("1.2.0");
        c.Name.ShouldBe("Orders");
        c.Domain.ShouldBe("sales");
        c.Status.ShouldBe(DocumentStatus.Active);
        c.Tags.ShouldBe(["a", "b"]);
        var table = c.Schema.ShouldHaveSingleItem();
        table.PhysicalName.ShouldBe("ORDERS");
        table.Properties[0].PrimaryKey.ShouldBeTrue();
        table.Properties[0].PrimaryKeyPosition.ShouldBe(1);
        table.Properties[0].Required.ShouldBeTrue();
        table.Properties[1].Classification.ShouldNotBeNull().Category.ShouldBe(DataCategory.Pii);
        table.Properties[1].LogicalTypeOptions["maxLength"].ShouldBe("120");
        result.Findings.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("v3.0.2")]
    [InlineData("v2.2.2")]
    [InlineData("v3.3.0")]
    [InlineData("3.2.0")]
    [InlineData("V3.2.0")]
    [Trait("Category", "Security")]
    public void Other_api_versions_are_refused(string version)
    {
        Reject(Contract(version: version), DocumentRejection.UnsupportedApiVersion, "$.apiVersion");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Wrong_kind_and_missing_required_fields_are_refused()
    {
        Reject(Contract(kind: "DataProduct"), DocumentRejection.UnsupportedKind, "$.kind");
        Reject(Contract(without: "kind: DataContract"), DocumentRejection.MissingField, "$.kind");
        Reject(Contract(without: "id: c-1"), DocumentRejection.MissingField, "$.id");
        Reject(Contract(without: "version: 1.0.0"), DocumentRejection.MissingField, "$.version");
        Reject(Contract(without: "apiVersion: v3.2.0"), DocumentRejection.MissingField, "$.apiVersion");
        Reject("- a\n- b\n", DocumentRejection.NotAMapping, "$");
        Reject("just text\n", DocumentRejection.NotAMapping, "$");
    }

    [Theory]
    [InlineData("proposed", DocumentStatus.Draft)]
    [InlineData("draft", DocumentStatus.Draft)]
    [InlineData("ACTIVE", DocumentStatus.Active)]
    [InlineData("deprecated", DocumentStatus.Deprecated)]
    [InlineData("retired", DocumentStatus.Retired)]
    public void Known_status_words_map(string text, DocumentStatus expected)
    {
        OdcsReader.Read(Contract(status: text), Default).Contract.Status.ShouldBe(expected);
    }

    [Theory]
    [InlineData("live")]
    [InlineData("active ")]
    [InlineData("in review")]
    [InlineData("")]
    [Trait("Category", "Security")]
    public void Unknown_status_words_are_refused(string text)
    {
        var yaml = Contract(status: "\"" + text + "\"");

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default));

        ex.Code.ShouldBeOneOf(DocumentRejection.InvalidStatus, DocumentRejection.MissingField);
    }

    [Fact]
    public void Status_is_required_in_v3_1_0_and_optional_in_v3_2_0()
    {
        Should.NotThrow(() => OdcsReader.Read(Contract(without: "status: active"), Default));
        Reject(Contract(version: "v3.1.0", without: "status: active"), DocumentRejection.MissingField, "$.status");
        Should.NotThrow(() => OdcsReader.Read(Contract(version: "v3.1.0"), Default));
    }

    [Theory]
    [InlineData("context: use with care", "$")]
    [InlineData("schema:\n  - name: t\n    deprecated: true", "$.schema[0]")]
    [InlineData("schema:\n  - name: t\n    synonyms:\n      - synonym: x", "$.schema[0]")]
    [InlineData("schema:\n  - name: t\n    context: x", "$.schema[0]")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        semanticType: measure", "$.schema[0].properties[0]")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        logicalType: vector", "$.schema[0].properties[0].logicalType")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        enum:\n          - value: x", "$.schema[0].properties[0]")]
    [InlineData("customProperties:\n  - property: p\n    value: 1\n    vendor: v", "$.customProperties[0]")]
    [InlineData("slaProperties:\n  - property: latency\n    value: 1\n    description: d\n    customProperties: []", "$.slaProperties[0]")]
    [Trait("Category", "Security")]
    public void Fields_of_the_newest_version_are_refused_in_v3_1_0(string extra, string path)
    {
        var yaml = Contract(version: "v3.1.0", extra: extra);

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options("p")));

        ex.Code.ShouldBeOneOf(DocumentRejection.UnknownField, DocumentRejection.InvalidValue);
        ex.Path.ShouldBe(path);
        Should.NotThrow(() => OdcsReader.Read(Contract(extra: extra), FixtureFiles.Options("p")));
    }

    [Theory]
    [InlineData("bogus: 1", "$")]
    [InlineData("description:\n  purpose: p\n  bogus: 1", "$.description")]
    [InlineData("servers:\n  - server: s\n    type: postgres\n    bogus: 1", "$.servers[0]")]
    [InlineData("servers:\n  - server: s\n    type: postgres\n    bucket: 1", "$.servers[0]")]
    [InlineData("schema:\n  - name: t\n    bogus: 1", "$.schema[0]")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        bogus: 1", "$.schema[0].properties[0]")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        logicalType: string\n        logicalTypeOptions:\n          bogus: 1", "$.schema[0].properties[0].logicalTypeOptions")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        logicalType: string\n        logicalTypeOptions:\n          maximum: 1", "$.schema[0].properties[0].logicalTypeOptions")]
    [InlineData("schema:\n  - name: t\n    properties:\n      - name: a\n        logicalType: string\n        properties:\n          - name: b", "$.schema[0].properties[0]")]
    [InlineData("schema:\n  - name: t\n    quality:\n      - type: text\n        bogus: 1", "$.schema[0].quality[0]")]
    [InlineData("schema:\n  - name: t\n    quality:\n      - type: text\n        mustBe: 1", "$.schema[0].quality[0]")]
    [InlineData("schema:\n  - name: t\n    relationships:\n      - from: a.b\n        to: c.d\n        bogus: 1", "$.schema[0].relationships[0]")]
    [InlineData("slaProperties:\n  - property: latency\n    value: 1\n    bogus: 1", "$.slaProperties[0]")]
    [InlineData("support:\n  - channel: c\n    bogus: 1", "$.support[0]")]
    [InlineData("price:\n  priceAmount: 1\n  bogus: 1", "$.price")]
    [InlineData("authoritativeDefinitions:\n  - url: https://example.org/a\n    type: t\n    bogus: 1", "$.authoritativeDefinitions[0]")]
    [InlineData("customProperties:\n  - property: p\n    value: 1\n    bogus: 1", "$.customProperties[0]")]
    [InlineData("team:\n  name: n\n  bogus: 1", "$.team")]
    [InlineData("roles:\n  - role: r\n    bogus: 1", "$.roles[0]")]
    [Trait("Category", "Security")]
    public void Unknown_fields_reject_the_document_at_every_level(string extra, string path)
    {
        var yaml = Contract(extra: extra);

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options("p")));

        ex.Code.ShouldBeOneOf(DocumentRejection.UnknownField, DocumentRejection.InvalidYaml);
        if (ex.Code == DocumentRejection.UnknownField)
        {
            ex.Path.ShouldBe(path);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Wrong_types_are_refused_with_the_path()
    {
        Reject(Contract(extra: "schema: nope"), DocumentRejection.WrongType, "$.schema");
        Reject(Contract(extra: "schema:\n  - nope"), DocumentRejection.NotAMapping, "$.schema[0]");
        Reject(Contract(extra: "schema:\n  - name: t\n    properties:\n      - name: a\n        required: maybe"), DocumentRejection.WrongType, "$.schema[0].properties[0].required");
        Reject(Contract(extra: "schema:\n  - name: t\n    properties:\n      - name: a\n        primaryKeyPosition: first"), DocumentRejection.WrongType, "$.schema[0].properties[0].primaryKeyPosition");
        Reject(Contract(extra: "tags:\n  - [a]"), DocumentRejection.WrongType, "$.tags[0]");
        Reject(Contract(extra: "schema:\n  - properties: []"), DocumentRejection.MissingField, "$.schema[0].name");
        Reject(Contract(extra: "description: plain"), DocumentRejection.NotAMapping, "$.description");
    }

    [Theory]
    [InlineData("PII", DataCategory.Pii, null)]
    [InlineData("pii_special", DataCategory.PiiSpecial, null)]
    [InlineData("Financial", DataCategory.Financial, null)]
    [InlineData("CREDENTIALS", DataCategory.Credentials, null)]
    [InlineData("public", null, ProtectionClass.Public)]
    [InlineData("Internal", null, ProtectionClass.Internal)]
    [InlineData("CONFIDENTIAL", null, ProtectionClass.Confidential)]
    [InlineData("secret", null, ProtectionClass.Secret)]
    public void Classification_vocabulary_is_accepted_without_regard_to_case(string text, DataCategory? category, ProtectionClass? protection)
    {
        var property = OdcsReader.Read(WithClassification(text), Default).Contract.Schema[0].Properties[0];

        property.Classification.ShouldNotBeNull();
        property.Classification.Category.ShouldBe(category);
        property.Classification.ProtectionClass.ShouldBe(protection);
    }

    [Theory]
    [InlineData("sensitive")]
    [InlineData("personal_data")]
    [InlineData("pii ")]
    [InlineData("PII,FINANCIAL")]
    [InlineData("PII FINANCIAL")]
    [InlineData("restricted")]
    [InlineData("none")]
    [InlineData("")]
    [Trait("Category", "Security")]
    public void Unknown_classifications_and_synonyms_are_refused(string text)
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(WithClassification("\"" + text + "\""), Default));

        ex.Code.ShouldBe(DocumentRejection.UnknownClassification);
        ex.Path.ShouldBe("$.schema[0].properties[0].classification");
    }

    [Fact]
    public void A_classification_is_not_allowed_to_be_a_list()
    {
        var yaml = Contract(extra: "schema:\n  - name: t\n    properties:\n      - name: a\n        classification: [pii, financial]");

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.WrongType);
    }

    [Fact]
    public void Autheris_controls_are_read_with_their_types()
    {
        var yaml = Contract(extra: """
            customProperties:
              - property: autheris_enforcement
                value: block
              - property: autheris_resultMaxAgeMinutes
                value: 90
              - property: lwe_owner
                value: team-a
              - property: lwe_shape
                value: {a: [1, 2]}
            schema:
              - name: t
                customProperties:
                  - property: autheris_protectionClass
                    value: confidential
                  - property: autheris_minGroupSize
                    value: 10
                  - property: autheris_nonPersonal
                    value: true
                    description: Technical counter without a person reference
                  - property: autheris_requiredFilterColumns
                    value: [tenant_id, region]
                  - property: autheris_enforcement
                    value: WARN
                  - property: autheris_objectKind
                    value: METRIC_VIEW
                  - property: autheris_indexes
                    value: ["id", "a,b"]
                  - property: autheris_logicalTable
                    value: sales.orders
                  - property: autheris_hierarchies
                    value:
                      - name: geo
                        levels: [country, region, city]
                properties:
                  - name: ssn
                    customProperties:
                      - property: autheris_maskingRule
                        value: partial_mask
            """);

        var contract = OdcsReader.Read(yaml, FixtureFiles.Options("lwe_owner", "lwe_shape")).Contract;

        contract.Controls.Enforcement.ShouldBe(DocumentEnforcement.Block);
        contract.Controls.ResultMaxAgeMinutes.ShouldBe(90);
        contract.InformationalProperties.Select(p => (p.Key, p.Value)).ShouldBe([("lwe_owner", "team-a"), ("lwe_shape", "{\"a\":[\"1\",\"2\"]}")]);
        var table = contract.Schema.ShouldHaveSingleItem();
        table.Controls.ProtectionClass.ShouldBe(ProtectionClass.Confidential);
        table.Controls.MinGroupSize.ShouldBe(10);
        table.Controls.NonPersonal.ShouldBe(new NonPersonalDeclaration(true, "Technical counter without a person reference"));
        table.Controls.RequiredFilterColumns.ShouldBe(["tenant_id", "region"]);
        table.Controls.Enforcement.ShouldBe(DocumentEnforcement.Warn);
        table.Controls.ObjectKind.ShouldBe("METRIC_VIEW");
        table.Controls.Indexes.ShouldBe(["id", "a,b"]);
        table.Controls.LogicalTable.ShouldBe("sales.orders");
        table.Controls.Hierarchies.ShouldHaveSingleItem().Levels.ShouldBe(["country", "region", "city"]);
        table.Properties[0].Controls.MaskingRule.ShouldBe("PARTIAL_MASK");
    }

    [Theory]
    [InlineData("true", "")]
    [InlineData("false", "")]
    [InlineData("true", "description: \"  \"")]
    [InlineData("true", "description: \"\\u200B\\u202E\"")]
    [Trait("Category", "Security")]
    public void Non_personal_without_a_reason_rejects_the_document(string value, string description)
    {
        var yaml = Contract(extra: $"schema:\n  - name: t\n    customProperties:\n      - property: autheris_nonPersonal\n        value: {value}\n        {description}");

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default));

        (ex.Code, ex.Path).ShouldBe((DocumentRejection.MissingField, "$.schema[0].customProperties[0].description"));
    }

    [Theory]
    [InlineData("autheris_unknown")]
    [InlineData("autheris_protectionclass")]
    [InlineData("Autheris_enforcement")]
    [InlineData("AUTHERIS_MINGROUPSIZE")]
    [InlineData("autheris_")]
    [InlineData("autheris_schema ")]
    [InlineData("lwe_not_listed")]
    [InlineData("randomKey")]
    [Trait("Category", "Security")]
    public void Unknown_and_unlisted_custom_property_keys_reject_the_document(string key)
    {
        var yaml = Contract(extra: $"customProperties:\n  - property: \"{key}\"\n    value: 1");

        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options("lwe_listed")));

        ex.Code.ShouldBe(DocumentRejection.UnknownCustomProperty);
        ex.Path.ShouldBe("$.customProperties[0]");
        ex.Message.ShouldNotContain(key.Trim());
    }

    [Theory]
    [InlineData("autheris_protectionClass", "SECRET", "$")]
    [InlineData("autheris_minGroupSize", "5", "$")]
    [InlineData("autheris_maskingRule", "HMAC", "$")]
    [InlineData("autheris_resultMaxAgeMinutes", "5", "$.schema[0]")]
    [InlineData("autheris_schema", "sales", "$.schema[0]")]
    [InlineData("autheris_schema", "sales", "$")]
    [InlineData("autheris_enforcement", "BLOCK", "$.schema[0].properties[0]")]
    [Trait("Category", "Security")]
    public void Controls_at_the_wrong_level_reject_the_document(string key, string value, string level)
    {
        var entry = $"customProperties:\n  - property: {key}\n    value: {value}\n";
        var yaml = level switch
        {
            "$" => Contract(extra: entry),
            "$.schema[0]" => Contract(extra: "schema:\n  - name: t\n    " + entry.Replace("\n", "\n    ").TrimEnd()),
            _ => Contract(extra: "schema:\n  - name: t\n    properties:\n      - name: a\n        " + entry.Replace("\n", "\n        ").TrimEnd()),
        };

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.MisplacedCustomProperty);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Controls_in_places_without_controls_reject_the_document()
    {
        var yaml = Contract(extra: "servers:\n  - server: s\n    type: postgres\n    customProperties:\n      - property: autheris_enforcement\n        value: BLOCK");

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.MisplacedCustomProperty);
    }

    [Theory]
    [InlineData("autheris_protectionClass", "SENSITIVE")]
    [InlineData("autheris_protectionClass", "[SECRET]")]
    [InlineData("autheris_minGroupSize", "0")]
    [InlineData("autheris_minGroupSize", "-3")]
    [InlineData("autheris_minGroupSize", "1000001")]
    [InlineData("autheris_minGroupSize", "ten")]
    [InlineData("autheris_minGroupSize", "2.5")]
    [InlineData("autheris_nonPersonal", "yes")]
    [InlineData("autheris_nonPersonal", "\"true\"")]
    [InlineData("autheris_requiredFilterColumns", "tenant_id")]
    [InlineData("autheris_requiredFilterColumns", "[]")]
    [InlineData("autheris_requiredFilterColumns", "[a b]")]
    [InlineData("autheris_requiredFilterColumns", "[a, A]")]
    [InlineData("autheris_requiredFilterColumns", "[{a: b}]")]
    [InlineData("autheris_enforcement", "OFF")]
    [InlineData("autheris_enforcement", "off")]
    [InlineData("autheris_enforcement", "\"\"")]
    [InlineData("autheris_resultMaxAgeMinutes", "0")]
    [InlineData("autheris_resultMaxAgeMinutes", "525601")]
    [InlineData("autheris_objectKind", "\"bad kind\"")]
    [InlineData("autheris_indexes", "id")]
    [InlineData("autheris_logicalTable", "[a]")]
    [InlineData("autheris_hierarchies", "[{name: g}]")]
    [InlineData("autheris_hierarchies", "[{name: g, levels: [a]}]")]
    [InlineData("autheris_hierarchies", "[{name: g, levels: [a, b], extra: 1}]")]
    [InlineData("autheris_hierarchies", "[{name: g, levels: [a, b]}, {name: G, levels: [c, d]}]")]
    [Trait("Category", "Security")]
    public void Control_values_of_the_wrong_shape_reject_the_document(string key, string value)
    {
        var level = key == "autheris_enforcement" || key == "autheris_resultMaxAgeMinutes" ? "contract" : "object";
        var entry = $"- property: {key}\n  value: {value}";
        var yaml = level == "contract"
            ? Contract(extra: "customProperties:\n  " + entry.Replace("\n", "\n  "))
            : Contract(extra: "schema:\n  - name: t\n    customProperties:\n      " + entry.Replace("\n", "\n      "));

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.InvalidCustomPropertyValue);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_repeated_custom_property_key_rejects_the_document()
    {
        var yaml = Contract(extra: "customProperties:\n  - property: autheris_enforcement\n    value: WARN\n  - property: autheris_enforcement\n    value: BLOCK");
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.DuplicateCustomProperty);

        var foreign = Contract(extra: "customProperties:\n  - property: lwe_a\n    value: 1\n  - property: LWE_A\n    value: 2");
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(foreign, FixtureFiles.Options("lwe_a"))).Code.ShouldBe(DocumentRejection.DuplicateCustomProperty);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void An_oversized_informational_value_is_refused()
    {
        var yaml = Contract(extra: "customProperties:\n  - property: lwe_a\n    value: '" + new string('x', 9000) + "'");

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options("lwe_a"))).Code.ShouldBe(DocumentRejection.InvalidCustomPropertyValue);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Fields_that_disclose_base_objects_or_values_are_dropped_with_findings_and_never_reach_the_model()
    {
        var yaml = Contract(extra: $"""
            team:
              name: {Marker}-team
              members:
                - username: {Marker}-alice@example.org
                  role: owner
            roles:
              - role: {Marker}-role
                access: read
            servers:
              - server: s
                type: postgres
                roles:
                  - role: {Marker}-server-role
            schema:
              - name: t
                properties:
                  - name: a
                    logicalType: string
                    transformLogic: SELECT {Marker} FROM base_table
                    transformSourceObjects: [{Marker}_base]
                    transformDescription: {Marker} derived
                    encryptedName: {Marker}_enc
                    examples: [{Marker}-example]
                    enum:
                      - value: {Marker}-value
            dataProduct: {Marker}-product
            slaDefaultElement: {Marker}.col
            """);

        var result = OdcsReader.Read(yaml, Default);

        var codes = result.Findings.Select(f => f.Code).ToList();
        codes.ShouldContain(DocumentFindingCode.IgnoredTeam);
        codes.ShouldContain(DocumentFindingCode.IgnoredRoles);
        codes.ShouldContain(DocumentFindingCode.IgnoredTransformDetails);
        codes.ShouldContain(DocumentFindingCode.IgnoredExamples);
        codes.ShouldContain(DocumentFindingCode.IgnoredEnumValues);
        codes.ShouldContain(DocumentFindingCode.IgnoredDeprecatedField);
        codes.Count(c => c == DocumentFindingCode.IgnoredTeam).ShouldBe(1);
        codes.Count(c => c == DocumentFindingCode.IgnoredRoles).ShouldBe(1);
        JsonSerializer.Serialize(result).ShouldNotContain(Marker);
        result.Findings.ShouldAllBe(f => !f.Path.Contains(Marker));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Links_must_be_https_and_free_of_credentials()
    {
        foreach (var url in new[] { "http://example.org/a", "javascript:alert(1)", "file:///etc/passwd", "ftp://example.org/a", "https://user:pw@example.org/a", "//example.org/a", "example.org/a", "https://exa mple.org" })
        {
            var yaml = Contract(extra: $"authoritativeDefinitions:\n  - url: \"{url}\"\n    type: t");
            Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default)).Code.ShouldBe(DocumentRejection.InvalidValue, url);
        }

        var ok = Contract(extra: "authoritativeDefinitions:\n  - url: https://example.org/a?b=c\n    type: t\nsupport:\n  - channel: mail\n    url: mailto:team@example.org");
        OdcsReader.Read(ok, Default).Contract.AuthoritativeDefinitions.ShouldHaveSingleItem();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Quality_rules_keep_sql_as_text_and_flag_critical_ones()
    {
        var yaml = Contract(extra: """
            schema:
              - name: t
                quality:
                  - type: library
                    metric: nullValues
                    severity: critical
                    mustBeLessThan: 5
                    unit: percent
                  - type: sql
                    query: SELECT COUNT(*) FROM t
                    mustBeBetween: [1, 10]
                  - type: custom
                    engine: soda
                    implementation:
                      checks: [a]
                  - description: free text rule
                  - metric: rowCount
                    mustBeGreaterThan: 0
                    dimension: completeness
            """);

        var rules = OdcsReader.Read(yaml, Default).Contract.Schema[0].Quality;

        rules.Select(r => r.Type).ShouldBe(["library", "sql", "custom", "text", "library"]);
        rules[0].IsCritical.ShouldBeTrue();
        var op = rules[0].Operators.ShouldHaveSingleItem();
        op.Name.ShouldBe("mustBeLessThan");
        op.Values.ShouldBe(["5"]);
        rules[1].Query.ShouldBe("SELECT COUNT(*) FROM t");
        rules[1].Operators.ShouldHaveSingleItem().Values.ShouldBe(["1", "10"]);
        rules[2].Implementation.ShouldBe("{\"checks\":[\"a\"]}");
        rules[3].IsCritical.ShouldBeFalse();
    }

    [Theory]
    [InlineData("type: library\n        metric: bogus")]
    [InlineData("type: library")]
    [InlineData("type: sql")]
    [InlineData("type: custom\n        engine: soda")]
    [InlineData("type: text\n        metric: nullValues")]
    [InlineData("type: library\n        metric: rowCount\n        mustBeBetween: [1]")]
    [InlineData("type: library\n        metric: rowCount\n        mustBeGreaterThan: many")]
    [InlineData("type: nonsense")]
    [InlineData("dimension: nonsense")]
    [Trait("Category", "Security")]
    public void Invalid_quality_rules_are_refused(string rule)
    {
        var yaml = Contract(extra: "schema:\n  - name: t\n    quality:\n      - " + rule);

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default));
    }

    [Fact]
    public void Servers_keep_the_type_specific_fields_as_sorted_text()
    {
        var yaml = Contract(extra: "servers:\n  - server: prod\n    type: postgres\n    environment: production\n    host: db.example.org\n    port: 5432\n    database: d\n    schema: public");

        var server = OdcsReader.Read(yaml, Default).Contract.Servers.ShouldHaveSingleItem();

        server.Environment.ShouldBe("production");
        server.Settings.Keys.ShouldBe(["database", "host", "port", "schema"]);
        server.Settings["port"].ShouldBe("5432");
    }

    [Theory]
    [InlineData("v3.1.0", "port: ${DB_PORT}", false)]
    [InlineData("v3.2.0", "port: ${DB_PORT}", true)]
    [InlineData("v3.1.0", "type: teradata\n    host: h", false)]
    public void A_text_port_and_newer_server_types_need_the_newest_version(string version, string field, bool accepted)
    {
        var body = field.StartsWith("type:", StringComparison.Ordinal)
            ? $"servers:\n  - server: s\n    {field}"
            : $"servers:\n  - server: s\n    type: postgres\n    {field}";
        var yaml = Contract(version: version, extra: body);

        if (accepted)
        {
            Should.NotThrow(() => OdcsReader.Read(yaml, Default));
        }
        else
        {
            Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, Default));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Yaml_level_refusals_surface_as_invalid_yaml_with_the_reason()
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read($"apiVersion: &a v3.2.0\nkind: {Marker}\n", Default));

        ex.Code.ShouldBe(DocumentRejection.InvalidYaml);
        ex.YamlError.ShouldBe(StrictYamlError.Anchor);
        ex.Message.ShouldNotContain(Marker);

        var tooBig = new DocumentReadOptions { Limits = new StrictYamlLimits { MaxDocumentBytes = 10 } };
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Contract(), tooBig)).YamlError.ShouldBe(StrictYamlError.DocumentTooLarge);
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Encoding.UTF8.GetBytes(Contract()), tooBig)).YamlError.ShouldBe(StrictYamlError.DocumentTooLarge);
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(new byte[] { 0xFF, 0xFE }, Default)).YamlError.ShouldBe(StrictYamlError.InvalidEncoding);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Errors_never_repeat_keys_or_values_taken_from_the_document()
    {
        string[] hostile =
        [
            $"{Marker}: 1",
            $"schema:\n  - name: t\n    {Marker}: 1",
            $"schema:\n  - name: t\n    properties:\n      - name: {Marker}\n        {Marker}KEY: 1",
            $"schema:\n  - name: t\n    properties:\n      - name: {Marker}\n        classification: {Marker}",
            $"customProperties:\n  - property: {Marker}\n    value: 1",
            $"customProperties:\n  - property: autheris_{Marker}\n    value: 1",
            $"status: {Marker}",
            $"servers:\n  - server: {Marker}\n    type: {Marker}",
            $"authoritativeDefinitions:\n  - url: https://{Marker}@example.org\n    type: t",
            $"schema:\n  - name: t\n    properties:\n      - name: a\n        logicalType: {Marker}",
        ];

        foreach (var extra in hostile)
        {
            var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Contract(extra: extra), Default));
            ex.Message.ShouldNotContain(Marker);
            ex.Path.ShouldNotContain(Marker);
            ex.ToString().ShouldNotContain(Marker);
        }
    }

    [Fact]
    public void Reading_is_deterministic_for_the_same_input()
    {
        var yaml = FullExample();
        var options = FixtureFiles.Options(FixtureFiles.CustomPropertyKeys(yaml).ToArray());

        var first = JsonSerializer.Serialize(OdcsReader.Read(yaml, options));
        var second = JsonSerializer.Serialize(OdcsReader.Read(yaml, options));
        var bytes = JsonSerializer.Serialize(OdcsReader.Read(Encoding.UTF8.GetBytes(yaml), options));

        second.ShouldBe(first);
        bytes.ShouldBe(first);
    }

    [Fact]
    public void A_contract_with_nested_array_and_map_properties_is_read()
    {
        var yaml = Contract(extra: """
            schema:
              - name: t
                properties:
                  - name: tags
                    logicalType: array
                    items:
                      logicalType: string
                  - name: attrs
                    logicalType: map
                    map:
                      key:
                        logicalType: string
                      value:
                        logicalType: integer
                  - name: address
                    logicalType: object
                    properties:
                      - name: city
                        logicalType: string
            """);

        var props = OdcsReader.Read(yaml, Default).Contract.Schema[0].Properties;

        props[0].Items.ShouldNotBeNull().LogicalType.ShouldBe("string");
        props[1].MapKey.ShouldNotBeNull().LogicalType.ShouldBe("string");
        props[1].MapValue.ShouldNotBeNull().LogicalType.ShouldBe("integer");
        props[2].Properties.ShouldHaveSingleItem().Name.ShouldBe("city");
    }

    [Fact]
    public void Relationships_are_read_at_schema_and_property_level()
    {
        var yaml = Contract(extra: """
            schema:
              - name: orders
                relationships:
                  - type: foreignKey
                    from: [orders.customer_id, orders.region]
                    to: [customers.id, customers.region]
                properties:
                  - name: product_id
                    relationships:
                      - type: foreignKey
                        to: products.id
            """);

        var table = OdcsReader.Read(yaml, Default).Contract.Schema[0];

        table.Relationships.ShouldHaveSingleItem().From.Count.ShouldBe(2);
        table.Properties[0].Relationships.ShouldHaveSingleItem().To.ShouldBe(["products.id"]);

        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(
            Contract(extra: "schema:\n  - name: t\n    properties:\n      - name: a\n        relationships:\n          - from: t.a\n            to: u.b"),
            Default)).Code.ShouldBe(DocumentRejection.InvalidValue);
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(
            Contract(extra: "schema:\n  - name: t\n    relationships:\n      - from: [t.a, t.b]\n        to: [u.a]"),
            Default)).Code.ShouldBe(DocumentRejection.InvalidValue);
    }

    /// <summary>
    /// The published example uses the class <c>restricted</c> (not in the vocabulary) and a <c>jdbc:</c> link (not https); the tests read it
    /// with the nearest class and an https link.
    /// </summary>
    private static string AdaptClassifications(string yaml, string file) =>
        file.EndsWith("full-example.odcs.yaml", StringComparison.Ordinal) ? yaml.Replace("classification: restricted", "classification: confidential", StringComparison.Ordinal)
                .Replace("url: jdbc:postgresql://", "url: https://", StringComparison.Ordinal)
            : yaml;

    private static string FullExample() =>
        AdaptClassifications(FixtureFiles.Read("odcs/examples/all/full-example.odcs.yaml"), "full-example.odcs.yaml");

    private static string WithClassification(string value) =>
        Contract(extra: $"schema:\n  - name: t\n    properties:\n      - name: a\n        classification: {value}");

    private static string Contract(string version = "v3.2.0", string kind = "DataContract", string status = "active", string extra = "", string? without = null)
    {
        var lines = new List<string>
        {
            $"apiVersion: {version}",
            $"kind: {kind}",
            "id: c-1",
            "version: 1.0.0",
            $"status: {status}",
        };
        if (without is not null)
        {
            lines.Remove(without);
            lines.RemoveAll(l => l == without);
        }

        var text = string.Join('\n', lines) + "\n";
        return extra.Length == 0 ? text : text + extra.TrimEnd() + "\n";
    }

    private static void Reject(string yaml, DocumentRejection code, string path)
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options("p")));

        ex.Code.ShouldBe(code);
        ex.Path.ShouldBe(path);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_table_limit_and_the_node_limit_are_separate()
    {
        static string Tables(int count) => Contract(extra: "schema:\n" + string.Concat(Enumerable.Range(0, count).Select(i => $"  - name: t{i}\n    properties:\n      - {{name: a}}\n")));
        var options = DocumentReadOptions.From(new DataProductsModuleOptions());
        var few = DocumentReadOptions.From(new DataProductsModuleOptions { MaxTablesPerDocument = 3, MaxYamlNodesPerDocument = 100 });
        var nodes = DocumentReadOptions.From(new DataProductsModuleOptions { MaxYamlNodesPerDocument = 10 });

        OdcsReader.Read(Tables(2000), options).Contract.Schema.Count.ShouldBe(2000);
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Tables(2001), options)).Code.ShouldBe(DocumentRejection.TooManyTables);
        OdcsReader.Read(Tables(3), few).Contract.Schema.Count.ShouldBe(3);
        var refused = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Tables(4), few));
        (refused.Code, refused.Path).ShouldBe((DocumentRejection.TooManyTables, "$.schema"));
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Tables(4), nodes)).YamlError.ShouldBe(StrictYamlError.TooManyObjects);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_listed_prefix_accepts_its_keys_and_no_autheris_key()
    {
        static string With(string key) => Contract(extra: $"customProperties:\n  - property: {key}\n    value: x");
        var options = new DocumentReadOptions { InformationalCustomProperties = ["acme_*"] };

        OdcsReader.Read(With("acme_owner"), options).Contract.InformationalProperties.Single().Key.ShouldBe("acme_owner");
        foreach (var key in new[] { "acme_", "acmeowner", "ACME_owner", "other_key", "autheris_unknown" })
        {
            Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(With(key), options)).Code.ShouldBe(DocumentRejection.UnknownCustomProperty, key);
        }
    }

    private static string WithColumn(string body) => Contract(extra: "schema:\n  - name: t\n    properties:\n      - name: a\n" + body);

    [Fact]
    [Trait("Category", "Security")]
    public void A_column_has_a_category_and_its_own_class()
    {
        const string own = "        customProperties:\n          - property: autheris_columnProtectionClass\n            value: ";

        var column = OdcsReader.Read(WithColumn("        classification: pii\n" + own + "secret"), Default).Contract.Schema[0].Properties[0];
        (column.Classification!.Code, column.Controls.ColumnProtectionClass).ShouldBe(("PII", ProtectionClass.Secret));
        OdcsReader.Read(WithColumn("        classification: secret\n" + own + "secret"), Default).Contract.Schema.Count.ShouldBe(1);
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(WithColumn("        classification: internal\n" + own + "secret"), Default)).Code.ShouldBe(DocumentRejection.ConflictingClassification);
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Contract(extra: "schema:\n  - name: t\n    customProperties:\n      - property: autheris_columnProtectionClass\n        value: secret"), Default))
            .Code.ShouldBe(DocumentRejection.MisplacedCustomProperty);
        var unknown = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(WithColumn(own + "restricted"), Default));
        unknown.AllowedValues.ShouldBe(["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]);
    }

    [Fact]
    public void An_unknown_classification_names_the_allowed_values()
    {
        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(WithColumn("        classification: restricted"), Default));

        ex.AllowedValues.ShouldBe(["PII", "PII_SPECIAL", "FINANCIAL", "CREDENTIALS", "PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]);
        ex.Message.ShouldNotContain("restricted");
    }

    [Fact]
    public void A_link_to_a_definition_is_reported_as_not_stored()
    {
        var yaml = WithColumn("        authoritativeDefinitions:\n          - url: https://example.org/a\n            type: businessDefinition");

        OdcsReader.Read(yaml, Default).Findings.ShouldBe([new DocumentFinding(DocumentFindingCode.LinkNotStored, "$.schema[0].properties[0].authoritativeDefinitions")]);
    }

    [Theory]
    [InlineData("physicalName: \"\"")]
    [InlineData("physicalName: \"a\\nb\"")]
    [Trait("Category", "Security")]
    public void A_physical_name_is_usable_as_an_identifier(string field)
    {
        Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(Contract(extra: "schema:\n  - name: t\n    " + field), Default)).Path.ShouldBe("$.schema[0].physicalName");
    }
}

namespace Autheris.Modules.DataProducts.Tests.Export;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Export;
using Autheris.Modules.DataProducts.Odcs;
using Shouldly;

public sealed class OdcsExportWriterTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);
    private const string Secret = "SELECT secret_ssn FROM payroll.base_table";

    private static StoredContract Contract() => new(
        "contract-orders", "acme.sales.orders", "acme", "sales", "orders", "2.0.0", DataContractStatus.Active, ContractEnforcement.Block,
        [
            new StoredAssertion("table-rows", AssertionType.RowCount, null, "{\"description\":\"At least one row\"}", AssertionSeverity.Critical),
            new StoredAssertion("amount-sql", AssertionType.SqlExpression, "amount", "{\"description\":\"Amount is positive\",\"expression\":\"" + Secret + "\"}", AssertionSeverity.Critical),
            new StoredAssertion("ssn-nulls", AssertionType.Completeness, "ssn", "{\"description\":\"The ssn column is complete\"}", AssertionSeverity.Warning),
        ],
        "S-1", T0, T0, SourceContractId: "c-orders", MetadataJson: "{\"ownerTeam\":\"billing\",\"schemaColumns\":[\"id\",\"ssn\"]}");

    private static readonly ExportColumn Id = new("id", "bigint", "The order id");
    private static readonly ExportColumn Amount = new("amount", "numeric", null);
    private static readonly ExportColumn Ssn = new("ssn", "varchar", "A hidden \"identifier\"");

    private static string Export(bool admin, params ExportColumn[] columns) => OdcsExportWriter.Write(Contract(), "orders", columns, admin);

    private static string WithoutMarker(string yaml) =>
        yaml.Replace("customProperties:\n  - property: autheris_exportedFor\n    value: \"caller-scoped\"\n", string.Empty, StringComparison.Ordinal);

    [Fact]
    [Trait("Category", "Security")]
    public void A_column_the_caller_cannot_see_vanishes_with_its_rules_and_its_name()
    {
        var yaml = Export(false, Id, Amount);

        yaml.ShouldNotContain("ssn");
        yaml.ShouldNotContain("identifier");
        yaml.ShouldContain("name: \"id\"");
        yaml.ShouldContain("name: \"amount\"");
        yaml.ShouldContain("amount-sql");
        yaml.ShouldContain("table-rows");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Two_callers_with_different_visibility_get_documents_that_differ_only_in_what_they_may_see()
    {
        var narrow = Export(false, Id);
        var wide = Export(false, Id, Amount, Ssn);

        narrow.ShouldNotContain("amount");
        narrow.ShouldNotContain("ssn");
        wide.ShouldContain("ssn-nulls");
        wide.ShouldContain("amount-sql");
        narrow.ShouldContain("table-rows");
        wide.ShouldContain("table-rows");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_text_of_a_sql_rule_is_exported_to_a_product_administrator_only()
    {
        Export(false, Id, Amount).ShouldNotContain(Secret);
        Export(false, Id, Amount).ShouldNotContain("secret_ssn");
        Export(true, Id, Amount).ShouldContain(Secret);
        Export(true, Id, Amount).ShouldContain("type: sql");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Nothing_that_names_base_objects_servers_classes_or_definitions_is_exported()
    {
        var yaml = Export(true, Id, Amount, Ssn);

        foreach (var word in new[] { "servers", "server:", "classification", "transformLogic", "transformSourceObjects", "relationships", "roles", "team", "billing", "enforcement", "acme", "dataSource" })
        {
            yaml.ShouldNotContain(word);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Every_export_carries_the_fixed_marker_and_the_importer_refuses_it()
    {
        var yaml = Export(false, Id);

        yaml.ShouldContain("autheris_exportedFor");
        yaml.ShouldContain("\"caller-scoped\"");
        var ex = Should.Throw<DocumentRejectedException>(() => OdcsReader.Read(yaml, FixtureFiles.Options()));
        ex.Code.ShouldBe(DocumentRejection.UnknownCustomProperty);
    }

    [Fact]
    public void Without_the_marker_the_document_is_valid_ODCS_and_keeps_its_content()
    {
        var yaml = WithoutMarker(Export(true, Id, Amount, Ssn));

        var contract = OdcsReader.Read(yaml, FixtureFiles.Options()).Contract;

        contract.ApiVersion.ShouldBe("v3.2.0");
        contract.Id.ShouldBe("c-orders");
        contract.Version.ShouldBe("2.0.0");
        contract.Status.ShouldBe(DocumentStatus.Active);
        var table = contract.Schema.ShouldHaveSingleItem();
        table.Name.ShouldBe("orders");
        table.Properties.Select(p => p.Name).ShouldBe(["amount", "id", "ssn"]);
        table.Properties.Single(p => p.Name == "ssn").Description.ShouldBe("A hidden \"identifier\"");
        table.Quality.Single().Id.ShouldBe("table-rows");
        table.Properties.Single(p => p.Name == "amount").Quality.Single().Query.ShouldBe(Secret);
        table.Properties.Single(p => p.Name == "ssn").Quality.Single().IsCritical.ShouldBeFalse();
    }

    [Fact]
    public void The_id_of_a_column_rule_is_exported_as_its_name_because_the_standard_has_no_such_ids()
    {
        var contract = Contract() with { Assertions = [new StoredAssertion("id.not_null", AssertionType.Completeness, "id", "{\"description\":\"complete\"}", AssertionSeverity.Critical), new StoredAssertion("id.x#0123456789abcdef", AssertionType.Completeness, "id", "{\"name\":\"X check\"}", AssertionSeverity.Info)] };

        var rules = OdcsReader.Read(WithoutMarker(OdcsExportWriter.Write(contract, "orders", [Id], false)), FixtureFiles.Options()).Contract.Schema.Single().Properties.Single().Quality;

        rules.Select(r => (r.Id, r.Name, r.Description)).ShouldBe([(null, "id.not_null", "complete"), (null, "X check", "X check")]);
    }

    [Fact]
    public void Values_with_quotes_line_breaks_and_markup_cannot_break_the_document()
    {
        var contract = Contract() with { Version = "1.0.0-\"rc\": 1", SourceContractId = "a: b # c" };
        var yaml = WithoutMarker(OdcsExportWriter.Write(contract, "orders", [new ExportColumn("id", "x y", "line1\nline2: \"q\" - [z]")], false));

        var read = OdcsReader.Read(yaml, FixtureFiles.Options()).Contract;

        read.Version.ShouldBe("1.0.0-\"rc\": 1");
        read.Id.ShouldBe("a: b # c");
        read.Status.ShouldBe(DocumentStatus.Active);
        read.Schema.Single().Properties.Single().Description.ShouldBe("line1\nline2: \"q\" - [z]");
    }

    [Fact]
    public void The_document_is_deterministic_and_sorted()
    {
        var a = Export(false, Amount, Id, Ssn);
        var b = Export(false, Ssn, Id, Amount);

        a.ShouldBe(b);
        a.IndexOf("name: \"amount\"", StringComparison.Ordinal).ShouldBeLessThan(a.IndexOf("name: \"id\"", StringComparison.Ordinal));
    }

    [Fact]
    public void A_draft_and_a_deprecated_contract_keep_their_status_and_a_contract_without_columns_exports_none()
    {
        OdcsExportWriter.Write(Contract() with { Status = DataContractStatus.Draft }, "orders", [], false).ShouldContain("status: draft");
        var deprecated = OdcsExportWriter.Write(Contract() with { Status = DataContractStatus.Deprecated }, "orders", [], false);

        deprecated.ShouldContain("status: deprecated");
        deprecated.ShouldNotContain("    properties:");
    }
}

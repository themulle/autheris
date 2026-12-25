namespace Autheris.Modules.DataProducts.Tests.Plan;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Odcs;
using Autheris.Modules.DataProducts.Plan;
using Shouldly;

public sealed class ContractPlanBuilderTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static readonly ResolvedTable Orders = new(
        new TableIdentifier("acme", "sales", "orders"),
        [
            new ResolvedColumn("id", null, false, null),
            new ResolvedColumn("email", null, false, null),
            new ResolvedColumn("ssn", "PII", true, null),
            new ResolvedColumn("name", "CONFIDENTIAL", false, "REDACT"),
            new ResolvedColumn("note", null, false, null),
        ],
        "CONFIDENTIAL",
        5,
        false,
        ["tenant_id", "region"]);

    private static string Document(string objectBody = "", string contractBody = "", string environment = "prod", string tableName = "orders", string status = "active") => $$"""
        apiVersion: v3.2.0
        kind: DataContract
        id: c-1
        version: 2.0.0
        status: {{status}}
        servers:
          - server: prod-db
            type: postgres
            environment: {{environment}}
            host: db.example.org
            database: d
            schema: sales
          - server: test-db
            type: postgres
            environment: test
            host: test.example.org
            database: d
            schema: sales
        {{contractBody}}
        schema:
          - name: {{tableName}}
        {{Indent(objectBody)}}
        """;

    private static string Indent(string body) => string.Join('\n', body.Split('\n').Select(l => l.Length == 0 ? l : "  " + l));

    private static OdcsContract Read(string yaml) => OdcsReader.Read(yaml, FixtureFiles.Options()).Contract;

    private static Task<ContractPlan> Plan(FakeState state, params string[] documents) =>
        new ContractPlanBuilder(state).BuildAsync([.. documents.Select(Read)], "prod");

    private static PlanItem Item(ContractPlan plan, string field, string? column = null) =>
        plan.Items.Single(i => i.Field == field && i.Column == column);

    [Fact]
    public async Task The_document_needs_exactly_one_server_of_the_environment()
    {
        var state = new FakeState(Orders);

        var none = await new ContractPlanBuilder(state).BuildAsync([Read(Document())], "staging");
        var unset = await new ContractPlanBuilder(state).BuildAsync([Read(Document())], string.Empty);
        var twice = await new ContractPlanBuilder(state).BuildAsync([Read(Document(environment: "test"))], "test");

        none.Items.Single().ReasonCode.ShouldBe(PlanReasons.ServerNotMatched);
        unset.Items.Single().ReasonCode.ShouldBe(PlanReasons.EnvironmentNotConfigured);
        twice.Items.Single().ReasonCode.ShouldBe(PlanReasons.ServerAmbiguous);
        none.HasRejections.ShouldBeTrue();
        none.Items.Single().Table.ShouldBe("document[0]");
    }

    [Fact]
    public async Task A_table_that_is_not_in_the_catalog_is_reported_and_never_created()
    {
        var plan = await Plan(new FakeState(), Document());

        var item = plan.Items.Single();
        item.Action.ShouldBe(PlanAction.Ignored);
        item.ReasonCode.ShouldBe(PlanReasons.UnknownTable);
        plan.Items.ShouldNotContain(i => i.Field == "contract.create");
    }

    [Fact]
    public async Task A_table_that_matches_more_than_one_catalog_table_rejects_the_request()
    {
        var plan = await Plan(new FakeState { Ambiguous = true }, Document());

        plan.Items.Single().ReasonCode.ShouldBe(PlanReasons.AmbiguousTable);
        plan.HasRejections.ShouldBeTrue();
    }

    [Fact]
    public async Task The_same_table_twice_in_one_request_is_rejected_the_second_time()
    {
        var plan = await Plan(new FakeState(Orders), Document(), Document());

        plan.Items.Count(i => i.ReasonCode == PlanReasons.DuplicateTable).ShouldBe(1);
        plan.HasRejections.ShouldBeTrue();
    }

    [Fact]
    public async Task Several_contracts_may_describe_different_tables_of_one_schema()
    {
        var state = new FakeState(Orders, Table("items")).WithContract(Stored(ContractEnforcement.Warn) with { SourceContractId = "c-1" });

        var plan = await Plan(state, Document(), Document(tableName: "items").Replace("id: c-1", "id: c-2", StringComparison.Ordinal));

        plan.HasRejections.ShouldBeFalse();
        plan.Targets.Select(t => (t.Key, t.Document.Id)).ShouldBe([("acme.sales.orders", "c-1"), ("acme.sales.items", "c-2")]);
    }

    [Theory]
    [InlineData(DataContractStatus.Active, true)]
    [InlineData(DataContractStatus.Broken, true)]
    [InlineData(DataContractStatus.Deprecated, false)]
    [InlineData(DataContractStatus.Draft, false)]
    [Trait("Category", "Security")]
    public async Task A_table_with_an_active_contract_of_another_document_is_refused(DataContractStatus stored, bool refused)
    {
        var state = new FakeState(Orders).WithContract(Stored(ContractEnforcement.Warn) with { SourceContractId = "other", Status = stored });

        var plan = await Plan(state, Document());

        plan.HasRejections.ShouldBe(refused);
        var item = Item(plan, "contract.source");
        (item.OldValue, item.NewValue, item.Path).ShouldBe(("other", "c-1", "$.schema[0]"));
        item.ReasonCode.ShouldBe(refused ? PlanReasons.TableHasActiveContract : PlanReasons.Changed);
        if (refused)
        {
            plan.Items.Count.ShouldBe(1, "nothing else of the table is planned");
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Going_back_to_a_draft_is_a_proposal()
    {
        var plan = await Plan(new FakeState(Orders).WithContract(Stored(ContractEnforcement.Block)), Document(status: "draft"));

        Item(plan, "contract.status").Action.ShouldBe(PlanAction.Propose);
    }

    [Theory]
    [InlineData("secret", PlanAction.Apply)]
    [InlineData("confidential", PlanAction.Unchanged)]
    [InlineData("internal", PlanAction.Propose)]
    [Trait("Category", "Security")]
    public async Task A_category_and_a_class_of_one_column_both_reach_the_plan(string columnClass, PlanAction expected)
    {
        var table = Orders with { Columns = [new ResolvedColumn("email", null, false, null) { ProtectionClass = "CONFIDENTIAL" }] };
        var yaml = Document($"""
              customProperties:
                - property: autheris_protectionClass
                  value: confidential
              properties:
                - name: email
                  classification: pii
                  customProperties:
                    - property: autheris_columnProtectionClass
                      value: {columnClass}
            """);

        var plan = await Plan(new FakeState(table), yaml);

        (Item(plan, "column.classification", "email").NewValue, Item(plan, "column.classification", "email").Action).ShouldBe(("PII", PlanAction.Apply));
        (Item(plan, "column.protectionClass", "email").NewValue, Item(plan, "column.protectionClass", "email").Action).ShouldBe((columnClass.ToUpperInvariant(), expected));
        Item(plan, "table.protectionClass").NewValue.ShouldBe("CONFIDENTIAL");
        Item(plan, "column.protectionClass", "email").Path.ShouldBe("$.schema[0].properties[0]");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Texts_are_proposed_sanitized_and_bounded_and_never_applied()
    {
        var table = Orders with
        {
            Texts = new CatalogTexts("Orders", null, null),
            Columns = [new ResolvedColumn("email", null, false, null) { Texts = new CatalogTexts("E-mail", "Old text", null) }],
        };
        var yaml = Document($"""
              businessName: Orders
              description: "First line\nsecond\u200B line {new string('x', 3000)}"
              dataGranularityDescription: One row per order
              synonyms:
                - synonym: Customer order
                - synonym: customer order
                - synonym: Sales order
              properties:
                - name: email
                  businessName: "Mail\u202E address"
                  description: Address of the customer
                  synonyms:
                    - synonym: contact
            """);

        var plan = await Plan(new FakeState(table), yaml);

        Item(plan, "table.displayName").Action.ShouldBe(PlanAction.Unchanged);
        var description = Item(plan, "table.description");
        description.NewValue!.ShouldStartWith("First line\nsecond line x");
        description.NewValue!.Length.ShouldBe(2000);
        Item(plan, "table.granularity").NewValue.ShouldBe("One row per order");
        Item(plan, "table.searchTerms").NewValue.ShouldBe("[\"Customer order\",\"Sales order\"]");
        Item(plan, "column.displayName", "email").NewValue.ShouldBe("Mail address");
        var column = Item(plan, "column.description", "email");
        (column.Action, column.ReasonCode, column.OldValue, column.HasCatalogText).ShouldBe((PlanAction.Propose, PlanReasons.Changed, "Old text", true));
        Item(plan, "column.searchTerms", "email").ReasonCode.ShouldBe(PlanReasons.Added);
        var texts = plan.Items.Where(i => i.HasCatalogText || i.Field == PlanFields.TableGranularity).ToList();
        texts.Count.ShouldBe(7);
        texts.ShouldAllBe(i => i.Action == PlanAction.Propose || i.Action == PlanAction.Unchanged);
    }

    [Fact]
    public async Task A_document_without_texts_plans_no_text()
    {
        var plan = await Plan(new FakeState(Orders with { Texts = new CatalogTexts("Orders", "Text", "[\"a\"]") }), Document());

        plan.Items.ShouldNotContain(i => i.HasCatalogText || i.Field == PlanFields.TableGranularity);
    }

    private const string RelationBody = """
          id: orders_obj
          relationships:
            - from: orders.customer_id
              to: customers.id
          properties:
            - name: customer_id
            - name: item_id
              relationships:
                - to: /schema/items_obj/properties/item_key
        - name: items
          id: items_obj
          physicalName: order_items
          properties:
            - name: key
              id: item_key
              physicalName: item_no
        """;

    private static ResolvedTable Table(string name, params string[] columns) => new(new TableIdentifier("acme", "sales", name), [.. columns.Select(c => new ResolvedColumn(c, null, false, null))], null, null, null, null);

    private static FakeState RelationState(params ResolvedTable[] more) => new([Table("orders", "customer_id", "item_id"), Table("order_items", "item_no"), .. more]);

    private static Task<ContractPlan> PlanRelations(FakeState state, VisibleColumnsReader? visible, string? body = null) =>
        new ContractPlanBuilder(state).BuildAsync([new PlanDocument(0, Read(Document(body ?? RelationBody)))], "prod", visible);

    private static VisibleColumnsReader Sees(params string[] tables) => (candidates, _) =>
        ValueTask.FromResult<IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>>(
            candidates.Where(c => tables.Contains(c.TableName)).ToDictionary(c => c, _ => (IReadOnlySet<string>)new HashSet<string> { "id" }));

    [Fact]
    public async Task Relationships_are_proposed_in_the_shape_of_a_declared_relation()
    {
        var plan = await PlanRelations(RelationState(Table("customers", "id", "secret_id")), Sees("customers"));

        var relations = plan.Items.Where(i => i.Field == PlanFields.TableRelation).ToList();
        relations.ShouldAllBe(i => i.Action == PlanAction.Propose && i.Table == "acme.sales.orders");
        relations.Select(i => i.Path).Order().ShouldBe(["$.schema[0].properties[1].relationships[0]", "$.schema[0].relationships[0]"]);
        relations.Select(i => i.NewValue).ShouldBe(
            [
                """{"name":"customers","parent":"acme.sales.customers","child":"acme.sales.orders","parentColumns":["id"],"childColumns":["customer_id"]}""",
                """{"name":"order_items","parent":"acme.sales.order_items","child":"acme.sales.orders","parentColumns":["item_no"],"childColumns":["item_id"]}""",
            ],
            ignoreOrder: true);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_relationship_to_a_hidden_table_or_column_looks_like_one_to_a_missing_table()
    {
        var missing = await PlanRelations(RelationState(), Sees("customers"));
        var hidden = await PlanRelations(RelationState(Table("customers", "id")), Sees());
        var hiddenColumn = await PlanRelations(RelationState(Table("customers", "id", "secret_id")), Sees("customers"), RelationBody.Replace("customers.id", "customers.secret_id", StringComparison.Ordinal));

        var item = missing.Items.Single(i => i.Field == PlanFields.TableRelation && i.Action == PlanAction.Ignored);
        (item.NewValue, item.ReasonCode).ShouldBe((null, PlanReasons.RelationTargetNotAvailable));
        hidden.CanonicalText.ShouldBe(missing.CanonicalText);
        hidden.PlanHash.ShouldBe(missing.PlanHash);
        hiddenColumn.CanonicalText.ShouldBe(missing.CanonicalText);
    }

    [Fact]
    public async Task A_relation_the_catalog_has_in_either_direction_is_unchanged()
    {
        var state = RelationState();
        state.Relations.Add(new TableRelation
        {
            ParentTableIdentifier = new TableIdentifier("acme", "sales", "orders"),
            ChildTableIdentifier = new TableIdentifier("acme", "sales", "order_items"),
            RelationName = "lines",
            JoinKeysParent = ["item_id"],
            JoinKeysChild = ["item_no"],
        });

        var plan = await PlanRelations(state, null);

        plan.Items.Single(i => i.Field == PlanFields.TableRelation && i.NewValue is not null).Action.ShouldBe(PlanAction.Unchanged);
    }

    [Theory]
    [InlineData("other.yaml#/schema/a/properties/b")]
    [InlineData("a.b.c.d")]
    [InlineData("nothing")]
    [InlineData("/schema/unknown/properties/id")]
    public async Task A_reference_the_catalog_cannot_store_is_reported(string reference)
    {
        var plan = await PlanRelations(RelationState(), null, RelationBody.Replace("customers.id", reference, StringComparison.Ordinal));

        plan.Items.ShouldContain(i => i.ReasonCode == PlanReasons.RelationNotSupported && i.Path == "$.schema[0].relationships[0]");
        plan.HasRejections.ShouldBeFalse();
    }

    [Fact]
    public async Task Two_keys_to_the_same_parent_get_distinct_names()
    {
        const string body = """
              relationships:
                - { from: orders.customer_id, to: customers.id }
                - { from: orders.item_id, to: customers.id }
            """;

        var plan = await PlanRelations(RelationState(Table("customers", "id")), Sees("customers"), body);

        plan.Items.Where(i => i.Field == PlanFields.TableRelation).Select(i => i.NewValue!.Split('"')[3]).ShouldBe(["customers_by_customer_id", "customers_by_item_id"], ignoreOrder: true);
    }

    [Fact]
    public async Task A_new_contract_is_created_in_warn_mode_by_default()
    {
        var plan = await Plan(new FakeState(Orders), Document());

        Item(plan, "contract.create").Action.ShouldBe(PlanAction.Apply);
        var enforcement = Item(plan, "contract.enforcement");
        enforcement.NewValue.ShouldBe("WARN");
        enforcement.Action.ShouldBe(PlanAction.Apply);
    }

    [Theory]
    [InlineData("WARN", "block", PlanAction.Apply)]
    [InlineData("BLOCK", "block", PlanAction.Unchanged)]
    [InlineData("BLOCK", "warn", PlanAction.Propose)]
    [InlineData("OFF", "warn", PlanAction.Apply)]
    [Trait("Category", "Security")]
    public async Task Enforcement_is_only_tightened_directly(string current, string requested, PlanAction expected)
    {
        var state = new FakeState(Orders).WithContract(Stored(Enum.Parse<ContractEnforcement>(current, true)));

        var plan = await Plan(state, Document(contractBody: $"customProperties:\n  - property: autheris_enforcement\n    value: {requested}"));

        Item(plan, "contract.enforcement").Action.ShouldBe(expected);
    }

    [Theory]
    [InlineData(60, PlanAction.Apply)]
    [InlineData(1440, PlanAction.Unchanged)]
    [InlineData(2000, PlanAction.Propose)]
    [Trait("Category", "Security")]
    public async Task A_result_age_may_be_shortened_but_not_lengthened_directly(int minutes, PlanAction expected)
    {
        var state = new FakeState(Orders).WithContract(Stored(ContractEnforcement.Block));

        var plan = await Plan(state, Document(contractBody: $"customProperties:\n  - property: autheris_resultMaxAgeMinutes\n    value: {minutes}"));

        Item(plan, "contract.resultMaxAgeMinutes").Action.ShouldBe(expected);
    }

    [Theory]
    [InlineData("secret", PlanAction.Apply)]
    [InlineData("confidential", PlanAction.Unchanged)]
    [InlineData("internal", PlanAction.Propose)]
    [InlineData("public", PlanAction.Propose)]
    [Trait("Category", "Security")]
    public async Task A_protection_class_is_only_raised_directly(string requested, PlanAction expected)
    {
        var plan = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_protectionClass", requested)));

        Item(plan, "table.protectionClass").Action.ShouldBe(expected);
    }

    [Theory]
    [InlineData(10, PlanAction.Apply)]
    [InlineData(5, PlanAction.Unchanged)]
    [InlineData(2, PlanAction.Propose)]
    [Trait("Category", "Security")]
    public async Task A_group_size_is_only_raised_directly(int requested, PlanAction expected)
    {
        var plan = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_minGroupSize", requested.ToString())));

        Item(plan, "table.minGroupSize").Action.ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Non_personal_is_always_a_proposal()
    {
        var plan = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_nonPersonal", "true", "Technical counter")));

        Item(plan, "table.nonPersonal").Action.ShouldBe(PlanAction.Propose);
    }

    [Theory]
    [InlineData("[tenant_id, region, country]", PlanAction.Apply)]
    [InlineData("[tenant_id, region]", PlanAction.Unchanged)]
    [InlineData("[tenant_id]", PlanAction.Propose)]
    [Trait("Category", "Security")]
    public async Task Required_filter_columns_may_be_added_but_not_removed_directly(string requested, PlanAction expected)
    {
        var plan = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_requiredFilterColumns", requested)));

        Item(plan, "table.requiredFilterColumns").Action.ShouldBe(expected);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_control_with_an_unknown_current_value_is_proposed()
    {
        var unknown = Orders with { ProtectionClass = null, MinGroupSize = null, RequiredFilterColumns = null };

        var plan = await Plan(
            new FakeState(unknown),
            Document("  customProperties:\n    - property: autheris_protectionClass\n      value: secret\n    - property: autheris_minGroupSize\n      value: 50\n    - property: autheris_requiredFilterColumns\n      value: [a]\n"));

        Item(plan, "table.protectionClass").ReasonCode.ShouldBe(PlanReasons.StateUnknown);
        Item(plan, "table.minGroupSize").Action.ShouldBe(PlanAction.Propose);
        Item(plan, "table.requiredFilterColumns").Action.ShouldBe(PlanAction.Propose);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Classifications_follow_the_precedence_rules()
    {
        var yaml = Document("""
              properties:
                - name: id
                  classification: public
                - name: email
                  classification: pii
                - name: ssn
                  classification: financial
                - name: name
                  classification: secret
                - name: note
                  classification: public
            """);

        var plan = await Plan(new FakeState(Orders), yaml);

        Item(plan, "column.classification", "email").Action.ShouldBe(PlanAction.Apply);
        Item(plan, "column.classification", "ssn").ReasonCode.ShouldBe(PlanReasons.ManualWins);
        Item(plan, "column.classification", "ssn").Action.ShouldBe(PlanAction.Ignored);
        Item(plan, "column.classification", "name").Action.ShouldBe(PlanAction.Apply);
        Item(plan, "column.classification", "note").Action.ShouldBe(PlanAction.Apply);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_public_class_never_removes_an_existing_category_and_a_lower_class_is_proposed()
    {
        var table = Orders with { Columns = [new ResolvedColumn("a", "PII", false, null), new ResolvedColumn("b", "SECRET", false, null)] };
        var yaml = Document("""
              properties:
                - name: a
                  classification: public
                - name: b
                  classification: internal
            """);

        var plan = await Plan(new FakeState(table), yaml);

        Item(plan, "column.classification", "a").ReasonCode.ShouldBe(PlanReasons.PublicKeepsCategory);
        Item(plan, "column.classification", "b").Action.ShouldBe(PlanAction.Propose);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task A_masking_rule_is_applied_when_none_exists_and_otherwise_proposed()
    {
        var yaml = Document("""
              properties:
                - name: email
                  customProperties:
                    - property: autheris_maskingRule
                      value: partial_mask
                - name: name
                  customProperties:
                    - property: autheris_maskingRule
                      value: nullify
            """);

        var plan = await Plan(new FakeState(Orders), yaml);

        Item(plan, "column.maskingRule", "email").Action.ShouldBe(PlanAction.Apply);
        Item(plan, "column.maskingRule", "name").Action.ShouldBe(PlanAction.Propose);
    }

    [Fact]
    public async Task Columns_are_reported_both_ways_and_never_removed()
    {
        var yaml = Document("""
              properties:
                - name: id
                - name: extra
            """);

        var plan = await Plan(new FakeState(Orders), yaml);

        Item(plan, "column", "extra").ReasonCode.ShouldBe(PlanReasons.ColumnNotInTable);
        Item(plan, "column", "note").ReasonCode.ShouldBe(PlanReasons.ColumnNotInContract);
        plan.Items.Where(i => i.Field == "column").ShouldAllBe(i => i.Action == PlanAction.Ignored);
    }

    [Fact]
    public async Task Assertions_are_added_and_changed_but_never_removed_and_a_lowered_severity_is_proposed()
    {
        var existing = Stored(ContractEnforcement.Warn) with
        {
            Assertions =
            [
                new StoredAssertion("keep", AssertionType.Completeness, null, ContractPlanBuilder.ToAssertion("keep", Rule("nullValues", "critical"), null).RuleJson, AssertionSeverity.Critical),
                new StoredAssertion("lower", AssertionType.RowCount, null, "{}", AssertionSeverity.Critical),
                new StoredAssertion("gone", AssertionType.RowCount, null, "{}", AssertionSeverity.Critical),
            ],
        };
        var yaml = Document("""
              quality:
                - id: keep
                  type: library
                  metric: nullValues
                  mustBe: 0
                  severity: critical
                - id: lower
                  type: library
                  metric: rowCount
                  mustBeGreaterThan: 1
                  severity: warning
                - id: fresh
                  type: sql
                  query: select 1
            """);

        var plan = await Plan(new FakeState(Orders).WithContract(existing), yaml);

        Item(plan, "assertion.keep").Action.ShouldBe(PlanAction.Unchanged);
        Item(plan, "assertion.lower").Action.ShouldBe(PlanAction.Propose);
        Item(plan, "assertion.lower").ReasonCode.ShouldBe(PlanReasons.SeverityLowered);
        Item(plan, "assertion.fresh").Action.ShouldBe(PlanAction.Apply);
        var gone = Item(plan, "assertion.gone");
        (gone.Action, gone.ReasonCode).ShouldBe((PlanAction.Ignored, "RULE_NOT_IN_DOCUMENT"));
    }

    private static readonly ResolvedTable TwoColumns = Orders with { Columns = [new ResolvedColumn("a", null, false, null), new ResolvedColumn("b", null, false, null)] };

    private static string QualityRule(string? name, int mustBe, string severity = "critical", string metric = "nullValues") =>
        (name is null ? "" : $"name: {name}, ") + $"type: library, metric: {metric}, mustBe: {mustBe}, severity: {severity}";

    /// <summary>A document with the given rules of column <c>a</c> and column <c>b</c>.</summary>
    private static string RulesOf(string[] a, params string[] b)
    {
        static string Column(string name, string[] rules) => $"    - name: {name}\n" + (rules.Length == 0 ? "" : "      quality:\n" + string.Concat(rules.Select(r => $"        - {{ {r} }}\n")));
        return Document("  properties:\n" + Column("a", a) + Column("b", b));
    }

    private static List<PlanItem> Rules(ContractPlan plan) => [.. plan.Items.Where(i => i.Field.StartsWith("assertion.", StringComparison.Ordinal))];

    /// <summary>The contract as an apply of the plan leaves it.</summary>
    private static StoredContract Applied(ContractPlan plan) => Stored(ContractEnforcement.Warn) with { SourceContractId = "c-1", Version = "2.0.0", Assertions = [.. plan.Targets.Single().Assertions.Values] };

    [Fact]
    public async Task A_rule_keeps_its_id_when_other_rules_are_added_before_it()
    {
        var first = await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("not_null", 0)], QualityRule("not_null", 0), QualityRule(null, 7)));
        var ids = Rules(first).Select(i => i.Field).ToList();
        ids.ShouldContain("assertion.a.not_null");
        ids.ShouldContain("assertion.b.not_null");
        ids.Count.ShouldBe(3);

        var second = await Plan(
            new FakeState(TwoColumns).WithContract(Applied(first)),
            RulesOf([QualityRule("first", 1), QualityRule(null, 3), QualityRule("not_null", 0)], QualityRule(null, 9), QualityRule("not_null", 0), QualityRule(null, 7)));

        Rules(second).Where(i => i.Action == PlanAction.Unchanged).Select(i => i.Field).ShouldBe(ids, ignoreOrder: true);
        Rules(second).Count(i => i.Action == PlanAction.Apply && i.ReasonCode == PlanReasons.Added).ShouldBe(3);
        Rules(second).Count.ShouldBe(6);
    }

    [Fact]
    public async Task Rules_with_the_same_name_on_one_column_stay_apart_whatever_their_order()
    {
        var first = await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("check", 0), QualityRule("check", 1), QualityRule("check", 1)]));
        Rules(first).Count.ShouldBe(2, "the same rule twice is one rule");

        var second = await Plan(new FakeState(TwoColumns).WithContract(Applied(first)), RulesOf([QualityRule("check", 2), QualityRule("check", 1), QualityRule("check", 0)]));

        Rules(second).Count(i => i.Action == PlanAction.Unchanged).ShouldBe(2);
        Rules(second).Single(i => i.Action != PlanAction.Unchanged).ReasonCode.ShouldBe(PlanReasons.Added);

        var third = await Plan(new FakeState(TwoColumns).WithContract(Applied(second)), RulesOf([QualityRule("check", 1)]));
        Rules(third).Single(i => i.Action == PlanAction.Unchanged).NewValue.ShouldNotBeNull();
        Rules(third).Count(i => i.ReasonCode == "RULE_NOT_IN_DOCUMENT").ShouldBe(2);
    }

    [Fact]
    public async Task Rule_ids_are_compared_without_letter_case()
    {
        var stored = Applied(await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("Not_Null", 0)])));

        var renamed = await Plan(new FakeState(TwoColumns).WithContract(stored), RulesOf([QualityRule("not_null", 0)]));
        var both = await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("Not_Null", 0), QualityRule("not_null", 1)]));

        var rule = Rules(renamed).Single();
        (rule.Action, rule.Field).ShouldBe((PlanAction.Unchanged, "assertion.a.Not_Null"));
        Rules(both).Select(i => i.Field.ToUpperInvariant()).Distinct().Count().ShouldBe(2);
        DataContractKeys.Validate(Applied(both));
    }

    [Fact]
    public async Task Names_with_other_letters_or_of_any_length_give_distinct_ids_that_fit()
    {
        var plan = await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("gr\u00f6\u00dfe", 0), QualityRule("gr\u00fc\u00dfe", 1), QualityRule(new string('x', 200) + "1", 0), QualityRule(new string('x', 200) + "2", 1)]));

        var ids = Rules(plan).Select(i => i.Field["assertion.".Length..]).ToList();
        ids.Distinct(StringComparer.OrdinalIgnoreCase).Count().ShouldBe(4);
        ids.ShouldAllBe(i => i.Length <= DataContractKeys.MaxAssertionIdLength && i.All(char.IsAscii));
    }

    [Theory]
    [InlineData("name: not_null", null)]
    [InlineData("name: \"Gr\\u00f6\\u00dfe gesetzt\"", "Gr\u00f6\u00dfe gesetzt")]
    [InlineData("name: Not null check", "Not null check")]
    [InlineData("id: r1, name: not_null", "not_null")]
    public async Task The_name_of_a_rule_is_kept_when_the_id_does_not_show_it(string rule, string? expected)
    {
        var plan = await Plan(new FakeState(TwoColumns), RulesOf([rule + ", type: library, metric: nullValues, mustBe: 0"]));

        var contract = Applied(plan);
        using var definition = System.Text.Json.JsonDocument.Parse(contract.Assertions.Single().RuleJson!);
        (definition.RootElement.TryGetProperty("name", out var name) ? name.GetString() : null).ShouldBe(expected);
        var shown = expected ?? contract.Assertions.Single().AssertionId;
        Autheris.Modules.DataProducts.Export.OdcsExportWriter.Write(contract, "orders", [new Autheris.Modules.DataProducts.Export.ExportColumn("a", null, null)], false)
            .ShouldContain("name: " + System.Text.Json.JsonSerializer.Serialize(shown));
        PersistentDataContractEngine.ToLegacy(contract).Assertions.Single().Description.ShouldBe(expected ?? string.Empty);
    }

    [Theory]
    [InlineData("critical", PlanAction.Propose)]
    [InlineData("warning", PlanAction.Apply)]
    [Trait("Category", "Security")]
    public async Task A_changed_definition_is_part_of_the_plan_and_a_proposal_for_a_critical_rule(string severity, PlanAction expected)
    {
        var strict = await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("check", 0, severity)]));
        var state = new FakeState(TwoColumns).WithContract(Applied(strict));

        var loose = await Plan(state, RulesOf([QualityRule("check", 100, severity)]));
        var looser = await Plan(state, RulesOf([QualityRule("check", 1000, severity)]));

        var rule = Rules(loose).Single();
        rule.Action.ShouldBe(expected);
        rule.NewValue.ShouldNotBe(rule.OldValue);
        rule.NewValue!.ShouldStartWith(severity.ToUpperInvariant());
        loose.PlanHash.ShouldNotBe(looser.PlanHash);
        (await Plan(new FakeState(TwoColumns), RulesOf([QualityRule("check", 1, severity)]))).PlanHash.ShouldNotBe(strict.PlanHash);
    }

    [Theory]
    [InlineData("metric: missingValues, mustBe: 0")]
    [InlineData("metric: nullValues, mustBe: 0, unit: percent")]
    [InlineData("metric: nullValues, mustBe: 0, arguments: { missingValues: [x] }")]
    [Trait("Category", "Security")]
    public async Task Everything_that_decides_a_check_belongs_to_its_definition(string changed)
    {
        const string rule = "id: check, type: library, severity: critical, ";
        var state = new FakeState(TwoColumns).WithContract(Applied(await Plan(new FakeState(TwoColumns), RulesOf([rule + "metric: nullValues, mustBe: 0"]))));

        Rules(await Plan(state, RulesOf([rule + changed]))).Single().Action.ShouldBe(PlanAction.Propose);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task The_reason_of_non_personal_is_part_of_the_plan()
    {
        var a = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_nonPersonal", "true", "Technical counter")));
        var b = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_nonPersonal", "true", "Another reason")));

        a.CanonicalText.ShouldContain("Technical counter");
        a.PlanHash.ShouldNotBe(b.PlanHash);
    }

    [Fact]
    public async Task A_retired_contract_is_a_proposal()
    {
        var plan = await Plan(new FakeState(Orders).WithContract(Stored(ContractEnforcement.Warn)), Document(status: "retired"));

        Item(plan, "contract.status").Action.ShouldBe(PlanAction.Propose);
    }

    [Fact]
    public async Task A_retired_document_neither_creates_a_contract_nor_retires_a_deprecated_one_again()
    {
        var created = await Plan(new FakeState(Orders), Document(status: "retired"));
        var again = await Plan(new FakeState(Orders).WithContract(Stored(ContractEnforcement.Warn) with { Status = DataContractStatus.Deprecated }), Document(status: "retired"));

        (Item(created, "contract.create").Action, Item(created, "contract.create").ReasonCode).ShouldBe((PlanAction.Ignored, PlanReasons.RetiredNotCreated));
        created.Items.ShouldNotContain(i => i.Field.StartsWith("contract.") && i.Action == PlanAction.Apply);
        Item(again, "contract.status").Action.ShouldBe(PlanAction.Unchanged);
    }

    [Fact]
    public async Task A_text_that_was_approved_before_is_proposed_again_when_the_contract_changes_it()
    {
        var table = Orders with { Texts = new CatalogTexts("Orders", null, null, "One row per order") };
        const string body = "  businessName: Orders\n  dataGranularityDescription: ";

        var same = await Plan(new FakeState(table), Document(body + "One row per order"));
        var changed = await Plan(new FakeState(table), Document(body + "One row per order line"));

        Item(same, PlanFields.TableGranularity).Action.ShouldBe(PlanAction.Unchanged);
        var item = Item(changed, PlanFields.TableGranularity);
        (item.Action, item.OldValue, item.NewValue).ShouldBe((PlanAction.Propose, "One row per order", "One row per order line"));
        item.HasCatalogText.ShouldBeTrue("the stored text is not shown to the caller of the import");
    }

    [Theory]
    [InlineData("prod-db", "warehouse")]
    [InlineData("d", "archive")]
    [InlineData("other", null)]
    public async Task The_server_of_a_document_selects_the_data_source_only_through_the_mapping(string key, string? expected)
    {
        var state = new FakeState(Orders);
        var environment = new PlanEnvironment("prod") { DataSources = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { [key.ToUpperInvariant()] = expected ?? "unrelated" } };

        await new ContractPlanBuilder(state).BuildAsync([new PlanDocument(0, Read(Document()))], environment, null);

        state.DataSources.ShouldBe([expected]);
    }

    [Fact]
    public void The_most_specific_name_of_a_server_decides()
    {
        var server = Read(Document()).Servers[0];
        var environment = new PlanEnvironment("prod") { DataSources = new Dictionary<string, string> { ["d"] = "by-database", ["prod-db"] = "by-name" } };

        environment.DataSourceOf(server).ShouldBe("by-name");
        new PlanEnvironment("prod").DataSourceOf(server).ShouldBeNull();
    }

    [Fact]
    public async Task Building_a_plan_writes_nothing()
    {
        var state = new FakeState(Orders);

        await Plan(state, Document(ObjectProperty("autheris_minGroupSize", "10")));

        state.Writes.ShouldBe(0);
    }

    [Fact]
    public async Task Equal_input_gives_equal_text_and_hash_whatever_the_order_of_the_items()
    {
        var yaml = Document(ObjectProperty("autheris_minGroupSize", "10"));
        var a = await Plan(new FakeState(Orders), yaml);
        var b = await Plan(new FakeState(Orders), yaml);

        a.CanonicalText.ShouldBe(b.CanonicalText);
        a.PlanHash.ShouldBe(b.PlanHash);
        new ContractPlan(a.Items.Reverse(), a.DocumentCount).PlanHash.ShouldBe(a.PlanHash);
        new ContractPlan(a.Items.Skip(1), a.DocumentCount).PlanHash.ShouldNotBe(a.PlanHash);
        var changed = await Plan(new FakeState(Orders), Document(ObjectProperty("autheris_minGroupSize", "11")));
        changed.PlanHash.ShouldNotBe(a.PlanHash);
    }

    [Fact]
    public void The_text_of_an_item_cannot_break_its_line()
    {
        var plan = new ContractPlan([new PlanItem("t|1", "c\n2", PlanAction.Apply, "f", "a\\b", "~", "R")], 1);

        plan.CanonicalText.Split('\n').Length.ShouldBe(3);
        plan.CanonicalText.ShouldContain("t\\|1|c\\n2|APPLY|f|a\\\\b|\\~|R");
    }

    [Fact]
    public async Task The_plan_matches_its_golden_file()
    {
        var table = Orders with { Columns = [.. Orders.Columns, new ResolvedColumn("amount", null, false, null)] };
        var yaml = Document(
            """
              customProperties:
                - property: autheris_protectionClass
                  value: secret
                - property: autheris_minGroupSize
                  value: 10
                - property: autheris_nonPersonal
                  value: true
                  description: Technical counter
                - property: autheris_requiredFilterColumns
                  value: [tenant_id, region, country]
              quality:
                - id: no-nulls
                  type: library
                  metric: nullValues
                  mustBe: 0
                  severity: critical
              properties:
                - name: email
                  classification: pii
                  customProperties:
                    - property: autheris_maskingRule
                      value: partial_mask
                - name: ssn
                  classification: financial
                - name: ghost
            """,
            "customProperties:\n  - property: autheris_enforcement\n    value: block\n  - property: autheris_resultMaxAgeMinutes\n    value: 60");

        var plan = await Plan(new FakeState(table), yaml);

        Golden.Assert("plan-basic.txt", plan.CanonicalText + "hash=" + plan.PlanHash + "\n");
    }

    private static string ObjectProperty(string key, string value, string? description = null) =>
        $"  customProperties:\n    - property: {key}\n      value: {value}\n" + (description is null ? string.Empty : $"      description: {description}\n");

    private static OdcsQualityRule Rule(string metric, string severity) => new() { Type = "library", Metric = metric, Severity = severity, Operators = [new OdcsQualityOperator("mustBe", ["0"])] };

    private static StoredContract Stored(ContractEnforcement enforcement) => new(
        "contract-orders", "acme.sales.orders", "acme", "sales", "orders", "1.0.0", DataContractStatus.Active, enforcement, [], "S-1", T0, T0);

    private sealed class FakeState : IContractPlanState
    {
        private readonly Dictionary<string, ResolvedTable> _tables = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, StoredContract> _contracts = new(StringComparer.Ordinal);

        public FakeState(params ResolvedTable[] tables)
        {
            foreach (var table in tables)
            {
                _tables[table.Table.TableName] = table;
            }
        }

        public bool Ambiguous { get; init; }

        public int Writes => 0;

        public FakeState WithContract(StoredContract contract)
        {
            _contracts[contract.TableKey] = contract;
            return this;
        }

        public List<TableRelation> Relations { get; } = [];

        public List<string?> DataSources { get; } = [];

        public Task<IReadOnlyDictionary<string, TableLookup>> ResolveTablesAsync(string? dataSource, string? schemaName, IReadOnlySet<string> tableNames, CancellationToken ct)
        {
            DataSources.Add(dataSource);
            return Task.FromResult<IReadOnlyDictionary<string, TableLookup>>(tableNames
                .Where(n => Ambiguous || _tables.ContainsKey(n))
                .ToDictionary(n => n, n => Ambiguous ? TableLookup.Many : new TableLookup(_tables[n], false), StringComparer.OrdinalIgnoreCase));
        }

        public Task<IReadOnlyDictionary<string, StoredContract>> FindContractsAsync(IReadOnlyCollection<string> tableKeys, CancellationToken ct) =>
            Task.FromResult<IReadOnlyDictionary<string, StoredContract>>(_contracts.Where(c => tableKeys.Contains(c.Key)).ToDictionary());

        public Task<IReadOnlyList<TableRelation>> ListRelationsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<TableRelation>>(Relations);
    }

    private static class Golden
    {
        public static void Assert(string name, string actual)
        {
            var dir = Path.Combine(FindRoot(), "modules", "Autheris.Modules.DataProducts.Tests", "Golden");
            var path = Path.Combine(dir, name);
            if (Environment.GetEnvironmentVariable("AUTHERIS_UPDATE_GOLDENS") == "1")
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(path, actual);
            }

            File.ReadAllText(path).ReplaceLineEndings("\n").ShouldBe(actual, $"{name} is the reviewed plan; regenerate it with AUTHERIS_UPDATE_GOLDENS=1 only for an intended change");
        }

        private static string FindRoot()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Autheris.sln")))
            {
                dir = dir.Parent;
            }

            return dir?.FullName ?? throw new InvalidOperationException("Autheris.sln was not found.");
        }
    }
}

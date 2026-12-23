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
        plan.Items.ShouldNotContain(i => i.Field == "assertion.gone");
    }

    [Fact]
    public async Task A_retired_contract_is_a_proposal()
    {
        var plan = await Plan(new FakeState(Orders).WithContract(Stored(ContractEnforcement.Warn)), Document(status: "retired"));

        Item(plan, "contract.status").Action.ShouldBe(PlanAction.Propose);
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

        public Task<TableLookup> ResolveTableAsync(string? schemaName, string tableName, CancellationToken ct) =>
            Task.FromResult(Ambiguous ? TableLookup.Many : _tables.TryGetValue(tableName, out var table) ? new TableLookup(table, false) : TableLookup.NotFound);

        public Task<StoredContract?> FindContractAsync(string tableKey, CancellationToken ct) => Task.FromResult(_contracts.GetValueOrDefault(tableKey));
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

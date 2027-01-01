using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Policy.RowScopes;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

namespace Autheris.Tests.Unit.Policy.Enforcement;

/// <summary>The one reading of a decision: what is typed, what can be filtered without a database, and which scopes cover a row.</summary>
public sealed class EffectiveTablePolicyTests
{
    private static readonly TableMetadata Orders = new()
    {
        Identifier = new TableIdentifier("d", "main", "orders"),
        Table = new Table { SchemaName = "main", TableName = "orders", SourceName = "ds", IsActive = true },
        Columns = [new TableColumn { ColumnName = "id", DataType = "integer" }, new TableColumn { ColumnName = "region", DataType = "varchar" }]
    };

    private static readonly List<IReadOnlyDictionary<string, object?>> Rows = [Row(1, "EU"), Row(2, "US")];

    /// <summary>EXISTS (SELECT 1 FROM main.entitlements dep WHERE dep.id = autheris_target.id): a scope with a key source.</summary>
    internal static PolicyPredicate KeySourcePredicate()
    {
        static ColumnReference Dep(string column) => new(new SqlQualifiedName([new SqlIdentifier("dep", true), new SqlIdentifier(column, true)]));
        return PolicyPredicate.Create(
            new ExistsExpression(new SelectStatement(null,
                new QuerySpecification(false, [new ColumnSelectItem(Dep("id"), null)],
                    new NamedTableSource(new SqlQualifiedName([new SqlIdentifier("main", true), new SqlIdentifier("entitlements", true)]), new SqlIdentifier("dep", true)),
                    new BinaryExpression(Dep("id"), BinaryOperator.Equal, PolicyParameterNamer.Column($"{RowFilterAliases.Target}.id")), null, null),
                null, null)),
            new Dictionary<string, PolicyValue>());
    }

    internal static IRowPolicy KeySourcePolicy() => PolicyOf(KeySourcePredicate());

    private static PolicyPredicateRowPolicy PolicyOf(PolicyPredicate predicate) => new(predicate, TargetSqlDialect.PostgreSql, new PolicyPredicateRenderer());

    private static PolicyPredicate Region(string region) => PolicyPredicate.Create(
        new BinaryExpression(new ColumnReference(new SqlQualifiedName("region")), BinaryOperator.Equal, new LiteralExpression(region, LiteralType.String)), new Dictionary<string, PolicyValue>());

    private static IReadOnlyDictionary<string, object?> Row(int id, string region) => new Dictionary<string, object?> { ["id"] = id, ["region"] = region };

    private static TableAccessDecision Allowed() =>
        TableAccessDecision.Allowed(Orders.Identifier, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase), hasUnconstrainedColumnAllow: true);

    [Fact]
    public void A_decision_without_a_row_policy_keeps_every_row()
    {
        var policy = EffectiveTablePolicy.Of(Allowed(), Orders);

        policy.RestrictsRows.ShouldBeFalse();
        policy.IsTyped.ShouldBeTrue();
        policy.ScopesOf(Rows[0]).ShouldBeNull();
        policy.FilterRows(Rows).ShouldBeSameAs(Rows);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_scope_with_a_key_source_is_refused_and_never_answered_with_no_rows()
    {
        var policy = EffectiveTablePolicy.Of(Allowed().WithAdditionalRowPolicy(KeySourcePolicy()), Orders);

        policy.IsTyped.ShouldBeTrue("a database can evaluate it");
        policy.KeySourceTables.ShouldHaveSingleItem();
        policy.RowsCanBeFiltered.ShouldBeFalse();
        Should.Throw<GatewayForbiddenException>(policy.EnsureRowsCanBeFiltered);
        Should.Throw<GatewayForbiddenException>(() => policy.FilterRows(Rows));
        Should.Throw<GatewayForbiddenException>(() => policy.FilterRows([]));
        Should.Throw<GatewayForbiddenException>(() => policy.Admits(Rows[0]));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void A_mandatory_policy_filters_with_the_grants_when_it_can_be_evaluated_on_a_row_and_is_refused_otherwise()
    {
        var both = EffectiveTablePolicy.Of(
            Allowed().WithAdditionalRowPolicy(PolicyOf(Region("EU").Or(Region("US")))).WithMandatoryPredicate(PolicyOf(Region("EU")), ["vf_region"]), Orders);
        both.FilterRows(Rows).ShouldHaveSingleItem()["region"].ShouldBe("EU");

        var keySource = EffectiveTablePolicy.Of(Allowed().WithMandatoryPredicate(KeySourcePolicy(), ["vf_keys"]), Orders);
        Should.Throw<GatewayForbiddenException>(keySource.EnsureRowsCanBeFiltered).Message.ShouldContain("vf_keys");

        var text = EffectiveTablePolicy.Of(Allowed().WithMandatoryPredicate("region = 'EU'", ["vf_text"]), Orders);
        Should.Throw<GatewayForbiddenException>(text.EnsureRowsCanBeFiltered).Message.ShouldContain("vf_text");
    }

    [Theory]
    [InlineData("1 = 1", false)]
    [InlineData(null, false)]
    [Trait("Category", "Security")]
    public void A_typed_policy_whose_text_differs_is_neither_typed_nor_filtered(string? text, bool expected)
    {
        var decision = Allowed().WithAdditionalRowPolicy(PolicyOf(Region("EU"))) with { CombinedRowFilterSql = text };
        var policy = EffectiveTablePolicy.Of(decision, Orders);

        policy.IsTyped.ShouldBe(expected);
        policy.RowsCanBeFiltered.ShouldBe(expected);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // the filter of a grant on a source that is not a database stays text
    [Trait("Category", "Security")]
    public void A_row_value_that_does_not_fit_its_column_leaves_the_row_out_and_no_other(bool textOnly)
    {
        var table = Orders with
        {
            Columns = [new TableColumn { ColumnName = "region", DataType = "varchar" }, new TableColumn { ColumnName = "amount", DataType = "numeric" }]
        };
        var eu = Region("EU");
        var atLeastOne = PolicyPredicate.Create(
            new BinaryExpression(new ColumnReference(new SqlQualifiedName("amount")), BinaryOperator.GreaterThanOrEqual, new LiteralExpression(1L, LiteralType.Integer)), new Dictionary<string, PolicyValue>());
        var policy = EffectiveTablePolicy.Of(
            textOnly ? Allowed() with { CombinedRowFilterSql = "region = 'EU' AND amount >= 1" } : Allowed().WithAdditionalRowPolicy(PolicyOf(eu.And(atLeastOne))), table);
        static IReadOnlyDictionary<string, object?> Amount(object? value, string region = "EU") => new Dictionary<string, object?> { ["region"] = region, ["amount"] = value };
        List<IReadOnlyDictionary<string, object?>> rows = [Amount(2), Amount("n/a"), Amount(""), Amount(double.NaN), Amount(0), Amount(null), Amount("n/a", "US"), Amount(3m), Amount("2.5"), Amount("0.5")];

        policy.FilterRows(rows).Select(r => r["amount"]).ShouldBe([2, 3m, "2.5"]);

        rows.Count(policy.Admits).ShouldBe(3);
        var log = new Autheris.Tests.Common.CapturingLogger();
        policy.ReportUndecidedRows(log);
        policy.ReportUndecidedRows(log); // one warning per read
        var warning = log.Messages.ShouldHaveSingleItem();
        warning.ShouldContain("orders");
        warning.ShouldContain("amount (4 rows)");
        warning.ShouldNotContain("n/a");
    }

    /// <summary>Stored results compare the text of a filter that is not typed, and the store returns the grants in any order.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public void The_filter_text_does_not_depend_on_the_order_of_the_grants()
    {
        var user = new Autheris.Domain.Common.Sid("S-1-5-21-1");
        List<Consent> grants = [.. new[] { "EU", "US", "CH" }.Select(region => new Consent
        {
            TableIdentifier = Orders.Identifier, GranteeSid = user, GranteeType = GranteeType.User, Effect = ConsentEffect.Allow,
            ValidFrom = DateTimeOffset.UtcNow.AddDays(-1), ValidTo = DateTimeOffset.UtcNow.AddDays(1),
            RowFilters = [new ConsentRowFilter { ColumnName = "region", Operator = "EQ", ValueType = "string", ValueJson = $"\"{region}\"" }]
        })];
        string? Text(IReadOnlyList<Consent> order) => new Autheris.Application.Services.ConsentResolutionService().ResolveAccess(
            user, new HashSet<Autheris.Domain.Common.Sid>(), new HashSet<string>(), Orders.Identifier, order, Autheris.Domain.Common.DatabaseDialect.PostgreSql).CombinedRowFilterSql;

        Text(grants).ShouldNotBeNull().ShouldContain("CH");
        Text([grants[2], grants[0], grants[1]]).ShouldBe(Text(grants));
        Text([grants[1], grants[2], grants[0]]).ShouldBe(Text(grants));
    }

    [Theory]
    [InlineData("numeric", "x", true)]
    [InlineData("uuid", 5L, true)]
    [InlineData("date", 5L, true)]
    [InlineData("numeric", 5L, false)]
    [InlineData("varchar", 5L, false)] // a source can return numbers for a column that is declared as text: the rows decide
    [Trait("Category", "Security")]
    public void A_policy_that_no_value_of_its_column_can_answer_is_refused_before_the_read(string columnType, object literal, bool refused)
    {
        var table = Orders with { Columns = [new TableColumn { ColumnName = "amount", DataType = columnType }] };
        var comparison = PolicyPredicate.Create(
            new BinaryExpression(new ColumnReference(new SqlQualifiedName("amount")), BinaryOperator.Equal, new LiteralExpression(literal, literal is string ? LiteralType.String : LiteralType.Integer)),
            new Dictionary<string, PolicyValue>());

        EffectiveTablePolicy.Of(Allowed().WithAdditionalRowPolicy(PolicyOf(comparison)), table).RowsCanBeFiltered.ShouldBe(!refused);
    }

    [Fact]
    public void A_filter_that_exists_as_text_is_filtered_in_memory_and_is_not_typed()
    {
        var policy = EffectiveTablePolicy.Of(
            TableAccessDecision.Allowed(Orders.Identifier, new Dictionary<string, ColumnAccessLevel>(), "region = @__gql_rls_0", true, new Dictionary<string, object?> { ["@__gql_rls_0"] = "US" }), Orders);

        policy.IsTyped.ShouldBeFalse();
        policy.Admits(Rows[0]).ShouldBeFalse();
        policy.Admits(Rows[1]).ShouldBeTrue();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void The_scopes_that_cover_a_row_decide_the_level_of_its_cells()
    {
        var specs = new[] { new PerCellSignatureSpec(Region("EU"), false), new PerCellSignatureSpec(Region("US"), false) };
        var rules = new Dictionary<string, PerCellColumnRule>(StringComparer.OrdinalIgnoreCase);
        var signatures = new[]
        {
            new GrantSignatureScope("a", new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Clear }, PolicyOf(Region("EU"))),
            new GrantSignatureScope("b", new Dictionary<string, ColumnAccessLevel> { ["id"] = ColumnAccessLevel.Mask }, PolicyOf(Region("US")))
        };
        var cells = new PerCellColumnPolicy(new PerCellTablePolicy(specs, rules, null), signatures, new HashSet<string> { "id" });
        var policy = EffectiveTablePolicy.Of(Allowed() with { PerCellColumns = cells }, Orders);

        policy.ScopesOf(Rows[0]).ShouldBe([0]);
        policy.ScopesOf(Row(3, "CH"))!.ShouldBeEmpty();
        policy.Level("id", policy.ScopesOf(Rows[0])).ShouldBe(ColumnAccessLevel.Clear);
        policy.Level("id", policy.ScopesOf(Rows[1])).ShouldBe(ColumnAccessLevel.Mask);
    }
}

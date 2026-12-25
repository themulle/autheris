namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using Autheris.Application.Policy;
using Autheris.Application.Services;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>The values of a row policy have the type of the column they are compared with, in the decision, in memory and when a grant is stored.</summary>
[Trait("Category", "Security")]
public sealed class ColumnTypedRowPoliciesTests
{
    private static readonly TableMetadata Table = new()
    {
        Table = new Table { SchemaName = "main", TableName = "facts", SourceType = "PostgreSql", SourceName = "pg", IsActive = true },
        Identifier = new TableIdentifier("pg", "main", "facts"),
        Columns = [.. new[] { ("id", "integer"), ("day", "date"), ("at", "timestamp"), ("seen", "timestamptz"), ("ref", "uuid"), ("code", "varchar"), ("flag", "boolean") }
            .Select(c => new TableColumn { ColumnName = c.Item1, DataType = c.Item2 })],
    };

    private static ConsentRowFilter Filter(string column, string op, string json) => new() { ColumnName = column, Operator = op, ValueJson = json, ValueSource = "LITERAL" };

    private static PolicyPredicate Typed(params ConsentRowFilter[] filters) =>
        ColumnTypedRowPolicies.Bind(new TypedRowFilterBuilder().Build(filters, default, TargetSqlDialect.PostgreSql), Table);

    [Theory]
    [InlineData("day", "\"2024-10-01\"", SqlParameterType.Date)]
    [InlineData("day", "\"20241001\"", SqlParameterType.Date)]
    [InlineData("at", "\"2025-02-01T00:00\"", SqlParameterType.Timestamp)]
    [InlineData("at", "\"2025-02-01T00:00:00Z\"", SqlParameterType.Timestamp)]
    [InlineData("seen", "\"2025-02-01T00:00:00\"", SqlParameterType.TimestampTz)]
    [InlineData("ref", "\"6F9619FF-8B86-D011-B42D-00CF4FC964FF\"", SqlParameterType.Uuid)]
    [InlineData("id", "\"5\"", SqlParameterType.Int64)]
    [InlineData("flag", "\"true\"", SqlParameterType.Boolean)]
    [InlineData("code", "7", SqlParameterType.String)]
    [InlineData("code", "\"2024-10-01\"", SqlParameterType.String)]
    public void Value_has_the_type_of_its_column(string column, string json, SqlParameterType expected)
    {
        var predicate = Typed(Filter(column, "EQ", json));

        predicate.Parameters.Values.Single().Type.ShouldBe(expected);
        ColumnTypedRowPolicies.Bind(predicate, Table).ShouldBeSameAs(predicate);
    }

    [Theory]
    [InlineData("day", "\"yesterday\"")]
    [InlineData("day", "20241001")]
    [InlineData("day", "\"2024-02-30\"")]
    [InlineData("at", "\"2025-02-01T00:00:00+02:00\"")]
    [InlineData("ref", "\"6f9619ff\"")]
    [InlineData("id", "\"many\"")]
    public void Value_that_does_not_fit_is_refused_at_decision_and_when_it_is_stored(string column, string json)
    {
        var filter = Filter(column, "EQ", json);

        var refused = Should.Throw<PolicyValueTypeException>(() => Typed(filter));
        refused.Message.ShouldNotContain(json.Trim('"'));
        Should.Throw<InvalidOperationException>(() => ColumnTypedRowPolicies.EnsureFits([filter], Table)).Message.ShouldContain(column);

        var decision = Allowed().WithAdditionalRowPolicy(Policy(new TypedRowFilterBuilder().Build([filter], default, TargetSqlDialect.PostgreSql)));
        ColumnTypedRowPolicies.Apply(decision, Table).IsAllowed.ShouldBeFalse();
    }

    [Fact]
    public void Decision_keeps_its_parts_in_step_with_the_typed_policy()
    {
        var grant = Policy(new TypedRowFilterBuilder().Build([Filter("day", "GTE", "\"2024-10-01\"")], default, TargetSqlDialect.PostgreSql));
        var hard = Policy(new TypedRowFilterBuilder().Build([Filter("ref", "IN", "[\"6f9619ff-8b86-d011-b42d-00cf4fc964ff\"]")], default, TargetSqlDialect.PostgreSql, new PolicyParameterNamer("__gql_vf_")));

        var applied = new AppliedVirtualFilterBinding(new VirtualFilter { Name = "hard" }, new FilterBinding { FilterName = "hard", TargetPattern = "*" }, 1);
        var typed = ColumnTypedRowPolicies.Apply(Allowed().WithAdditionalRowPolicy(grant).WithMandatoryPredicate(hard, ["hard"], [applied]), Table);

        typed.RequireTypedRowPolicy().IsAllowed.ShouldBeTrue();
        typed.RowFilterParameters!.Values.Select(v => v!.GetType()).ShouldBe([typeof(DateOnly), typeof(Guid)], ignoreOrder: true);
        typed.WithoutEnforcedVirtualFilters([applied]).RowFilterParameters!.Values.Single().ShouldBeOfType<DateOnly>();
    }

    [Fact]
    public void Rows_with_typed_or_text_values_are_filtered_alike()
    {
        var predicate = new TypedRowFilterBuilder().Build(
            [Filter("day", "GTE", "\"2024-10-01\""), Filter("ref", "EQ", "\"6f9619ff-8b86-d011-b42d-00cf4fc964ff\"")], default, TargetSqlDialect.PostgreSql);
        var uuid = Guid.Parse("6f9619ff-8b86-d011-b42d-00cf4fc964ff");
        List<IReadOnlyDictionary<string, object?>> rows =
        [
            Row(1, new DateOnly(2024, 10, 1), uuid),
            Row(2, new DateTime(2024, 10, 2), uuid.ToString()),
            Row(3, "2024-12-31", uuid.ToString().ToUpperInvariant()),
            Row(4, "2024-09-30", uuid),
            Row(5, "not a date", uuid),
            Row(6, null, uuid),
            Row(7, new DateOnly(2025, 1, 1), Guid.NewGuid()),
        ];

        PolicyPredicateRowEvaluator.Filter(rows, predicate, Table).Select(r => r["id"]).ShouldBe([1, 2, 3]);
    }

    private static Dictionary<string, object?> Row(int id, object? day, object? reference) => new() { ["id"] = id, ["day"] = day, ["ref"] = reference };

    private static TableAccessDecision Allowed() =>
        TableAccessDecision.Allowed(Table.Identifier, new Dictionary<string, ColumnAccessLevel>(), rowFilterSql: null, hasUnconstrainedColumnAllow: true);

    private static PolicyPredicateRowPolicy Policy(PolicyPredicate predicate) => new(predicate, TargetSqlDialect.PostgreSql, new PolicyPredicateRenderer());
}

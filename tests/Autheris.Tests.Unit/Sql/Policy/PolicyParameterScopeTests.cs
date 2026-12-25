namespace Autheris.Tests.Unit.Sql.Policy;

using Autheris.Application.Identity.Attributes;
using Autheris.Application.Sql.Policy;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;

[Trait("Category", "Security")]
public sealed class PolicyParameterScopeTests
{
    [Fact]
    public void Equal_values_share_a_name_and_other_values_get_a_free_one()
    {
        var scope = new PolicyParameterScope();
        var first = Equal(("p0", "EU"));
        var same = Equal(("p0", "EU"));
        // The names a rename would choose are taken: one by this predicate, one by an earlier one.
        scope.Add(Equal(("__gql_rls_m1", "taken")));
        var other = Equal(("p0", "US"), ("__gql_rls_m0", "own"));

        scope.Add(first).ShouldBeSameAs(first);
        scope.Add(same).ShouldBeSameAs(same);
        var renamed = scope.Add(other);

        renamed.Parameters.ToDictionary(static p => p.Key, static p => p.Value.Value).ShouldBe(
            new Dictionary<string, object?> { ["__gql_rls_m2"] = "US", ["__gql_rls_m0"] = "own" }, ignoreOrder: true);
        first.And(renamed).Parameters.Count.ShouldBe(3);
        scope.Add(Equal(("p0", "US"))).Parameters.Keys.ShouldBe(["__gql_rls_m2"], "the same parameter of another predicate gets the same new name");
    }

    [Fact]
    public void Many_tables_with_the_same_names_are_named_without_a_search_over_all_earlier_names()
    {
        // 300 tables with 100 values each: the names of one table do not get slower with the number of the tables before it.
        var scope = new PolicyParameterScope();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var table = 0; table < 300; table++)
        {
            var values = Enumerable.Range(0, 100).Select(i => ($"p{i}", $"{table}-{i}")).ToArray();
            names.UnionWith(scope.Add(Equal(values)).Parameters.Keys);
        }

        names.Count.ShouldBe(30_000);
    }

    [Fact]
    public void Names_that_differ_in_case_only_are_one_name()
    {
        var scope = new PolicyParameterScope();
        scope.Add(Equal(("p0", "EU")));

        scope.Add(Equal(("P0", "US"))).Parameters.Keys.ShouldBe(["__gql_rls_m0"]);
    }

    [Fact]
    public void Markers_of_a_text_filter_are_taken()
    {
        var scope = new PolicyParameterScope();
        scope.ReserveMarkers(["@p0"]);

        scope.Add(Equal(("p0", "EU"))).Parameters.Keys.ShouldBe(["__gql_rls_m0"]);
    }

    [Fact]
    public void Caller_attribute_with_two_values_is_refused()
    {
        var name = CallerAttributeParameterName.Format("cost_center", 0);
        var scope = new PolicyParameterScope();
        scope.Add(Equal((name, "CC100")));

        Should.Throw<PolicyConflictException>(() => scope.Add(Equal((name, "CC200"))));
    }

    private static PolicyPredicate Equal(params (string Name, string Value)[] parameters)
    {
        Expression? expression = null;
        foreach (var (name, _) in parameters)
        {
            Expression comparison = new BinaryExpression(
                PolicyParameterNamer.Column("region"), BinaryOperator.Equal, new PolicyParameterExpression(name, SqlParameterType.String, ParameterOrigin.Policy));
            expression = expression is null ? comparison : new BinaryExpression(expression, BinaryOperator.Or, comparison);
        }

        return PolicyPredicate.Create(expression!, parameters.ToDictionary(static p => p.Name, static p => new PolicyValue(p.Value, SqlParameterType.String)));
    }
}

namespace Autheris.Tests.Unit.Governance.Writes;

using System.Collections.Generic;
using Autheris.Application.Governance.Writes;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

public sealed partial class TableWritePolicyAndBoundedWriteTests
{
    /// <summary>A row policy that reads its keys from another table names the protected table by the reserved alias, which no write statement has.</summary>
    [Fact]
    [Trait("Category", "Security")]
    public void Row_policy_with_keys_of_another_table_refers_to_the_written_table_by_its_name()
    {
        var update = BoundedWriteSqlBuilder.BuildUpdateByPk(TargetSqlDialect.PostgreSql, BuildParamsMetadata(), [new("param_id", "p-42")], [new("param_value", "1")], KeySourcePolicy("keys"));
        var upsert = BoundedWriteSqlBuilder.BuildUpsert(
            TargetSqlDialect.PostgreSql, BuildParamsMetadata(), [new("param_id", "p-42"), new("param_value", "1")], ["param_id"], new HashSet<string> { "param_id" }, KeySourcePolicy("keys"));

        update.Sql.ShouldContain("\"k\".\"department\" = \"report_params\".\"department_id\"");
        (update.Sql + upsert.Sql).ShouldNotContain(TrinoSqlEngine.RowFilterAliases.Target);
        upsert.Sql.ShouldContain("\"k\".\"department\" = ");

        // A key table under the name of the written table would take the reference for its own column.
        Should.Throw<System.Security.SecurityException>(() =>
            BoundedWriteSqlBuilder.BuildDeleteByPk(TargetSqlDialect.PostgreSql, BuildParamsMetadata(), [new("param_id", "p-42")], KeySourcePolicy("report_params", alias: null)));
    }

    private static PolicyPredicate KeySourcePolicy(string table, string? alias = "k")
    {
        static SqlIdentifier Quoted(string name) => new(name, true);
        var match = new BinaryExpression(
            new ColumnReference(new SqlQualifiedName([Quoted(alias ?? table), Quoted("department")])),
            BinaryOperator.Equal,
            new ColumnReference(new SqlQualifiedName([Quoted(TrinoSqlEngine.RowFilterAliases.Target), Quoted("department_id")])));
        var keys = new QuerySpecification(
            false, [new ColumnSelectItem(new LiteralExpression(1L, LiteralType.Integer), null)],
            new NamedTableSource(new SqlQualifiedName([Quoted("main"), Quoted(table)]), alias is null ? null : Quoted(alias)), match, null, null);
        return PolicyPredicate.Create(new ExistsExpression(new SelectStatement(null, keys, null, null)), new Dictionary<string, PolicyValue>());
    }
}

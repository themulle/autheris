namespace TrinoSqlEngine.Ast.Generators;

using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// A projected predicate that is emitted as <c>CASE</c> (SQL Server, Oracle) keeps an unknown result as NULL when it can be unknown and is
/// written twice for that. A predicate with a subquery or a volatile function is not repeated.
/// </summary>
internal static class ProjectedPredicates
{
    internal static bool CanBeNull(Expression expression) => expression switch
    {
        BinaryExpression b when b.Operator is BinaryOperator.Equal or BinaryOperator.NotEqual or BinaryOperator.LessThan
            or BinaryOperator.LessThanOrEqual or BinaryOperator.GreaterThan or BinaryOperator.GreaterThanOrEqual
            or BinaryOperator.And or BinaryOperator.Or => !SqlDialectGeneratorBase.ContainsSubqueryOrVolatile(expression),
        UnaryExpression { Operator: UnaryOperator.Not } => !SqlDialectGeneratorBase.ContainsSubqueryOrVolatile(expression),
        LikeExpression or InListExpression or BetweenExpression => !SqlDialectGeneratorBase.ContainsSubqueryOrVolatile(expression),
        _ => false
    };
}

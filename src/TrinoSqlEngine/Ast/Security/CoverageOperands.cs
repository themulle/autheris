namespace TrinoSqlEngine.Ast.Security;

using TrinoSqlEngine.Ast.Nodes;

/// <summary>The operand of the one-operand expressions the coverage verifier walks through (<see cref="SecurityCoverageVerifier"/>).</summary>
internal static class CoverageOperands
{
    /// <summary>
    /// #1966: a JSON function is never part of a policy (the policy parser rejects it), and its argument never holds a subquery (the builder
    /// rejects one); the proof does not trust either.
    /// </summary>
    public static Expression OnlyOperand(Expression e, bool inPolicy) => e switch
    {
        ParenthesizedExpression p => p.Expression,
        UnaryExpression u => u.Operand,
        CastExpression c => c.Operand,
        ExtractExpression x => x.Source,
        DateFunctionExpression d => d.Source,
        JsonValueExpression or JsonExistsExpression when inPolicy => throw new SecurityCoverageException("An injected security predicate contains a JSON function."),
        JsonValueExpression { Input: var input } when !ContainsSubquery(input) => input,
        JsonExistsExpression { Input: var input } when !ContainsSubquery(input) => input,
        JsonValueExpression or JsonExistsExpression => throw new SecurityCoverageException("A JSON function argument contains a subquery."),
        _ => throw new SecurityCoverageException($"Expression node '{e.GetType().Name}' is not supported by the coverage verifier.")
    };

    private static bool ContainsSubquery(Expression e)
    {
        bool found = false;
        AstReflection.Walk(e, node =>
        {
            found |= node is SelectStatement or ExistsExpression or InSubqueryExpression or ScalarSubqueryExpression or QuantifiedComparisonExpression;
            return !found;
        });
        return found;
    }
}

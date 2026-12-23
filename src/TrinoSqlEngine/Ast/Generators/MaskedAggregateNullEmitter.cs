namespace TrinoSqlEngine.Ast.Generators;

using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;

/// <summary>Emits a <see cref="MaskedAggregateNullExpression"/> from existing nodes, so each dialect keeps its own type names.</summary>
internal static class MaskedAggregateNullEmitter
{
    /// <summary>
    /// <c>CAST(NULL AS type)</c>, or <c>CAST(CASE WHEN COUNT(*) IS NULL THEN CAST(NULL AS type) END AS type)</c> when the block must keep its
    /// implicit group. COUNT(*) is never NULL, so the value is NULL either way. The outer cast keeps precision and scale, which PostgreSQL
    /// drops from the result of a CASE without ELSE.
    /// </summary>
    public static void Format(SqlDialectGeneratorBase generator, MaskedAggregateNullExpression node, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (!MaskedAggregateType.TryParseCanonical(node.TypeName, generator.TargetDialect, out var type))
        {
            throw new SqlCompileNotSupportedException(SqlCompileNotSupportedReason.Construct, "type of a masked aggregate");
        }

        // A bare Trino decimal would be spelled decimal(38,0); the unconstrained type has only its native name.
        bool unconstrained = type is { Kind: MaskedAggregateTypeKind.Decimal, Precision: null };
        string typeName = !unconstrained ? node.TypeName : generator.TargetDialect == TargetSqlDialect.Oracle ? "NUMBER" : "numeric";
        Expression typedNull = new CastExpression(new LiteralExpression(null, LiteralType.Null), typeName, IsNativeType: unconstrained);
        if (node.KeepsSingleRow)
        {
            var count = new FunctionCallExpression(new SqlQualifiedName("COUNT"), [], IsStar: true);
            var anchored = new CaseExpression(null, [new WhenClause(new UnaryExpression(UnaryOperator.IsNull, count), typedNull)], null);
            typedNull = new CastExpression(anchored, typeName, IsNativeType: unconstrained);
        }

        generator.GenerateExpression(typedNull, ref builder, context);
    }
}

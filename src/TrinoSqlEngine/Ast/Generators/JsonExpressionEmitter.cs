namespace TrinoSqlEngine.Ast.Generators;

using System;
using System.Collections.Generic;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Nodes;

internal static class JsonExpressionEmitter
{
    public static void FormatExtended(SqlDialectGeneratorBase generator, Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        switch (expression)
        {
            case JsonObjectExpression jsonObj: generator.FormatJsonObject(ref builder, jsonObj, context); break;
            case JsonArrayAggExpression jsonArr: generator.FormatJsonArrayAgg(ref builder, jsonArr, context); break;
            case MaskedAggregateNullExpression node: MaskedAggregateNullEmitter.Format(generator, node, ref builder, context); break;
            default: throw new NotSupportedException($"Unsupported expression: {expression.GetType().Name}");
        }
    }

    public static void AppendJsonKeyLiteral(ref ValueStringBuilder builder, string key)
    {
        builder.Append('\'');
        for (int i = 0; i < key.Length; i++)
        {
            char c = key[i];
            if (c == '\'')
            {
                builder.Append("''");
            }
            else
            {
                builder.Append(c);
            }
        }
        builder.Append('\'');
    }

    public static string EscapeJsonKeyLiteral(string key) =>
        key.Replace("'", "''", StringComparison.Ordinal);

    public static void FormatJsonOrderBy(
        SqlDialectGeneratorBase generator,
        ref ValueStringBuilder builder,
        IReadOnlyList<OrderByElement> orderBy,
        SqlEmitterContext context)
    {
        builder.Append(" ORDER BY ");
        for (int i = 0; i < orderBy.Count; i++)
        {
            if (i > 0) builder.Append(", ");
            var item = orderBy[i];
            generator.GenerateExpression(item.Expression, ref builder, context);
            if (item.Direction == SortDirection.Descending)
            {
                builder.Append(" DESC");
            }

            if (item.NullOrder == NullOrdering.First)
            {
                builder.Append(" NULLS FIRST");
            }
            else if (item.NullOrder == NullOrdering.Last)
            {
                builder.Append(" NULLS LAST");
            }
        }
    }
}

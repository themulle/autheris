namespace TrinoSqlEngine.Ast.Generators;

using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class SqlServerDialectGenerator
{
    protected internal override void FormatJsonObject(ref ValueStringBuilder builder, JsonObjectExpression json, SqlEmitterContext context)
    {
        builder.Append("JSON_OBJECT(");
        for (int i = 0; i < json.Fields.Count; i++)
        {
            if (i > 0) builder.Append(", ");
            JsonExpressionEmitter.AppendJsonKeyLiteral(ref builder, json.Fields[i].Key);
            builder.Append(": ");
            GenerateExpression(json.Fields[i].Value, ref builder, context);
        }
        builder.Append(')');
    }

    protected internal override void FormatJsonArrayAgg(ref ValueStringBuilder builder, JsonArrayAggExpression json, SqlEmitterContext context)
    {
        if (json.CoalesceEmptyArray)
        {
            builder.Append("COALESCE(");
        }

        builder.Append("JSON_ARRAYAGG(");
        GenerateExpression(json.Element, ref builder, context);
        if (json.OrderBy is { Count: > 0 } orderBy)
        {
            JsonExpressionEmitter.FormatJsonOrderBy(this, ref builder, orderBy, context);
        }
        builder.Append(')');

        if (json.CoalesceEmptyArray)
        {
            builder.Append(", '[]')");
        }
    }
}

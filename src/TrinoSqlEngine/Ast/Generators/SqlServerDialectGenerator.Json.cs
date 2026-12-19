namespace TrinoSqlEngine.Ast.Generators;

using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class SqlServerDialectGenerator
{
    /// <summary>
    /// Formats a SQL Server <c>FOR JSON PATH</c> subquery wrapper for tree/JSON projection queries.
    /// Uses <c>ISNULL(..., N'[]')</c> when <paramref name="coalesceEmptyArray"/> is true to preserve
    /// <c>nvarchar(max)</c> return type and existing emitted SQL.
    /// </summary>
    public static string FormatForJsonPathSql(
        string selectBodySql,
        bool includeNullValues = true,
        bool withoutArrayWrapper = false,
        bool coalesceEmptyArray = false,
        bool wrapJsonQuery = false)
    {
        var options = (includeNullValues, withoutArrayWrapper) switch
        {
            (true, true) => " FOR JSON PATH, INCLUDE_NULL_VALUES, WITHOUT_ARRAY_WRAPPER",
            (true, false) => " FOR JSON PATH, INCLUDE_NULL_VALUES",
            (false, true) => " FOR JSON PATH, WITHOUT_ARRAY_WRAPPER",
            (false, false) => " FOR JSON PATH"
        };

        var inner = $"({selectBodySql}{options})";
        var expr = coalesceEmptyArray ? $"ISNULL({inner}, N'[]')" : inner;
        return wrapJsonQuery ? $"JSON_QUERY({expr})" : expr;
    }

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

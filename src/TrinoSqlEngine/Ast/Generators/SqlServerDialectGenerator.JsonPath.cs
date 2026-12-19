namespace TrinoSqlEngine.Ast.Generators;

using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>#1966: SQL Server emission of the governed JSON_VALUE/JSON_EXISTS subset.</summary>
public sealed partial class SqlServerDialectGenerator
{
    /// <summary>JSON_PATH_EXISTS exists from SQL Server 2022, the same version gate as the native IS DISTINCT FROM.</summary>
    private bool EmitsJsonPathExists => _nativeIsDistinctFrom;

    /// <summary>#1966: the JSON functions have their own form on this dialect; everything else is the base emission.</summary>
    private void GenerateJsonOrBase(Expression expression, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        switch (expression)
        {
            case JsonValueExpression jsonValue:
                FormatJsonValue(ref builder, jsonValue, context);
                break;
            case JsonExistsExpression jsonExists:
                FormatJsonExists(ref builder, jsonExists, context);
                break;
            default:
                base.GenerateExpression(expression, ref builder, context);
                break;
        }
    }

    /// <summary>
    /// #1966: lax <c>JSON_VALUE</c> returns NULL for a missing item and for an object or array; a RETURNING type is a <c>TRY_CAST</c> of the text,
    /// so a value that does not convert is NULL (Trino: NULL ON ERROR).
    /// </summary>
    private void FormatJsonValue(ref ValueStringBuilder builder, JsonValueExpression json, SqlEmitterContext context)
    {
        if (json.ReturningType is not null) builder.Append("TRY_CAST(");
        builder.Append("JSON_VALUE(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path, nationalLiteral: true));
        builder.Append(')');
        if (json.ReturningType is null) return;
        builder.Append(" AS ");
        AppendStructural(ref builder, context, FormatTypeName(ParseTypeName(json.ReturningType)));
        builder.Append(')');
    }

    /// <summary>
    /// #1966: <c>JSON_PATH_EXISTS</c> exists from SQL Server 2022; an older (or unknown, the 2017 default) version has no form of the same
    /// meaning and is refused.
    /// </summary>
    private void FormatJsonExists(ref ValueStringBuilder builder, JsonExistsExpression json, SqlEmitterContext context)
    {
        if (!EmitsJsonPathExists)
        {
            throw UnsupportedConstruct("JSON_EXISTS before SQL Server 2022", TargetDialect, TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.JsonExists);
        }

        builder.Append("(JSON_PATH_EXISTS(");
        GenerateExpression(json.Input, ref builder, context);
        builder.Append(", ");
        AppendConstantFragment(ref builder, context, SqlJsonPathLiteral.Render(json.Path, nationalLiteral: true));
        builder.Append(") = ");
        AppendInlineInteger(ref builder, 1, context);
        builder.Append(')');
    }
}

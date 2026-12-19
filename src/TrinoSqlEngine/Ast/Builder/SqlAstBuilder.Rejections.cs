namespace TrinoSqlEngine.Ast.Builder;

using Antlr4.Runtime;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class SqlAstBuilder
{
    /// <summary>
    /// Like <see cref="Unsupported(string)"/>, and names a catalogued statement-structure construct with its position, but only while the
    /// builder parses client statement text. A policy-text builder keeps the unnamed rejection.
    /// </summary>
    private AstBuildException Unsupported(string construct, string publicConstruct, IToken? at) =>
        _options.ExposeRejectionDetails && SqlConstructCatalog.IsPublic(publicConstruct)
            ? new($"SQL construct {construct} is not supported by the AST compiler.", publicConstruct, at?.Line, at is null ? null : at.Column + 1)
            : Unsupported(construct);

    // #1968: constructs without AST support that used to reach only the generic VisitChildren rejection are named explicitly.

    public override SqlNode VisitAtLocal(SqlBaseParser.AtLocalContext context) =>
        throw Unsupported("AT LOCAL", SqlConstructCatalog.AtLocal, context.AT().Symbol);

    public override SqlNode VisitJsonQuery(SqlBaseParser.JsonQueryContext context) =>
        throw Unsupported("JSON_QUERY", SqlConstructCatalog.JsonQuery, context.JSON_QUERY().Symbol);

    public override SqlNode VisitJsonObject(SqlBaseParser.JsonObjectContext context) =>
        throw Unsupported("JSON_OBJECT", SqlConstructCatalog.JsonObject, context.JSON_OBJECT().Symbol);

    public override SqlNode VisitJsonArray(SqlBaseParser.JsonArrayContext context) =>
        throw Unsupported("JSON_ARRAY", SqlConstructCatalog.JsonArray, context.JSON_ARRAY().Symbol);

    public override SqlNode VisitJsonTable(SqlBaseParser.JsonTableContext context) =>
        throw Unsupported("JSON_TABLE", SqlConstructCatalog.JsonTable, context.JSON_TABLE().Symbol);
}

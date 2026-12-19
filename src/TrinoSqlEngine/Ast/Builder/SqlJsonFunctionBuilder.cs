namespace TrinoSqlEngine.Ast.Builder;

using System;
using System.Collections.Generic;
using Antlr4.Runtime;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>
/// #1966: builds the governed <c>JSON_VALUE</c>/<c>JSON_EXISTS</c> subset for <see cref="SqlAstBuilder"/>. Every optional child of the two grammar
/// alternatives and of <c>jsonPathInvocation</c> is either consumed or rejected: <c>FORMAT</c>, <c>AS path_name</c>, <c>PASSING</c>, non-default
/// <c>ON EMPTY</c>/<c>ON ERROR</c> behaviors, an unsupported <c>RETURNING</c> type, a subquery argument and every path outside
/// <see cref="SqlJsonPath"/> fail closed. Messages never echo the path text. Only a builder with <c>AllowJsonFunctions</c> (the governed compiler)
/// builds the nodes; every other parser keeps rejecting both constructs.
/// </summary>
internal sealed class SqlJsonFunctionBuilder(
    AstBuilderOptions options,
    Func<ParserRuleContext, Expression> visit,
    Func<string, string, IToken?, AstBuildException> unsupported)
{
    public JsonValueExpression Value(SqlBaseParser.JsonValueContext context)
    {
        const string Label = SqlConstructCatalog.JsonValue;
        var (input, path) = PathInvocation(context.jsonPathInvocation(), Label, context.Start);

        string? returning = null;
        if (context.type() is { } type)
        {
            var tokens = new List<string>();
            ParseTreeText.CollectTerminalTexts(type, tokens);
            returning = JsonValueReturningTypes.Canonicalize(string.Join(' ', tokens))
                ?? throw unsupported("JSON_VALUE RETURNING type", Label, type.Start);
            if (returning == JsonValueReturningTypes.Varchar)
            {
                returning = null;   // the default: no conversion
            }
        }

        // Only the default NULL ON EMPTY / NULL ON ERROR is supported; ERROR and DEFAULT <expr> fail closed.
        foreach (var behavior in new[] { context.emptyBehavior, context.errorBehavior })
        {
            if (behavior is not null && behavior.NULL() is null)
            {
                throw unsupported("JSON_VALUE ON EMPTY/ON ERROR behavior", Label, behavior.Start);
            }
        }

        return new JsonValueExpression(input, path, returning);
    }

    public JsonExistsExpression Exists(SqlBaseParser.JsonExistsContext context)
    {
        const string Label = SqlConstructCatalog.JsonExists;
        var (input, path) = PathInvocation(context.jsonPathInvocation(), Label, context.Start);

        // Only the default FALSE ON ERROR is supported; TRUE, UNKNOWN and ERROR ON ERROR fail closed.
        if (context.jsonExistsErrorBehavior() is { } behavior && behavior.FALSE() is null)
        {
            throw unsupported("JSON_EXISTS ON ERROR behavior", Label, behavior.Start);
        }

        return new JsonExistsExpression(input, path);
    }

    private (Expression Input, string Path) PathInvocation(SqlBaseParser.JsonPathInvocationContext invocation, string label, IToken start)
    {
        if (!options.AllowJsonFunctions)
        {
            throw unsupported(label, label, start);
        }

        var valueExpression = invocation.jsonValueExpression();
        if (valueExpression.jsonRepresentation() is { } format)
        {
            throw unsupported($"{label} FORMAT clause", label, format.Start);
        }

        if (invocation.pathName is { } pathName)
        {
            throw unsupported($"{label} path name", label, pathName.Start);
        }

        if (invocation.PASSING() is { } passing)
        {
            throw unsupported($"{label} PASSING clause", label, passing.Symbol);
        }

        // A unicode literal (U&'...', UESCAPE) is not a plain path; only the basic string literal is read.
        if (invocation.path is not SqlBaseParser.BasicStringLiteralContext pathLiteral)
        {
            throw unsupported($"{label} path literal", label, invocation.path.Start);
        }

        // fixed message: the submitted path is never echoed.
        string canonical = SqlJsonPath.TryCanonicalize(SqlIdentifierHelper.UnquoteStringLiteral(pathLiteral.GetText()), out _)
            ?? throw unsupported($"{label} path syntax", label, pathLiteral.Start);

        var input = visit(valueExpression.expression());
        bool subquery = false;
        Security.AstReflection.Walk(input, node =>
        {
            subquery |= node is SelectStatement;
            return !subquery;
        });
        if (subquery)
        {
            throw unsupported($"subquery in a {label} argument", label, valueExpression.Start);
        }

        return (input, canonical);
    }
}

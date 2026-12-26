namespace TrinoSqlEngine.Ast.Generators;

using System;
using System.Globalization;
using System.Linq;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Buffer;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;

public sealed partial class SqlServerDialectGenerator
{
    /// <summary>
    /// Issue #1334: T-SQL expresses correlated lateral joins via <c>CROSS APPLY</c> / <c>OUTER APPLY</c>, which take no <c>ON</c>
    /// clause. <c>CROSS JOIN LATERAL</c> and <c>INNER JOIN LATERAL ... ON true</c> map to <c>CROSS APPLY</c>;
    /// <c>LEFT [OUTER] JOIN LATERAL ... ON true</c> maps to <c>OUTER APPLY</c>. Any non-trivial <c>ON</c> predicate, unsupported
    /// join kind (<c>RIGHT</c>/<c>FULL</c>/<c>NATURAL</c>/<c>USING</c>), or standalone <c>LATERAL</c> fails closed.
    /// </summary>
    protected override void GenerateTableSource(TableSource source, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        if (source is JoinedTableSource { Right: LateralTableSource lateral } joined)
        {
            GenerateLateralApply(joined, lateral, ref builder, context);
            return;
        }

        if (source is LateralTableSource)
        {
            throw UnsupportedLateral("LATERAL without a preceding table source on SQL Server");
        }

        base.GenerateTableSource(source, ref builder, context);
    }

    private void GenerateLateralApply(JoinedTableSource joined, LateralTableSource lateral, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        ExecutionStackGuard.Ensure();
        string applyKeyword = joined.Type switch
        {
            JoinType.Cross when joined.Condition is null => " CROSS APPLY ",
            JoinType.Inner when IsTrivialTrueCondition(joined.Condition) => " CROSS APPLY ",
            JoinType.LeftOuter when IsTrivialTrueCondition(joined.Condition) => " OUTER APPLY ",
            _ => throw UnsupportedLateral($"LATERAL {joined.Type} join on SQL Server")
        };

        GenerateTableSource(joined.Left, ref builder, context);
        builder.Append(applyKeyword);
        builder.Append('(');
        GenerateApplySelect(lateral.Subquery, ref builder, context);
        builder.Append(')');
        builder.Append(TableAliasKeyword);
        FormatIdentifier(ref builder, lateral.Alias, context);
        AppendColumnAliasList(ref builder, lateral.ColumnAliases, context);
    }

    private void GenerateApplySelect(SelectStatement statement, ref ValueStringBuilder builder, SqlEmitterContext context)
    {
        ExecutionStackGuard.Ensure();
        if (statement.With != null)
        {
            throw UnsupportedLateral("LATERAL subquery with WITH clause on SQL Server");
        }

        EnsureNullPlacementIsExecutable(statement);
        if (statement.Body is QuerySpecification spec && statement.Pagination is { Limit: not null, Offset: null } pagination)
        {
            if (pagination.WithTies && statement.OrderBy == null)
            {
                throw new TrinoSqlEngine.Ast.Builder.AstBuildException("FETCH … WITH TIES requires an ORDER BY clause.");
            }

            builder.Append("SELECT ");
            if (spec.Distinct)
            {
                builder.Append("DISTINCT ");
            }

            builder.Append("TOP (");
            GenerateStructuralInteger(pagination.Limit, ref builder, context);
            builder.Append(pagination.WithTies ? ") WITH TIES " : ") ");
            GenerateQuerySpecificationRemainder(spec, ref builder, context);

            if (statement.OrderBy != null)
            {
                builder.Append(' ');
                GenerateOrderBy(statement.OrderBy, spec.Projections, ref builder, context);
            }

            return;
        }

        GenerateSelect(statement, ref builder, context);

        if (statement.OrderBy != null && statement.Pagination == null)
        {
            builder.Append(" OFFSET ");
            AppendInlineInteger(ref builder, 0, context);
            builder.Append(" ROWS");
        }
    }

    /// <summary>
    /// T-SQL sorts distinct rows and the rows of a set operation by output columns only, never by the CASE that places NULL. Where the default
    /// place of NULL (first ascending, last descending) is asked for, no CASE is needed.
    /// </summary>
    private static void EnsureNullPlacementIsExecutable(SelectStatement statement)
    {
        if (statement.OrderBy is { } orderBy && statement.Body is SetOperationQuery or QuerySpecification { Distinct: true }
            && orderBy.Elements.Any(static e => e.NullOrder == (e.Direction == SortDirection.Descending ? NullOrdering.First : NullOrdering.Last)))
        {
            throw new TrinoSqlEngine.Ast.Builder.AstBuildException(
                "NULLS FIRST or NULLS LAST is not supported on SQL Server for SELECT DISTINCT and set operations; put the query into a subquery and sort its result.");
        }
    }

    private static bool IsTrivialTrueCondition(JoinCondition? condition)
    {
        if (condition is not OnJoinCondition on) return false;
        var expr = on.Predicate;
        while (expr is ParenthesizedExpression paren)
        {
            expr = paren.Expression;
        }

        if (expr is LiteralExpression { Type: LiteralType.Boolean, Value: true })
        {
            return true;
        }

        return expr is BinaryExpression
        {
            Operator: BinaryOperator.Equal,
            Left: LiteralExpression { Type: LiteralType.Integer, Value: not null } left,
            Right: LiteralExpression { Type: LiteralType.Integer, Value: not null } right
        } && Convert.ToInt64(left.Value, CultureInfo.InvariantCulture) == 1
          && Convert.ToInt64(right.Value, CultureInfo.InvariantCulture) == 1;
    }

    private static SqlCompileNotSupportedException UnsupportedLateral(string detail) =>
        new(SqlCompileNotSupportedReason.Construct, detail, TrinoSqlEngine.Ast.Builder.SqlConstructCatalog.Lateral);
}

namespace TrinoSqlEngine.Ast.Visitors;

using System.Globalization;
using TrinoSqlEngine.Ast.Nodes;

/// <summary>The enforced row cap of the root read (<see cref="AstSecurityVisitorOptions.EnforcedMaxRows"/>).</summary>
internal static class RootPagination
{
    public static PaginationClause Enforce(PaginationClause? pagination, AstSecurityVisitorOptions options)
    {
        if (options.BindPageOffset)
        {
            return new PaginationClause(
                Offset: new PageOffsetParameterExpression(),
                Limit: new LiteralExpression(options.EnforcedMaxRows, LiteralType.Integer));
        }

        // M-22: WITH TIES can return more rows than the limit, so it is downgraded to ONLY under an enforced cap.
        return pagination is not null
            ? pagination with { Limit = ClampLimit(pagination.Limit, options.EnforcedMaxRows), WithTies = false }
            : new PaginationClause(null, new LiteralExpression(options.EnforcedMaxRows, LiteralType.Integer));
    }

    private static Expression ClampLimit(Expression? existingLimit, long maxRows)
    {
        if (existingLimit is LiteralExpression lit && lit.Value != null)
        {
            if (long.TryParse(lit.Value.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long existingVal))
            {
                if (existingVal <= maxRows) return existingLimit;
            }
        }
        return new LiteralExpression(maxRows, LiteralType.Integer);
    }
}

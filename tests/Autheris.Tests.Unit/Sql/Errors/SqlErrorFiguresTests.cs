namespace Autheris.Tests.Unit.Sql.Errors;

using System;
using Autheris.Application.Policy.WriteGrants;
using Autheris.Application.Sql.Errors;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using Xunit;

/// <summary>#1650: the cost and retry figures of a governed SQL error, read the same way by every surface, also from a wrapped rejection.</summary>
public sealed class SqlErrorFiguresTests
{
    private static SqlErrorFigures Figures(Exception ex)
    {
        SqlCompilerErrorMapper.TryMap(ex, out var mapped).ShouldBeTrue();
        return SqlErrorFigures.From(ex, mapped);
    }

    [Fact]
    public void TopLevelCost_CarriesEstimateAndCeiling()
    {
        Figures(new SqlCostExceededException(120, 100)).ShouldBe(new SqlErrorFigures(120, 100, null));
    }

    [Fact]
    public void WrappedCost_CarriesEstimateAndCeiling()
    {
        var ex = new InvalidOperationException("outer", new AggregateException(new SqlCostExceededException(120, 100)));

        Figures(ex).ShouldBe(new SqlErrorFigures(120, 100, null));
    }

    [Fact]
    public void WrappedQuotaAndBudget_CarryRetryAfter()
    {
        Figures(new InvalidOperationException("outer", new SqlQuotaExhaustedException(7))).ShouldBe(new SqlErrorFigures(null, null, 7));
        Figures(new InvalidOperationException("outer", new WriteBudgetExhaustedException("r", 13))).ShouldBe(new SqlErrorFigures(null, null, 13));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void FiguresOnlyForMatchingCode()
    {
        // A cost rejection in the chain adds nothing to an answer mapped to another code (a security denial, for example).
        var ex = new InvalidOperationException("outer", new SqlCostExceededException(120, 100));

        SqlErrorFigures.From(ex, new SqlErrorMapping(403, GovernedSqlErrorCodes.PolicyViolation, "fixed")).ShouldBe(default);
        SqlErrorFigures.From(new SqlQuotaExhaustedException(7), new SqlErrorMapping(400, GovernedSqlErrorCodes.QueryCostExceeded, "fixed")).ShouldBe(default);
        SqlErrorFigures.From(null, new SqlErrorMapping(400, GovernedSqlErrorCodes.QueryCostExceeded, "fixed")).ShouldBe(default);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ChainWalk_IsBounded()
    {
        Exception ex = new SqlCostExceededException(120, 100);
        for (int i = 0; i < 8; i++)
        {
            ex = new InvalidOperationException("outer", ex);
        }

        SqlErrorFigures.From(ex, new SqlErrorMapping(400, GovernedSqlErrorCodes.QueryCostExceeded, "fixed")).ShouldBe(default);
    }
}

namespace Autheris.Tests.Integration;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Shouldly;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

public sealed partial class AstCompilerSqlServerExecutionTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task Log_BaseFirst_MatchesTrino()
    {
        if (!_db.IsAvailable) return;
        var rows = await RunAsync("SELECT log(2, 8) FROM nums");
        Convert.ToDouble(rows.Single()[0]).ShouldBe(3d, 1e-9);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Ln_ReturnsNaturalLog()
    {
        if (!_db.IsAvailable) return;
        var rows = await RunAsync("SELECT ln(10) FROM nums");
        Convert.ToDouble(rows.Single()[0]).ShouldBe(Math.Log(10), 1e-9);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task Log_OnRowPolicyTable_IsRejectedByTheRowPolicyExpressionGuard()
    {
        if (!_db.IsAvailable) return;
        _policies.Predicates[Orders] = RegionPolicy("EU");
        await Should.ThrowAsync<TrinoSqlEngine.Ast.Security.RowPolicyExpressionRejectedException>(
            () => RunAsync("SELECT log(2, 8) FROM orders"));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowFilter_Log_AdmitsCorrectRows()
    {
        if (!_db.IsAvailable) return;
        // log(2, Amount) >= 5 admits Amount >= 32: ids 4, 5 and 6 (40.00, 50.00, 60.00). A swapped argument order would admit none.
        _policies.Predicates[Orders] = PolicyPredicate.Create(
            new BinaryExpression(
                new FunctionCallExpression(new SqlQualifiedName("log"), new Expression[] { new PolicyParameterExpression("__pol_b", SqlParameterType.Int32), Col("Amount") }),
                BinaryOperator.GreaterThanOrEqual,
                new PolicyParameterExpression("__pol_min", SqlParameterType.Int32)),
            new Dictionary<string, PolicyValue>
            {
                ["__pol_b"] = new("2", SqlParameterType.Int32),
                ["__pol_min"] = new("5", SqlParameterType.Int32)
            });
        Ids(await RunAsync("SELECT id FROM orders")).ShouldBe(new List<int> { 4, 5, 6 });
    }
}

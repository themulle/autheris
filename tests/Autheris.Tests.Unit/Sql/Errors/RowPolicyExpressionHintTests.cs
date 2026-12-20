namespace Autheris.Tests.Unit.Sql.Errors;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>
/// The hint of a refused row-policy expression (422 <c>ROW_POLICY_EXPRESSION_NOT_ALLOWED</c>) follows the dialect and the fence mode of
/// the refusal (#1828): <c>TRY_CAST</c> only where the source has it, <c>NULLIF</c> as divisor only where the row policy is applied first,
/// and never any text of the statement.
/// </summary>
public sealed class RowPolicyExpressionHintTests
{
    private static readonly TableIdentity Orders = new("main", "orders");

    private static readonly IReadOnlyList<TargetSqlDialect> Admitted =
        SqlDialectMapper.AdmittedDialects.Select(SqlDialectMapper.ToTargetDialect).ToArray();

    private static DialectCapabilities Caps(TargetSqlDialect d) => DialectCapabilityTable.Default.Get(d);

    [Fact]
    public void StrictHint_NamesTryCastOnlyWhereTheSourceHasIt()
    {
        foreach (var dialect in Admitted)
        {
            var hint = SqlDialectGuidance.RowPolicyExpressionHint(dialect, evaluationFenced: false);

            hint.ShouldContain("divide only by a constant other than zero");
            hint.ShouldNotContain("NULLIF");
            if (Caps(dialect).SupportsTryCast)
            {
                hint.ShouldContain("write TRY_CAST(x AS ...) instead of CAST");
            }
            else
            {
                hint.ShouldContain("TRY_CAST is not available on this data source");
                hint.ShouldContain("convert only to varchar or between date and time types");
            }
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void StrictHint_NamesTryArithmeticOnlyWhereTheSourceHasIt()
    {
        foreach (var dialect in Admitted)
        {
            var hint = SqlDialectGuidance.RowPolicyExpressionHint(dialect, evaluationFenced: false);

            if (Caps(dialect).HasTryArithmetic)
            {
                hint.ShouldContain("or write try_divide(a, b) (and try_add, try_subtract or try_multiply for other arithmetic over columns)");
            }
            else
            {
                hint.ShouldNotContain("try_", Case.Sensitive);
            }
        }

        RowPolicyExpressionRejectedException.SafeHint.ShouldNotContain("try_", Case.Sensitive);
    }

    [Fact]
    public void FencedHint_OnFencedDialects_SaysThePolicyIsAppliedFirst()
    {
        foreach (var dialect in Admitted)
        {
            var hint = SqlDialectGuidance.RowPolicyExpressionHint(dialect, evaluationFenced: true);
            if (Caps(dialect).HasEvaluationFence)
            {
                hint.ShouldStartWith("On this data source the row policy is applied before the statement's expressions");
                hint.ShouldNotContain("TRY_CAST");
            }
            else
            {
                hint.ShouldBe(SqlDialectGuidance.RowPolicyExpressionHint(dialect, evaluationFenced: false));
            }
        }
    }

    [Fact]
    public void RefusalWithoutDialect_AnswersTheDialectNeutralHint()
    {
        var hint = SqlDialectGuidance.RowPolicyExpressionHint(new RowPolicyExpressionRejectedException());

        hint.ShouldBe(RowPolicyExpressionRejectedException.SafeHint);
        hint.ShouldNotContain("TRY_CAST");
        hint.ShouldNotContain("NULLIF");
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData(TargetSqlDialect.Databricks, "SELECT amount / NULLIF(id, 0) AS r FROM orders")]
    [InlineData(TargetSqlDialect.Databricks, "SELECT CAST(status AS integer) AS n FROM orders")]
    [InlineData(TargetSqlDialect.Databricks, "SELECT amount / id AS r FROM orders WHERE id > 5")]
    [InlineData(TargetSqlDialect.Databricks, "SELECT try_divide(status, id) AS r FROM orders")]
    [InlineData(TargetSqlDialect.PostgreSql, "SELECT id FROM orders WHERE id = '5'")]
    [InlineData(TargetSqlDialect.Oracle, "SELECT id FROM orders WHERE id = '5'")]
    [InlineData(TargetSqlDialect.SqlServer, "SELECT id FROM orders WHERE id = '5'")]
    public void CompiledRefusal_MapsToTheDialectHint_WithoutStatementText(TargetSqlDialect dialect, string sql)
    {
        var ex = Should.Throw<RowPolicyExpressionRejectedException>(() => Compile(sql, dialect));
        ex.Dialect.ShouldBe(dialect);
        ex.EvaluationFenced.ShouldBe(Caps(dialect).HasEvaluationFence);

        SqlCompilerErrorMapper.TryMap(ex, out var mapping).ShouldBeTrue();
        mapping.Status.ShouldBe(422);
        mapping.Code.ShouldBe(GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed);
        mapping.Hint.ShouldBe(SqlDialectGuidance.RowPolicyExpressionHint(dialect, Caps(dialect).HasEvaluationFence));
        foreach (var fragment in new[] { "Amount", "Status", "orders", "'5'", "main" })
        {
            mapping.Hint!.ShouldNotContain(fragment, Case.Insensitive);
        }

        if (!Caps(dialect).HasEvaluationFence)
        {
            mapping.Hint!.ShouldNotContain("NULLIF");
        }

        if (!Caps(dialect).SupportsTryCast)
        {
            mapping.Hint!.ShouldNotContain("write TRY_CAST");
        }

        if (Caps(dialect).HasTryArithmetic)
        {
            mapping.Hint!.ShouldContain("try_divide(a, b)");
            mapping.Hint!.ShouldNotContain("5");
        }
    }

    private static void Compile(string sql, TargetSqlDialect dialect)
    {
        var catalog = new InMemoryTableCatalog(
            [
                new TableCatalogEntry(Orders,
                [
                    new CatalogColumn("id", "INTEGER"), new CatalogColumn("amount", "INTEGER"), new CatalogColumn("status", "VARCHAR"),
                    new CatalogColumn("region", "VARCHAR")
                ], 1)
            ],
            "main");
        var policies = new RegionPolicy();
        new FastSqlEngine { ParseTimeout = TimeSpan.Zero, ParseConcurrencyLimiter = new SemaphoreSlim(1, 1) }.Compile(
            sql.AsMemory(),
            new CompileRequest
            {
                TargetDialect = dialect,
                TokenGuards = SqlTokenSecurityOptions.Strict,
                AllowedFunctions = SqlFunctionAllowlists.EffectiveWebSql(dialect, null),
                Policy = new GovernancePolicy
                {
                    RowFilters = policies, Masks = policies, Catalog = catalog,                 },
            },
            CancellationToken.None);
    }

    /// <summary>A caller-dependent row filter (<c>region = 'EU'</c>) on every table; no masks.</summary>
    private sealed class RegionPolicy : IPolicyPredicateProvider, IColumnMaskProvider
    {
        public bool ShouldApplyPolicy(TableIdentity table) => true;

        public PolicyPredicate GetPredicate(TableIdentity table) => PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName([new SqlIdentifier("region", true)])),
                BinaryOperator.Equal,
                new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) });

        public bool HasMask(TableIdentity table, string column) => false;

        public MaskSpec GetMask(TableIdentity table, string column) => default!;
    }
}

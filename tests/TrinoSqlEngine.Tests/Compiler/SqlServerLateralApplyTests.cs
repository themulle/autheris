using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security;
using System.Threading;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Issue #1334: SQL Server LATERAL joins compile to CROSS APPLY / OUTER APPLY (with TOP (n) when LIMIT is present without OFFSET)
/// and run through the full governance and security pipeline.
/// </summary>
[Trait("Category", "SqlGate")]
public sealed class SqlServerLateralApplyTests
{
    private readonly FastSqlEngine _engine = new();

    private static CompiledSql Gen(string sql, IDictionary<string, PolicyValue>? values = null) =>
        CompilerTestHelpers.Generate(TargetSqlDialect.SqlServer, sql, values);

    private static CompileRequest GovernedRequest(
        bool withRowFilter = true,
        bool maskOrderEmail = false,
        bool maskOrderAmount = false,
        int enforcedMaxRows = 0)
    {
        var rowFilters = new DictPolicyProvider();
        if (withRowFilter)
        {
            rowFilters.Predicates[Orders] = PolicyPredicate.Create(
                new BinaryExpression(
                    new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("Region", true) })),
                    BinaryOperator.Equal,
                    new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
                new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) });
            rowFilters.Predicates[Entitlements] = PolicyPredicate.Create(
                new BinaryExpression(
                    new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("Id", true) })),
                    BinaryOperator.GreaterThan,
                    new PolicyParameterExpression("__pol_min_ent", SqlParameterType.Int32)),
                new Dictionary<string, PolicyValue> { ["__pol_min_ent"] = new(0, SqlParameterType.Int32) });
        }
        else
        {
            rowFilters.NoPolicy.Add(Orders);
            rowFilters.NoPolicy.Add(Entitlements);
        }

        rowFilters.NoPolicy.Add(Lookup);

        var masks = new DictMaskProvider();
        var maskedTables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (maskOrderEmail)
        {
            masks.Masks[(Orders, "email")] = new MaskSpec(
                MaskKind.Redact,
                new MaskArguments(Constant: new PolicyParameterExpression("__mask_email", SqlParameterType.String, ParameterOrigin.Mask)),
                new Dictionary<string, PolicyValue> { ["__mask_email"] = new("***", SqlParameterType.String) }.ToFrozenDictionary());
            maskedTables.Add("dbo.Orders");
        }

        if (maskOrderAmount)
        {
            masks.Masks[(Orders, "amount")] = new MaskSpec(
                MaskKind.Nullify,
                new MaskArguments(),
                FrozenDictionary<string, PolicyValue>.Empty);
            maskedTables.Add("dbo.Orders");
        }

        return new CompileRequest
        {
            TargetDialect = TargetSqlDialect.SqlServer,
            Statements = StatementPermissions.ReadOnly,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowedFunctions = SqlFunctionAllowlists.Build(TargetSqlDialect.SqlServer, null),
            EnforcedMaxRows = enforcedMaxRows,
            Policy = new GovernancePolicy
            {
                RowFilters = rowFilters,
                Masks = masks,
                TablesWithMaskedColumns = maskedTables,
                Catalog = Catalog(),
                Tenant = new TenantBinding("__autheris_tenant", "tenant-1", SqlParameterType.String)
            }
        };
    }

    // ---- emission shapes ----

    [Fact]
    public void LeftJoinLateral_LimitOneWithOrderBy_EmitsOuterApplyWithTopOne()
    {
        var compiled = Gen(
            "SELECT c.id, latest.ts, latest.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT t.ts, t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 1) latest ON true");

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [t].[ts], [t].[val] FROM [telemetry] AS [t] WHERE [t].[client_id] = [c].[id] ORDER BY [t].[ts] DESC) AS [latest]", compiled.Sql);
        Assert.DoesNotContain("LATERAL", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("OFFSET", compiled.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(compiled.Parameters);
    }

    [Theory]
    [InlineData("LEFT OUTER JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 1) AS latest ON (true)")]
    [InlineData("LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 1) latest ON 1 = 1")]
    public void LeftJoinLateral_TrivialTrueVariants_EmitOuterApply(string joinClause)
    {
        var compiled = Gen($"SELECT c.id, latest.val FROM clients c {joinClause}");

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [t].[val]", compiled.Sql);
        Assert.DoesNotContain("LATERAL", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("CROSS JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 2) latest")]
    [InlineData(", LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 2) latest")]
    [InlineData("INNER JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 2) latest ON true")]
    [InlineData("JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 2) latest ON (true)")]
    public void CrossAndInnerJoinLateral_EmitCrossApply(string joinClause)
    {
        var compiled = Gen($"SELECT c.id, latest.val FROM clients c {joinClause}");

        Assert.Contains("CROSS APPLY (SELECT TOP (2) [t].[val]", compiled.Sql);
        Assert.DoesNotContain("LATERAL", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Lateral_DistinctWithLimit_EmitsDistinctBeforeTop()
    {
        var compiled = Gen(
            "SELECT c.id, latest.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT DISTINCT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.val DESC LIMIT 3) latest ON true");

        Assert.Contains("OUTER APPLY (SELECT DISTINCT TOP (3) [t].[val]", compiled.Sql);
    }

    [Fact]
    public void Lateral_FetchWithTies_EmitsTopWithTies()
    {
        var compiled = Gen(
            "SELECT c.id, latest.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC FETCH FIRST 1 ROWS WITH TIES) latest ON true");

        Assert.Contains("OUTER APPLY (SELECT TOP (1) WITH TIES [t].[val]", compiled.Sql);
        Assert.Contains("ORDER BY [t].[ts] DESC) AS [latest]", compiled.Sql);
    }

    [Fact]
    public void Lateral_LimitWithoutOrderBy_EmitsTopWithoutSyntheticOrderBy()
    {
        var compiled = Gen(
            "SELECT c.id, latest.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id LIMIT 1) latest ON true");

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [t].[val] FROM [telemetry] AS [t] WHERE [t].[client_id] = [c].[id]) AS [latest]", compiled.Sql);
        Assert.DoesNotContain("ORDER BY", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Lateral_OffsetAndLimit_EmitsOffsetFetch()
    {
        var compiled = Gen(
            "SELECT c.id, second_latest.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC OFFSET 1 LIMIT 1) second_latest ON true");

        Assert.Contains("OUTER APPLY (SELECT [t].[val] FROM [telemetry] AS [t] WHERE [t].[client_id] = [c].[id] ORDER BY [t].[ts] DESC OFFSET 1 ROWS FETCH NEXT 1 ROWS ONLY) AS [second_latest]", compiled.Sql);
        Assert.DoesNotContain("TOP (", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Lateral_OrderByWithoutLimitOrOffset_AppendsOffsetZeroRowsForTSqlValidity()
    {
        var compiled = Gen(
            "SELECT c.id, l.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC) l ON true");

        Assert.Contains("OUTER APPLY (SELECT [t].[val] FROM [telemetry] AS [t] WHERE [t].[client_id] = [c].[id] ORDER BY [t].[ts] DESC OFFSET 0 ROWS) AS [l]", compiled.Sql);
    }

    [Fact]
    public void Lateral_ColumnAliases_AreEmittedOnApplyAlias()
    {
        var compiled = Gen(
            "SELECT c.id, l.latest_ts, l.latest_val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (SELECT t.ts, t.val FROM telemetry t WHERE t.client_id = c.id ORDER BY t.ts DESC LIMIT 1) AS l (latest_ts, latest_val) ON true");

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [t].[ts], [t].[val]", compiled.Sql);
        Assert.Contains(") AS [l] ([latest_ts], [latest_val])", compiled.Sql);
    }

    [Fact]
    public void Lateral_SetOperationWithLimit_UsesOffsetFetchNotTopOnFirstBranch()
    {
        var compiled = Gen(
            "SELECT c.id, l.val " +
            "FROM clients c " +
            "LEFT JOIN LATERAL (" +
            "  SELECT t.val FROM a t WHERE t.client_id = c.id " +
            "  UNION ALL " +
            "  SELECT u.val FROM b u WHERE u.client_id = c.id " +
            "  ORDER BY val DESC LIMIT 1" +
            ") l ON true");

        Assert.Contains("OUTER APPLY (", compiled.Sql);
        Assert.Contains("UNION ALL", compiled.Sql);
        Assert.Contains("ORDER BY [val] DESC OFFSET 0 ROWS FETCH NEXT 1 ROWS ONLY) AS [l]", compiled.Sql);
        Assert.DoesNotContain("TOP (", compiled.Sql, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Lateral_ChainedAndWithOuterCte_EmitsChainedApplies()
    {
        var compiled = Gen(
            "WITH active AS (SELECT id FROM clients WHERE active = 1) " +
            "SELECT a.id, l1.ts, l2.code " +
            "FROM active a " +
            "LEFT JOIN LATERAL (SELECT t.ts, t.code FROM telemetry t WHERE t.client_id = a.id ORDER BY t.ts DESC LIMIT 1) l1 ON true " +
            "CROSS JOIN LATERAL (SELECT r.code FROM ref r WHERE r.code = l1.code LIMIT 1) l2");

        Assert.Contains("WITH [active] AS (", compiled.Sql);
        Assert.Contains("OUTER APPLY (SELECT TOP (1) [t].[ts], [t].[code]", compiled.Sql);
        Assert.Contains("CROSS APPLY (SELECT TOP (1) [r].[code]", compiled.Sql);
    }

    [Fact]
    public void Lateral_EnforcedMaxRows_ClampsOuterQueryOnly_NotInnerTopOne()
    {
        const string sql =
            "SELECT e.Id, latest.Amount " +
            "FROM Entitlements e " +
            "LEFT JOIN LATERAL (" +
            "  SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Amount DESC LIMIT 1" +
            ") latest ON true " +
            "ORDER BY e.Id";

        var compiled = _engine.Compile(sql.AsMemory(), GovernedRequest(withRowFilter: false, enforcedMaxRows: 25), CancellationToken.None);

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [o].[Amount]", compiled.Sql);
        Assert.EndsWith("ORDER BY [e].[Id] ASC OFFSET 0 ROWS FETCH NEXT 25 ROWS ONLY", compiled.Sql);
    }

    // ---- fail-closed rejections ----

    [Theory]
    [InlineData("SELECT c.id FROM clients c LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id LIMIT 1) l ON l.val > 0")]
    [InlineData("SELECT c.id FROM clients c LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id LIMIT 1) l ON false")]
    [InlineData("SELECT c.id FROM clients c LEFT JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id LIMIT 1) l ON 1 = 0")]
    [InlineData("SELECT c.id FROM clients c INNER JOIN LATERAL (SELECT t.val FROM telemetry t WHERE t.client_id = c.id LIMIT 1) l ON l.val = c.id")]
    [InlineData("SELECT c.id FROM clients c RIGHT JOIN LATERAL (SELECT t.val FROM telemetry t LIMIT 1) l ON true")]
    [InlineData("SELECT c.id FROM clients c FULL JOIN LATERAL (SELECT t.val FROM telemetry t LIMIT 1) l ON true")]
    [InlineData("SELECT c.id FROM clients c NATURAL JOIN LATERAL (SELECT t.val FROM telemetry t) l")]
    [InlineData("SELECT c.id FROM clients c LEFT JOIN LATERAL (SELECT t.id FROM telemetry t) l USING (id)")]
    [InlineData("SELECT l.x FROM LATERAL (SELECT 1 AS x) l")]
    [InlineData("SELECT c.id FROM clients c CROSS JOIN LATERAL (WITH w AS (SELECT 1 AS x) SELECT x FROM w) l")]
    public void UnsupportedLateralShapes_AreRejectedFailClosedWithLateralCatalog(string sql)
    {
        var ex = Assert.Throws<SqlCompileNotSupportedException>(() => Gen(sql));

        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
        Assert.Equal(SqlConstructCatalog.Lateral, ex.PublicConstruct);
    }

    // ---- security & governance pipeline (Phase 3) ----

    [Fact]
    [Trait("Category", "Security")]
    public void GovernedLeftJoinLateral_EnforcesTenantRlsFenceAndCoverageOnBothTables()
    {
        const string sql =
            "SELECT e.Id, latest.Amount " +
            "FROM Entitlements e " +
            "LEFT JOIN LATERAL (" +
            "  SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Amount DESC LIMIT 1" +
            ") latest ON true";

        var compiled = _engine.Compile(sql.AsMemory(), GovernedRequest(withRowFilter: true), CancellationToken.None);

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [o].[Amount]", compiled.Sql);
        Assert.DoesNotContain("LATERAL", compiled.Sql, StringComparison.OrdinalIgnoreCase);

        // Both outer (Entitlements) and inner lateral (Orders) tables receive tenant + RLS predicates and evaluation fences.
        Assert.Contains("[dbo].[Entitlements]", compiled.Sql);
        Assert.Contains("[dbo].[Orders]", compiled.Sql);
        Assert.Contains("ORDER BY (SELECT NULL) OFFSET 0 ROWS", compiled.Sql);

        // Coverage verifier proved predicates for both tables (tenant + row policy each = 4 predicates).
        Assert.Contains(compiled.AppliedPredicates, p => p.TableIdentity == Orders.ToString() && p.Ordinal == 0);
        Assert.Contains(compiled.AppliedPredicates, p => p.TableIdentity == Orders.ToString() && p.Ordinal == 1);
        Assert.Contains(compiled.AppliedPredicates, p => p.TableIdentity == Entitlements.ToString() && p.Ordinal == 0);
        Assert.Contains(compiled.AppliedPredicates, p => p.TableIdentity == Entitlements.ToString() && p.Ordinal == 1);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void GovernedLateral_EnforcesColumnMaskAndPropagatesOutputColumnMasks()
    {
        const string sql =
            "SELECT e.Id, latest.Email " +
            "FROM Entitlements e " +
            "LEFT JOIN LATERAL (" +
            "  SELECT o.Email FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1" +
            ") latest ON true";

        var compiled = _engine.Compile(sql.AsMemory(), GovernedRequest(withRowFilter: true, maskOrderEmail: true), CancellationToken.None);

        Assert.Contains("OUTER APPLY (SELECT TOP (1) [o].[Email]", compiled.Sql);
        // Email is masked (Redacted via bound parameter, never raw [Email] AS [Email]).
        Assert.DoesNotContain("[Email] AS [Email]", compiled.Sql);
        Assert.Equal(new[] { false, true }, compiled.OutputColumnMasks);
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT e.Id, latest.Id FROM Entitlements e LEFT JOIN LATERAL (SELECT o.Id FROM Orders o WHERE o.Id = e.OrderId AND o.Email = 'a@b.c' ORDER BY o.Id DESC LIMIT 1) latest ON true")]
    [InlineData("SELECT e.Id, latest.Id FROM Entitlements e LEFT JOIN LATERAL (SELECT o.Id FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Email DESC LIMIT 1) latest ON true")]
    [InlineData("SELECT o.Id, latest.Id FROM Orders o LEFT JOIN LATERAL (SELECT e.Id FROM Entitlements e WHERE e.TenantId = o.Email ORDER BY e.Id DESC LIMIT 1) latest ON true")]
    [InlineData("SELECT e.Id, latest.Email FROM Entitlements e LEFT JOIN LATERAL (SELECT o.Email FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1) latest ON true WHERE latest.Email = 'a@b.c'")]
    [InlineData("SELECT e.Id, latest.em FROM Entitlements e LEFT JOIN LATERAL (SELECT o.Email FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1) latest (em) ON true ORDER BY latest.em")]
    public void GovernedLateral_MaskedColumnInInnerOrOuterPredicateOrOrderBy_IsRejected(string sql)
    {
        Assert.Throws<MaskedColumnPredicateException>(() =>
            _engine.Compile(sql.AsMemory(), GovernedRequest(withRowFilter: true, maskOrderEmail: true), CancellationToken.None));
    }

    [Theory]
    [Trait("Category", "Security")]
    [InlineData("SELECT SUM(latest.Amount) FROM Entitlements e LEFT JOIN LATERAL (SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1) latest ON true")]
    [InlineData("SELECT SUM(latest.amt) FROM Entitlements e LEFT JOIN LATERAL (SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1) latest (amt) ON true")]
    public void GovernedLateral_AggregationOnMaskedLateralOutput_IsRejected(string sql)
    {
        Assert.Throws<MaskedAggregationException>(() =>
            _engine.Compile(sql.AsMemory(), GovernedRequest(withRowFilter: true, maskOrderAmount: true), CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void GovernedLateral_RowPolicyCoercionGuard_AllowsMatchingFamilyAndRejectsCrossFamilyOnLateralOutput()
    {
        const string validSql =
            "SELECT e.Id, latest.Amount " +
            "FROM Entitlements e " +
            "LEFT JOIN LATERAL (" +
            "  SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1" +
            ") latest ON true " +
            "WHERE latest.Amount > 10";

        var compiled = _engine.Compile(validSql.AsMemory(), GovernedRequest(withRowFilter: true), CancellationToken.None);
        Assert.Contains("OUTER APPLY (SELECT TOP (1) [o].[Amount]", compiled.Sql);

        const string invalidCoercionSql =
            "SELECT e.Id, latest.Amount " +
            "FROM Entitlements e " +
            "LEFT JOIN LATERAL (" +
            "  SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1" +
            ") latest ON true " +
            "WHERE latest.Amount = 'not-a-number'";

        Assert.Throws<RowPolicyExpressionRejectedException>(() =>
            _engine.Compile(invalidCoercionSql.AsMemory(), GovernedRequest(withRowFilter: true), CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void GovernedLateral_NonTrivialOnPredicate_IsNeverSilentlyDropped()
    {
        const string sql =
            "SELECT e.Id, latest.Amount " +
            "FROM Entitlements e " +
            "LEFT JOIN LATERAL (" +
            "  SELECT o.Amount FROM Orders o WHERE o.Id = e.OrderId ORDER BY o.Id DESC LIMIT 1" +
            ") latest ON latest.Amount > 100";

        var ex = Assert.Throws<SqlCompileNotSupportedException>(() =>
            _engine.Compile(sql.AsMemory(), GovernedRequest(withRowFilter: true), CancellationToken.None));

        Assert.Equal(SqlCompileNotSupportedReason.Construct, ex.Reason);
        Assert.Equal(SqlConstructCatalog.Lateral, ex.PublicConstruct);
        Assert.Equal(1, ex.Line);
    }
}

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Text;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Issue #1676: the expansion budget charges what policies add, not the width of the table. The unmasked catalog columns of a governed
/// projection are gateway text and are not charged to <see cref="CompileRequest.MaxExpansionFactor"/>; masks, row policies and the
/// absolute emitted-length cap still are.
/// </summary>
[Trait("Category", "SqlGate")]
public sealed class WideTableExpansionBudgetTests
{
    private const int WideColumns = 311;
    private const string PartialColumn = "t_name";
    private const string RedactColumn = "t_iban";
    private const string ReadColumn = "t_orno";

    private static readonly TableIdentity Wide = new("dbo", "ttdsls401");

    // 311 columns, names of 6 to 10 characters as in the report; the two masked columns and the read column are among them.
    private static ImmutableArray<CatalogColumn> Columns(TargetSqlDialect dialect, int count)
    {
        string text = dialect == TargetSqlDialect.SqlServer ? "nvarchar(40)" : "varchar(40)";
        var columns = ImmutableArray.CreateBuilder<CatalogColumn>(count);
        columns.Add(new CatalogColumn(ReadColumn, "int"));
        columns.Add(new CatalogColumn(PartialColumn, text));
        columns.Add(new CatalogColumn(RedactColumn, text));
        for (int i = columns.Count; i < count; i++)
        {
            columns.Add(new CatalogColumn("t_c" + new string('x', i % 5) + i.ToString("D3", System.Globalization.CultureInfo.InvariantCulture), text));
        }

        return columns.MoveToImmutable();
    }

    private static DictMaskProvider TwoMasks()
    {
        var masks = new DictMaskProvider();
        masks.Masks[(Wide, PartialColumn)] = new MaskSpec(
            MaskKind.PartialMask,
            new MaskArguments(
                KeepPrefix: new PolicyParameterExpression("m_pre", SqlParameterType.Int32, ParameterOrigin.Mask),
                KeepSuffix: new PolicyParameterExpression("m_suf", SqlParameterType.Int32, ParameterOrigin.Mask),
                MaskChar: new PolicyParameterExpression("m_mc", SqlParameterType.String, ParameterOrigin.Mask)),
            new Dictionary<string, PolicyValue>
            {
                ["m_pre"] = new(1, SqlParameterType.Int32), ["m_suf"] = new(1, SqlParameterType.Int32), ["m_mc"] = new("*", SqlParameterType.String)
            }.ToFrozenDictionary());
        // TYPE_SAFE_REDACT renders as a redaction with a bound constant.
        masks.Masks[(Wide, RedactColumn)] = new MaskSpec(
            MaskKind.Redact,
            new MaskArguments(Constant: new PolicyParameterExpression("m_c", SqlParameterType.String, ParameterOrigin.Mask)),
            new Dictionary<string, PolicyValue> { ["m_c"] = new("***", SqlParameterType.String) }.ToFrozenDictionary());
        return masks;
    }

    // A row policy whose own text grows with the number of permitted values: t_orno IN (@v0, @v1, ...).
    private static PolicyPredicate InListPolicy(int values)
    {
        var items = new List<Expression>(values);
        var bound = new Dictionary<string, PolicyValue>(StringComparer.Ordinal);
        for (int i = 0; i < values; i++)
        {
            string name = "__pol_v" + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
            items.Add(new PolicyParameterExpression(name, SqlParameterType.Int32, ParameterOrigin.Policy));
            bound[name] = new PolicyValue(i, SqlParameterType.Int32);
        }

        return PolicyPredicate.Create(
            new InListExpression(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier(ReadColumn, true) })), items, false),
            bound);
    }

    private static CompileRequest Request(TargetSqlDialect dialect, int columns = WideColumns, PolicyPredicate? rowPolicy = null, DictMaskProvider? masks = null)
    {
        var rowFilters = new DictPolicyProvider();
        if (rowPolicy is null)
        {
            rowFilters.NoPolicy.Add(Wide);
        }
        else
        {
            rowFilters.Predicates[Wide] = rowPolicy;
        }

        return new CompileRequest
        {
            // The longest allowed time budget: these tests are about text length, and a slow runner must not hit the time limit first.
            CompileTimeout = CompileLimits.MaxCompileTimeout,
            TargetDialect = dialect,
            SqlServerVersion = dialect == TargetSqlDialect.SqlServer ? SqlServerVersion.Sql2019 : SqlServerVersion.Sql2017,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            Policy = new GovernancePolicy
            {
                RowFilters = rowFilters,
                Masks = masks ?? TwoMasks(),
                Catalog = new InMemoryTableCatalog(new[] { new TableCatalogEntry(Wide, Columns(dialect, columns), 1) }, "dbo")            }
        };
    }

    private static CompiledSql Compile(string sql, CompileRequest request) =>
        new FastSqlEngine().Compile(sql.AsMemory(), request, CancellationToken.None);

    private static long OldBudget(string sql) => 64L * Math.Max(sql.Length, CompileLimits.MinimumInputForExpansion);

    public static TheoryData<TargetSqlDialect, string> ShortStatements => new()
    {
        { TargetSqlDialect.SqlServer, "SELECT COUNT(*) AS n FROM dbo.ttdsls401" },
        { TargetSqlDialect.SqlServer, "SELECT t_orno FROM dbo.ttdsls401 ORDER BY t_orno" },
        { TargetSqlDialect.SqlServer, "SELECT * FROM dbo.ttdsls401" },
        { TargetSqlDialect.PostgreSql, "SELECT COUNT(*) AS n FROM dbo.ttdsls401" },
        { TargetSqlDialect.PostgreSql, "SELECT t_orno FROM dbo.ttdsls401 ORDER BY t_orno" },
        { TargetSqlDialect.PostgreSql, "SELECT * FROM dbo.ttdsls401" },
        { TargetSqlDialect.Oracle, "SELECT COUNT(*) AS n FROM dbo.ttdsls401" },
        { TargetSqlDialect.Oracle, "SELECT t_orno FROM dbo.ttdsls401 ORDER BY t_orno" },
        { TargetSqlDialect.Oracle, "SELECT * FROM dbo.ttdsls401" },
        { TargetSqlDialect.DuckDb, "SELECT COUNT(*) AS n FROM dbo.ttdsls401" },
        { TargetSqlDialect.DuckDb, "SELECT t_orno FROM dbo.ttdsls401 ORDER BY t_orno" },
        { TargetSqlDialect.DuckDb, "SELECT * FROM dbo.ttdsls401" },
        { TargetSqlDialect.Databricks, "SELECT COUNT(*) AS n FROM dbo.ttdsls401" },
        { TargetSqlDialect.Databricks, "SELECT t_orno FROM dbo.ttdsls401 ORDER BY t_orno" },
        { TargetSqlDialect.Databricks, "SELECT * FROM dbo.ttdsls401" }
    };

    [Theory]
    [MemberData(nameof(ShortStatements))]
    public void ShortStatement_OnAWideTableWithTwoMaskedColumns_Compiles(TargetSqlDialect dialect, string sql)
    {
        var compiled = Compile(sql, Request(dialect));

        if (sql.Contains('*', StringComparison.Ordinal) && !sql.Contains("(*)", StringComparison.Ordinal))
        {
            // SELECT * keeps the whole governed projection, which alone is larger than the budget the statement length buys.
            Assert.True(compiled.Sql.Length > OldBudget(sql), $"{compiled.Sql.Length} <= {OldBudget(sql)}");
            Assert.Contains("t_c310", compiled.Sql, StringComparison.Ordinal);
        }
        else
        {
            // #1681: the governed projection holds only what the statement reaches.
            Assert.DoesNotContain("t_c310", compiled.Sql, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    public void RowPolicyExpansionBeyondTheFactor_IsStillRefused_OnTheWideTable(TargetSqlDialect dialect)
    {
        const string sql = "SELECT COUNT(*) AS n FROM dbo.ttdsls401";

        Assert.NotNull(Compile(sql, Request(dialect, rowPolicy: InListPolicy(10))));
        var ex = Assert.Throws<SqlLimitExceededException>(() => Compile(sql, Request(dialect, rowPolicy: InListPolicy(1000))));
        Assert.Equal(SqlLimitKind.PolicyExpansionFactor, ex.Kind);
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    public void MaskExpansion_IsStillCharged(TargetSqlDialect dialect)
    {
        // SELECT * reaches every column, so every mask is emitted.
        const string sql = "SELECT * FROM dbo.ttdsls401";
        var every = new DictMaskProvider();
        var redact = TwoMasks().Masks[(Wide, RedactColumn)];
        foreach (var column in Columns(dialect, WideColumns).Skip(1))
        {
            every.Masks[(Wide, column.Name.ToLowerInvariant())] = redact;
        }

        Assert.NotNull(Compile(sql, Request(dialect)));
        var ex = Assert.Throws<SqlLimitExceededException>(() => Compile(sql, Request(dialect, masks: every)));
        Assert.Equal(SqlLimitKind.PolicyExpansionFactor, ex.Kind);
    }

    [Theory]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.PostgreSql)]
    public void Refusal_DoesNotDependOnTheNumberOfUnreferencedColumns(TargetSqlDialect dialect)
    {
        const string sql = "SELECT t_orno FROM dbo.ttdsls401 ORDER BY t_orno";

        // The same statement and the same policy: the charged length is the same for 3 and for 311 columns.
        var narrow = Assert.Throws<SqlLimitExceededException>(() => Compile(sql, Request(dialect, columns: 3, rowPolicy: InListPolicy(1000))));
        var wide = Assert.Throws<SqlLimitExceededException>(() => Compile(sql, Request(dialect, rowPolicy: InListPolicy(1000))));
        Assert.Equal(SqlLimitKind.PolicyExpansionFactor, narrow.Kind);
        Assert.Equal(SqlLimitKind.PolicyExpansionFactor, wide.Kind);
        Assert.Equal(narrow.Requested, wide.Requested);
        Assert.Equal(narrow.Maximum, wide.Maximum);

        // Below the factor both widths compile.
        Assert.NotNull(Compile(sql, Request(dialect, columns: 3, rowPolicy: InListPolicy(10))));
        Assert.NotNull(Compile(sql, Request(dialect, rowPolicy: InListPolicy(10))));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void WideTableReferencedManyTimes_IsBoundedByTheEmittedLengthCap()
    {
        var request = Request(TargetSqlDialect.SqlServer);
        var engine = new FastSqlEngine();

        Assert.NotNull(engine.Compile(ManyReferences(3).AsMemory(), request, CancellationToken.None));

        // Each reference costs about 45 input characters and adds the whole governed projection; the total stays bounded.
        var sql = ManyReferences(64);
        var ex = Assert.Throws<SqlLimitExceededException>(() => engine.Compile(sql.AsMemory(), request, CancellationToken.None));
        Assert.Equal(SqlLimitKind.EmittedSqlLength, ex.Kind);
        Assert.Equal(4L * engine.MaxQueryLength, ex.Maximum);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void UserWrittenCatalogLikeProjection_IsNotMistakenForGatewayText()
    {
        // A statement that spells out "c" AS "c" items itself gets no allowance for them: the text is charged like any other output,
        // so a factor of 1 still refuses it while the same text from the catalog would not be charged.
        var sb = new StringBuilder("SELECT ");
        sb.Append(string.Join(", ", Columns(TargetSqlDialect.SqlServer, WideColumns).Select(c => $"\"{c.Name}\" AS \"{c.Name}\"")));
        sb.Append(" FROM dbo.ttdsls401");
        var request = Request(TargetSqlDialect.SqlServer) with { MaxExpansionFactor = 1 };

        var ex = Assert.Throws<SqlLimitExceededException>(() => Compile(sb.ToString(), request));
        Assert.Equal(SqlLimitKind.PolicyExpansionFactor, ex.Kind);
    }

    // Flat repetition (scalar subqueries side by side), so neither the nesting depth nor the join depth stops it first.
    private static string ManyReferences(int references)
    {
        // The one wildcard keeps the whole governed projection on every reference of the statement (#1681).
        var sb = new StringBuilder("SELECT (SELECT COUNT(*) FROM (SELECT * FROM dbo.ttdsls401) AS w) AS w0");
        for (int i = 1; i < references; i++)
        {
            sb.Append(", (SELECT COUNT(*) FROM dbo.ttdsls401) AS n").Append(i);
        }

        return sb.ToString();
    }
}

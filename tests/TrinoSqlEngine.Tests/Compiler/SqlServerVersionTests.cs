using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Generators;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using TrinoSqlEngine.Tests.Conformance;
using Xunit;
using static TrinoSqlEngine.Tests.Compiler.PolicyFixtures;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>The SQL Server version only selects syntax: 2017 and 2019 emit the portable SQL, 2022 only differs in the distinct predicate.</summary>
[Trait("Category", "SqlGate")]
public class SqlServerVersionTests
{
    private static readonly FastSqlEngine Engine = new();

    private static ColumnReference Col(string name) => new(new SqlQualifiedName(new[] { new SqlIdentifier(name, true) }));

    private static PolicyParameterExpression P(string name, SqlParameterType type = SqlParameterType.Int32) => new(name, type, ParameterOrigin.Mask);

    private static CompileRequest Request(SqlServerVersion version, IPolicyPredicateProvider? filters = null) => new()
    {
        TargetDialect = TargetSqlDialect.SqlServer,
        SqlServerVersion = version,
        TokenGuards = SqlTokenSecurityOptions.Strict,
        AllowExperimentalDialect = true,
        TranslateTrinoDateFunctions = true,
        AllowedFunctions = SqlFunctionAllowlists.WithDateTranslation(SqlFunctionAllowlists.CompilerNames(TargetSqlDialect.SqlServer)),
        Policy = new GovernancePolicy
        {
            RowFilters = filters ?? new DictPolicyProvider(),
            Masks = new DictMaskProvider(),
            Catalog = Catalog()
        }
    };

    private static string Compile(string sql, SqlServerVersion version) =>
        Engine.Compile(sql.AsMemory(), Request(version), CancellationToken.None).Sql;

    private const string DistinctWhere = "SELECT id FROM orders WHERE id IS DISTINCT FROM 5";

    [Fact]
    public void Sql2017_IsDistinctFrom_UsesIntersectForm()
    {
        string sql = Compile(DistinctWhere, SqlServerVersion.Sql2017);
        Assert.Contains("INTERSECT", sql);
        Assert.DoesNotContain("DISTINCT FROM", sql, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE id IS DISTINCT FROM 5", "IS DISTINCT FROM")]
    [InlineData("SELECT id FROM orders WHERE id IS NOT DISTINCT FROM 5", "IS NOT DISTINCT FROM")]
    [InlineData("SELECT CASE WHEN id IS DISTINCT FROM 5 THEN 1 ELSE 0 END AS x FROM orders", "IS DISTINCT FROM")]
    [InlineData("SELECT CASE WHEN id IS NOT DISTINCT FROM 5 THEN 1 ELSE 0 END AS x FROM orders", "IS NOT DISTINCT FROM")]
    public void Sql2022_IsDistinctFrom_UsesNativePredicate(string input, string expected)
    {
        string sql = Compile(input, SqlServerVersion.Sql2022);
        Assert.Contains(expected, sql);
        Assert.DoesNotContain("INTERSECT", sql);
    }

    [Theory]
    [InlineData("SELECT id FROM orders WHERE id IS DISTINCT FROM 5")]
    [InlineData("SELECT id, greatest(id, 3) AS g, least(id, 3) AS l, date_trunc('month', CAST(NULL AS timestamp)) AS d FROM orders")]
    [InlineData("SELECT id FROM orders WHERE region IS NOT DISTINCT FROM status ORDER BY id LIMIT 5")]
    public void Sql2019_Output_IdenticalTo2017(string input)
    {
        var a = Engine.Compile(input.AsMemory(), Request(SqlServerVersion.Sql2017), CancellationToken.None);
        var b = Engine.Compile(input.AsMemory(), Request(SqlServerVersion.Sql2019), CancellationToken.None);
        Assert.Equal(a.Sql, b.Sql);
        Assert.Equal(a.Parameters.Select(ConformanceStore.Describe), b.Parameters.Select(ConformanceStore.Describe));
    }

    // The conformance matrix runs with the row policy expression allowlist off (it checks emission, not the allowlist); the DML
    // fixtures (for example an arithmetic SET) are only accepted that way, so the replay must run in the same mode.
    [Fact]
    [Trait("Category", "Security")]
    [RowPolicyGuardOff]
    public void Sql2019_WholeSqlServerConformanceCorpus_ByteIdenticalTo2017()
    {
        var cases = ConformanceStore.Load("SqlServer").Cases.Where(x => x.Outcome == "ok" && x.Expected != null).ToList();
        Assert.True(cases.Count >= ConformanceDialects.MinCasesPerDialect);
        var mismatches = new List<string>();
        int compared = 0;
        foreach (var fixture in cases)
        {
            var portable = ConformanceRunner.Run(fixture.Sql, fixture.Group, TargetSqlDialect.SqlServer);
            var v2019 = ConformanceRunner.Run(fixture.Sql, fixture.Group, TargetSqlDialect.SqlServer, SqlServerVersion.Sql2019);
            if (portable.Outcome == "ok")
            {
                compared++;
            }

            if (ConformanceVerifier.Mismatch(fixture, v2019) is not null)
            {
                mismatches.Add($"{fixture.Id} differs from the fixture");
            }

            if (portable.Outcome != v2019.Outcome || portable.Sql != v2019.Sql || portable.ExceptionType != v2019.ExceptionType
                || !portable.Parameters.SequenceEqual(v2019.Parameters))
            {
                mismatches.Add($"{fixture.Id} {portable.Outcome}/{v2019.Outcome} {portable.ExceptionType}/{v2019.ExceptionType}");
            }
        }

        Assert.True(compared >= ConformanceDialects.MinCasesPerDialect, "too few corpus statements compiled: " + compared);
        Assert.True(mismatches.Count == 0, "2019 output differs from the portable 2017 SQL for: " + string.Join(", ", mismatches));
    }

    private static IEnumerable<MaskExpression> AllMasks()
    {
        foreach (var kind in Enum.GetValues<MaskKind>())
        {
            yield return new MaskExpression(kind, Col("Email"), new MaskArguments(
                Constant: P("m_k", SqlParameterType.String), KeepPrefix: P("m_p"), KeepSuffix: P("m_s"), MaskChar: P("m_c", SqlParameterType.String),
                HmacKey: P("m_h", SqlParameterType.String), Decimals: 2, HmacKeyOuter: P("m_o", SqlParameterType.String),
                TruncateUnit: MaskDateTruncateUnit.Month, BucketWidth: P("m_b"), RoundDigits: P("m_r"), TokenDomain: P("m_d", SqlParameterType.String)),
                "nvarchar(200)");
        }
    }

    private static Dictionary<string, PolicyValue> MaskValues() => new()
    {
        ["m_k"] = new("k", SqlParameterType.String), ["m_p"] = new(2, SqlParameterType.Int32), ["m_s"] = new(4, SqlParameterType.Int32),
        ["m_c"] = new("*", SqlParameterType.String), ["m_h"] = new("key", SqlParameterType.String), ["m_o"] = new("outer", SqlParameterType.String),
        ["m_b"] = new(10, SqlParameterType.Int32), ["m_r"] = new(1, SqlParameterType.Int32), ["m_d"] = new("dom", SqlParameterType.String)
    };

    private static string Outcome(MaskExpression mask, SqlServerVersion version)
    {
        var stmt = new SelectStatement(null,
            new QuerySpecification(false,
                new SelectItem[] { new ColumnSelectItem(mask, new SqlIdentifier("Email", true)) },
                new NamedTableSource(new SqlQualifiedName(new[] { new SqlIdentifier("dbo", true), new SqlIdentifier("t", true) }), null),
                null, null, null), null, null);
        try
        {
            var c = CompilerTestHelpers.GenerateSqlServer(stmt, version, MaskValues());
            return c.Sql + "|" + string.Join(",", c.Parameters.Select(p => p.Marker));
        }
        catch (Exception ex)
        {
            return "throws:" + ex.GetType().Name;
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Sql2022_AllMaskKinds_ByteIdenticalTo2017()
    {
        int emitted = 0;
        foreach (var mask in AllMasks())
        {
            string v2017 = Outcome(mask, SqlServerVersion.Sql2017);
            Assert.Equal(v2017, Outcome(mask, SqlServerVersion.Sql2022));
            Assert.Equal(v2017, Outcome(mask, SqlServerVersion.Sql2019));
            if (!v2017.StartsWith("throws:", StringComparison.Ordinal))
            {
                emitted++;
            }
        }

        Assert.True(emitted >= 6, "too few mask kinds produced SQL: " + emitted);
        Assert.Contains(AllMasks(), m => m.Kind == MaskKind.PartialMask);
        Assert.Contains(AllMasks(), m => m.Kind == MaskKind.TruncateDate);
    }

    private static PolicyPredicate GreatestLeastPredicate(string function) => PolicyPredicate.Create(
        new BinaryExpression(
            new FunctionCallExpression(new SqlQualifiedName(function),
                new Expression[] { Col("Id"), new PolicyParameterExpression("__pol_b", SqlParameterType.Int32) }),
            BinaryOperator.LessThanOrEqual, new PolicyParameterExpression("__pol_a", SqlParameterType.Int32)),
        new Dictionary<string, PolicyValue> { ["__pol_a"] = new(3, SqlParameterType.Int32), ["__pol_b"] = new(1, SqlParameterType.Int32) });

    private static string CompileWithFilter(PolicyPredicate predicate, SqlServerVersion version)
    {
        var filters = new DictPolicyProvider();
        filters.Predicates[Orders] = predicate;
        return Engine.Compile("SELECT id FROM orders".AsMemory(), Request(version, filters), CancellationToken.None).Sql;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Sql2022_GreatestLeast_StayNullPropagatingCase()
    {
        foreach (string function in new[] { "greatest", "least" })
        {
            string sql = CompileWithFilter(GreatestLeastPredicate(function), SqlServerVersion.Sql2022);
            Assert.DoesNotContain("GREATEST(", sql, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("LEAST(", sql, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(CompileWithFilter(GreatestLeastPredicate(function), SqlServerVersion.Sql2017), sql);
        }

        string projected = Compile("SELECT greatest(id, 3) AS g, least(id, 3) AS l FROM orders", SqlServerVersion.Sql2022);
        Assert.DoesNotContain("GREATEST(", projected, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("LEAST(", projected, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Sql2022_DateTrunc_StaysPortable()
    {
        foreach (string unit in new[] { "year", "month", "day", "hour" })
        {
            string input = $"SELECT date_trunc('{unit}', CAST(NULL AS timestamp)) AS d FROM orders";
            string v2022 = Compile(input, SqlServerVersion.Sql2022);
            Assert.DoesNotContain("DATETRUNC(", v2022, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(Compile(input, SqlServerVersion.Sql2017), v2022);
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Sql2022_RowFilter_OnlyDistinctPredicateDiffers()
    {
        // without the distinct predicate the two versions are byte identical (the greatest/least filter included)
        Assert.Equal(CompileWithFilter(GreatestLeastPredicate("greatest"), SqlServerVersion.Sql2017),
            CompileWithFilter(GreatestLeastPredicate("greatest"), SqlServerVersion.Sql2022));

        var distinct = PolicyPredicate.Create(
            new IsDistinctFromExpression(Col("Region"), new PolicyParameterExpression("__pol_r", SqlParameterType.String), false),
            new Dictionary<string, PolicyValue> { ["__pol_r"] = new("EU", SqlParameterType.String) });
        string v2017 = CompileWithFilter(distinct, SqlServerVersion.Sql2017);
        string v2022 = CompileWithFilter(distinct, SqlServerVersion.Sql2022);

        Assert.Contains("INTERSECT", v2017);
        Assert.Contains("IS DISTINCT FROM", v2022);
        Assert.DoesNotContain("INTERSECT", v2022);

        // replacing the one predicate by a placeholder makes the statements equal: nothing else (parameters included) changed
        string n2017 = v2017.Replace("NOT EXISTS (SELECT [Region] INTERSECT SELECT @p0)", "<D>", StringComparison.Ordinal);
        string n2022 = v2022.Replace("[Region] IS DISTINCT FROM @p0", "<D>", StringComparison.Ordinal);
        Assert.Contains("<D>", n2017, StringComparison.Ordinal);
        Assert.Contains("<D>", n2022, StringComparison.Ordinal);
        Assert.Equal(n2017, n2022);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Compile_SharedEngine_2022Then2017_DoesNotReuseTemplate()
    {
        string a2022 = Compile(DistinctWhere, SqlServerVersion.Sql2022);
        string a2017 = Compile(DistinctWhere, SqlServerVersion.Sql2017);
        string a2019 = Compile(DistinctWhere, SqlServerVersion.Sql2019);
        string b2022 = Compile(DistinctWhere, SqlServerVersion.Sql2022);

        Assert.DoesNotContain("INTERSECT", a2022);
        Assert.Contains("INTERSECT", a2017);
        Assert.Contains("INTERSECT", a2019);
        Assert.DoesNotContain("INTERSECT", b2022);
    }

    [Fact]
    public void Factory_PortableOverload_Returns2017Generator()
    {
        var portable = SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.SqlServer);
        Assert.Same(portable, SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.SqlServer, SqlServerVersion.Sql2017));
        Assert.Same(portable, SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.SqlServer, SqlServerVersion.Sql2019));
        Assert.NotSame(portable, SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.SqlServer, SqlServerVersion.Sql2022));
        Assert.Same(SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.PostgreSql),
            SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.PostgreSql, SqlServerVersion.Sql2017));

        var stmt = CompilerTestHelpers.Build(DistinctWhere);
        var compiled = portable.Generate(stmt, new ParameterSource(System.Collections.Frozen.FrozenDictionary<string, PolicyValue>.Empty, new Dictionary<string, object?>()), CancellationToken.None);
        Assert.Contains("INTERSECT", compiled.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Factory_UndefinedVersion_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.SqlServer, (SqlServerVersion)2016));
        Assert.Throws<ArgumentOutOfRangeException>(() => SqlDialectGeneratorFactory.GetGenerator(TargetSqlDialect.PostgreSql, (SqlServerVersion)0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SqlServerDialectGenerator((SqlServerVersion)2025));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void OtherGetGeneratorCallers_NeverReceiveTheVersionedGenerator()
    {
        // only the governed compiler passes a version; every renderer, writer and filter compiler keeps the portable overload,
        // and only the factory (and the class itself) constructs a SQL Server generator.
        string dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "Autheris.sln")))
        {
            dir = Path.GetDirectoryName(dir)!;
        }

        Assert.NotNull(dir);
        var sources = Directory.EnumerateFiles(Path.Combine(dir, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}"))
            .Select(f => (Name: Path.GetFileName(f), Text: File.ReadAllText(f)))
            .ToList();
        Assert.True(sources.Count > 100);

        var versionedCallers = sources
            .Where(f => f.Name != "SqlDialectGeneratorFactory.cs" && GetGeneratorArguments(f.Text).Any(a => a.Contains("SqlServerVersion", StringComparison.Ordinal) || a.Contains(".Sql20", StringComparison.Ordinal)))
            .Select(f => f.Name)
            .ToList();
        Assert.Equal(new[] { "GovernedSqlCompiler.cs" }, versionedCallers);

        var constructors = sources.Where(f => f.Text.Contains("new SqlServerDialectGenerator(", StringComparison.Ordinal)).Select(f => f.Name).Order().ToList();
        Assert.Equal(new[] { "SqlDialectGeneratorFactory.cs" }, constructors);
    }

    /// <summary>The argument text of every <c>GetGenerator(...)</c> call, with nested parentheses balanced.</summary>
    private static IEnumerable<string> GetGeneratorArguments(string text)
    {
        const string Marker = "GetGenerator(";
        int index = 0;
        while ((index = text.IndexOf(Marker, index, StringComparison.Ordinal)) >= 0)
        {
            int start = index + Marker.Length;
            int depth = 1;
            int i = start;
            for (; i < text.Length && depth > 0; i++)
            {
                depth += text[i] == '(' ? 1 : text[i] == ')' ? -1 : 0;
            }

            yield return text[start..(i - 1)];
            index = i;
        }
    }
}

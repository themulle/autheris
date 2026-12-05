namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;
using Xunit;

public sealed class SqlFunctionScopeResolverTests
{
    private static readonly TargetSqlDialect[] Admitted = SqlFunctionCatalogConsistencyTests.Admitted;

    private static SqlFunctionSet Resolve(SqlFunctionContext context, params string[] additional) =>
        SqlFunctionScopeResolver.Resolve(context, Admitted, additional, true);

    private static SqlFunctionContext Single(TargetSqlDialect d) => new SqlFunctionContext.SingleSource(d);

    private static SqlFunctionContext Combination(params TargetSqlDialect[] d) => new SqlFunctionContext.Combination(d);

    private static IEnumerable<SqlFunctionContext> AllContexts() =>
        new SqlFunctionContext[] { new SqlFunctionContext.CoreOnly(), Combination(), Combination(Admitted) }.Concat(Admitted.Select(Single));

    private static string[] Names(SqlFunctionSet set) => set.Functions.Select(static f => f.Name).ToArray();

    private static readonly string[] CoreNames =
    [
        "abs", "avg", "cast", "ceil", "ceiling", "char_length", "character_length", "coalesce", "concat", "count",
        "cume_dist", "current_date", "current_timestamp", "date_part", "date_trunc", "dense_rank", "exp", "extract", "first_value",
        "floor", "greatest", "lag", "last_value", "lead", "least", "length", "ln", "log", "log10", "lower", "ltrim", "max", "min",
        "mod", "now", "ntile", "nullif", "percent_rank", "position", "power", "rank", "replace", "reverse",
        "round", "row_number", "rtrim", "sign", "sqrt", "stddev", "stddev_pop", "stddev_samp", "substr", "substring", "sum",
        "translate", "trim", "upper", "var_pop", "var_samp", "variance",
    ];

    [Fact]
    public void CoreOnly_IsTheSnapshotOfTheCommonNames()
    {
        var set = Resolve(new SqlFunctionContext.CoreOnly());

        Names(set).Order(StringComparer.Ordinal).ShouldBe(CoreNames.Order(StringComparer.Ordinal));
        set.Functions.ShouldAllBe(static f => f.Scope == SqlFunctionScope.Core && f.Federated && !f.Instance);
        set.Constructs.Length.ShouldBe(10);
    }

    [Fact]
    public void GeneratorUnsupportedNames_AreNotListed_AndConvertTimezoneIsASourceFunction()
    {
        Names(Resolve(Single(TargetSqlDialect.SqlServer), "lpad", "rpad", "octet_length")).ShouldNotContain("lpad");
        Names(Resolve(Single(TargetSqlDialect.SqlServer), "lpad", "rpad", "octet_length")).ShouldNotContain("octet_length");
        Names(Resolve(Single(TargetSqlDialect.PostgreSql))).ShouldContain("lpad");
        Names(Resolve(Single(TargetSqlDialect.Oracle))).ShouldNotContain("convert_timezone");
        Names(Resolve(Single(TargetSqlDialect.Databricks))).ShouldNotContain("convert_timezone");
        Resolve(Single(TargetSqlDialect.SqlServer)).Functions.Single(static f => f.Name == "convert_timezone").Scope.ShouldBe(SqlFunctionScope.Source);
        Resolve(new SqlFunctionContext.CoreOnly()).Functions.ShouldNotContain(static f => f.Name == "convert_timezone");
    }

    [Fact]
    public void SingleSource_SqlServer_ListsDateaddAsSourceFunction()
    {
        var dateadd = Resolve(Single(TargetSqlDialect.SqlServer)).Functions.Single(static f => f.Name == "dateadd");

        dateadd.Scope.ShouldBe(SqlFunctionScope.Source);
        dateadd.Federated.ShouldBeFalse();
        dateadd.Dialects.ShouldBe([TargetSqlDialect.SqlServer, TargetSqlDialect.Databricks]);
    }

    [Fact]
    public void Combination_SqlServerAndDatabricks_ExcludesSingleSourceFunctions()
    {
        var set = Resolve(Combination(TargetSqlDialect.SqlServer, TargetSqlDialect.Databricks));
        var names = Names(set);

        names.ShouldNotContain("dateadd");
        names.ShouldNotContain("getdate");
        names.ShouldNotContain("date_format");
        set.Functions.Single(static f => f.Name == "concat_ws").Scope.ShouldBe(SqlFunctionScope.Source);
        CoreNames.ShouldBeSubsetOf(names);
    }

    [Fact]
    public void Combination_WithoutSqlDialects_IsTheFederatedListWithoutDrops()
    {
        var expected = SqlFunctionAllowlists.Federated
            .Where(static n => !SqlFunctionPolicy.IsDeniedByDefault(n) && (!SqlFunctionAllowlists.IsTimeZoneFunctionName(n) || n == "convert_timezone"))
            .Order(StringComparer.Ordinal);

        Names(Resolve(Combination())).Order(StringComparer.Ordinal).ShouldBe(expected);
    }

    [Fact]
    public void Federated_DatePartFunctionsAreNotFederated_ButDateTruncAndNowAre()
    {
        var set = Resolve(Single(TargetSqlDialect.Databricks));
        ResolvedSqlFunction F(string n) => set.Functions.Single(f => f.Name == n);

        F("date_add").Federated.ShouldBeFalse();
        F("year").Federated.ShouldBeFalse();
        F("date_trunc").Federated.ShouldBeTrue();
        F("now").Federated.ShouldBeTrue();
        F("date_trunc").Scope.ShouldBe(SqlFunctionScope.Core);
        F("date_trunc").Translated.ShouldBeTrue();
        F("now").Deterministic.ShouldBeFalse();
        F("lower").Deterministic.ShouldBeTrue();
        F("lower").Translated.ShouldBeFalse();
    }

    [Fact]
    public void Instance_StrposOnSqlServer_IsAnInstanceFunction_AndNotOnPostgreSql()
    {
        var sqlServer = Resolve(Single(TargetSqlDialect.SqlServer), "strpos").Functions.Single(static f => f.Name == "strpos");
        var pg = Resolve(Single(TargetSqlDialect.PostgreSql), "strpos").Functions.Single(static f => f.Name == "strpos");

        sqlServer.Instance.ShouldBeTrue();
        pg.Instance.ShouldBeFalse();
        Resolve(Single(TargetSqlDialect.SqlServer)).Functions.ShouldNotContain(static f => f.Name == "strpos");
    }

    [Fact]
    public void InstanceFunctionWithoutEntry_GetsGenericDescription()
    {
        var f = Resolve(Single(TargetSqlDialect.SqlServer), "current_time").Functions.Single(static f => f.Name == "current_time");

        f.Instance.ShouldBeTrue();
        f.Deterministic.ShouldBeFalse();
        f.Signatures.ShouldBeEmpty();
        f.Description.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public void ETag_IsStrongStableAndChangesWithTheConfiguredFunctions()
    {
        var a = Resolve(Single(TargetSqlDialect.SqlServer));
        var b = Resolve(Single(TargetSqlDialect.SqlServer));
        var c = Resolve(Single(TargetSqlDialect.SqlServer), "strpos");

        a.ETag.ShouldMatch("^\"fs1-[0-9a-f]{32}\"$");
        b.ETag.ShouldBe(a.ETag);
        c.ETag.ShouldNotBe(a.ETag);
        Resolve(Single(TargetSqlDialect.PostgreSql)).ETag.ShouldNotBe(a.ETag);
    }

    [Fact]
    public void Resolve_SameInputs_ShareOneResult_AndDialectOrderDoesNotMatter()
    {
        var a = SqlFunctionScopeResolver.Resolve(Single(TargetSqlDialect.SqlServer), Admitted, ["strpos", "nvl"], true);
        var b = SqlFunctionScopeResolver.Resolve(Single(TargetSqlDialect.SqlServer), Admitted.Reverse().ToArray(), ["NVL ", "strpos", "strpos"], true);
        var c = SqlFunctionScopeResolver.Resolve(Combination(TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql), Admitted, ["x"], true);
        var d = SqlFunctionScopeResolver.Resolve(Combination(TargetSqlDialect.PostgreSql, TargetSqlDialect.SqlServer), Admitted, null, true);

        b.ShouldBeSameAs(a);
        b.ETag.ShouldBe(a.ETag);
        d.ShouldBeSameAs(c);
        a.Functions.Single(static f => f.Name == "dateadd").Dialects.ShouldBe([TargetSqlDialect.SqlServer, TargetSqlDialect.Databricks]);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_ConvertTimezone_ListedOnlyWhenConversionProven()
    {
        foreach (var context in AllContexts())
        {
            SqlFunctionScopeResolver.Resolve(context, Admitted, null, false).Functions.ShouldNotContain(static f => f.Name == "convert_timezone");
        }

        SqlFunctionScopeResolver.Resolve(Single(TargetSqlDialect.PostgreSql), Admitted, null, true).Functions
            .ShouldContain(static f => f.Name == "convert_timezone");
        SqlFunctionScopeResolver.Resolve(Single(TargetSqlDialect.PostgreSql), Admitted, null, false).ETag
            .ShouldNotBe(SqlFunctionScopeResolver.Resolve(Single(TargetSqlDialect.PostgreSql), Admitted, null, true).ETag);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_NeverListsDenylistedTimezoneOrGovernedOnlyNames()
    {
        string[] hostile = [.. SqlFunctionPolicy.DefaultDeniedFunctions, "timezone", "at_timezone", "with_timezone", "switchoffset", "todatetimeoffset",
            "timezone_hour", "timezone_minute", "measure"];

        foreach (var context in AllContexts())
        {
            foreach (var name in Names(Resolve(context, hostile)))
            {
                SqlFunctionPolicy.IsDeniedByDefault(name).ShouldBeFalse(name);
                if (SqlFunctionAllowlists.IsTimeZoneFunctionName(name)) name.ShouldBe("convert_timezone");
                name.ShouldNotBe("measure");
            }
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_ConfiguredDenylistedName_IsNotListed()
    {
        var denied = SqlFunctionPolicy.DefaultDeniedFunctions.ToArray();
        denied.ShouldNotBeEmpty();

        foreach (var d in Admitted)
        {
            var names = Names(Resolve(Single(d), denied));
            names.Intersect(denied, StringComparer.OrdinalIgnoreCase).ShouldBeEmpty();
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_ConfiguredNameWithoutCompilerRule_IsNotListed()
    {
        SqlFunctionAllowlists.CompilerNames(TargetSqlDialect.PostgreSql).ShouldNotContain("md5");

        Names(Resolve(Single(TargetSqlDialect.PostgreSql), "md5", "no_such_function")).ShouldNotContain("md5");
        Names(Resolve(Single(TargetSqlDialect.PostgreSql), "md5", "no_such_function")).ShouldNotContain("no_such_function");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_InstanceNames_AreNormalizedAndBounded()
    {
        string[] raw = ["  STRPOS ", "strpos;drop table t", new string('a', 200), "", " ", "date format", "CURRENT_TIME\n", "nvl\u0000"];

        foreach (var d in Admitted)
        {
            foreach (var f in Resolve(Single(d), raw).Functions)
            {
                f.Name.Length.ShouldBeInRange(1, 64);
                f.Name.ShouldMatch("^[a-z0-9_]+$");
            }
        }

        var names = Names(Resolve(Single(TargetSqlDialect.SqlServer), raw));
        names.ShouldContain("strpos");
        names.ShouldContain("current_time");
        names.ShouldNotContain("nvl");
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_Combination_IgnoresAdditionalAllowedFunctions()
    {
        var plain = Resolve(Combination(TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql));
        var configured = Resolve(Combination(TargetSqlDialect.SqlServer, TargetSqlDialect.PostgreSql), "strpos", "current_time", "nvl");

        Names(configured).ShouldBe(Names(plain));
        configured.ETag.ShouldBe(plain.ETag);
        configured.Functions.ShouldAllBe(static f => !f.Instance);
        Resolve(new SqlFunctionContext.CoreOnly(), "strpos").ETag.ShouldBe(Resolve(new SqlFunctionContext.CoreOnly()).ETag);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_EtagIndependentOfCallerOrSourceNames()
    {
        // The resolver takes dialects, a context and the configured names; there is no member through which a caller, tenant or source name could enter.
        var method = typeof(SqlFunctionScopeResolver).GetMethod(nameof(SqlFunctionScopeResolver.Resolve))!;
        method.GetParameters().Select(static p => p.ParameterType).ShouldBe(
        [
            typeof(SqlFunctionContext), typeof(IReadOnlyList<TargetSqlDialect>), typeof(IReadOnlyCollection<string>), typeof(bool)
        ]);
        typeof(SqlFunctionContext.SingleSource).GetProperties().Where(static p => p.DeclaringType == typeof(SqlFunctionContext.SingleSource))
            .Select(static p => p.PropertyType).ShouldBe([typeof(TargetSqlDialect)]);
        typeof(SqlFunctionContext.Combination).GetProperties().Where(static p => p.DeclaringType == typeof(SqlFunctionContext.Combination))
            .Select(static p => p.PropertyType).ShouldBe([typeof(IReadOnlyList<TargetSqlDialect>)]);

        // The same effective input gives the same answer, however often and in whatever order it is asked.
        var first = Resolve(Single(TargetSqlDialect.Oracle), "nvl", "strpos");
        Resolve(Combination(), "x");
        var second = Resolve(Single(TargetSqlDialect.Oracle), "STRPOS", "nvl");
        second.ETag.ShouldBe(first.ETag);
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_EveryListedName_IsAcceptedByCompiler()
    {
        foreach (var d in Admitted)
        {
            var compiler = SqlFunctionAllowlists.CompilerNames(d);
            foreach (var name in Names(Resolve(Single(d), "md5", "strpos", "current_time", "pg_sleep")))
            {
                compiler.ShouldContain(name, $"{name} on {d}");
            }
        }

        foreach (var context in AllContexts())
        {
            foreach (var f in Resolve(context).Functions)
            {
                f.Dialects.ShouldAllBe(d => SqlFunctionAllowlists.CompilerNames(d).Contains(f.Name) || context is SqlFunctionContext.CoreOnly);
            }
        }
    }

    [Trait("Category", "Security")]
    [Fact]
    public void Resolve_EveryAcceptedName_IsListedOrDropped()
    {
        // Accepted by the compiler map but not listed: only names that need an explicit configuration entry (or the metric view form).
        string[] baseDropped = ["current_time", "localtime", "localtimestamp", "strpos", "approx_distinct", "arbitrary", "measure"];

        foreach (var d in Admitted)
        {
            string[] dropped = [.. baseDropped, .. SqlFunctionAllowlists.GeneratorUnsupported(d)];
            var listed = Names(Resolve(Single(d))).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var name in SqlFunctionAllowlists.CompilerNames(d))
            {
                if (!listed.Contains(name)) dropped.ShouldContain(name, $"{name} on {d} is accepted but neither listed nor a known drop");
            }
        }
    }
}

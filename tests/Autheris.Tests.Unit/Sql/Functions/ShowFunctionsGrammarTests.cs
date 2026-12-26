namespace Autheris.Tests.Unit.Sql.Functions;

using System;
using System.Linq;
using Autheris.Application.Sql.Services;
using Autheris.Tests.Common;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Functions;
using Xunit;

public sealed class ShowFunctionsGrammarTests
{
    [Theory]
    [InlineData("SHOW FUNCTIONS")]
    [InlineData("show functions")]
    [InlineData("Show   Functions ;")]
    [InlineData("SHOW FUNCTIONS FROM crm")]
    [InlineData("SHOW FUNCTIONS FROM \"crm\", erp")]
    [InlineData("SHOW FUNCTIONS FROM my-source")]
    [InlineData("SHOW FUNCTIONS LIKE 'date%'")]
    [InlineData("SHOW FUNCTIONS LIKE 'dat_'")]
    [InlineData("SHOW FUNCTIONS FROM a LIKE 'x%'")]
    [InlineData("SHOW FUNCTIONS FROM a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p")]
    public void Grammar_Accepts(string sql) => TrinoMetadataQueryHandler.IsShowFunctions(sql).ShouldBeTrue();

    [Theory]
    [InlineData("SHOW FUNCTIONS FROM a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q")]
    [InlineData("SHOW FUNCTIONS; DROP TABLE x")]
    [InlineData("SHOW /* c */ FUNCTIONS")]
    [InlineData("SHOW FUNCTIONS FROM a.b")]
    [InlineData("SHOW FUNCTIONS FROM")]
    [InlineData("SHOW FUNCTIONS LIKE date%")]
    [InlineData("SHOW FUNCTIONS FROM a ESCAPE '\\'")]
    [InlineData("SELECT 1")]
    [InlineData("SHOW TABLES")]
    [InlineData("")]
    [InlineData(null)]
    [Trait("Category", "Security")]
    public void Grammar_Rejects(string? sql) => TrinoMetadataQueryHandler.IsShowFunctions(sql).ShouldBeFalse();

    [Fact]
    [Trait("Category", "Security")]
    public void Grammar_Rejects17SourcesAndOverlongLike()
    {
        var seventeen = string.Join(",", Enumerable.Range(0, 17).Select(i => "s" + i));
        TrinoMetadataQueryHandler.IsShowFunctions("SHOW FUNCTIONS FROM " + seventeen).ShouldBeFalse();
        TrinoMetadataQueryHandler.IsShowFunctions("SHOW FUNCTIONS LIKE '" + new string('a', 256) + "'").ShouldBeTrue();
        TrinoMetadataQueryHandler.IsShowFunctions("SHOW FUNCTIONS LIKE '" + new string('a', 257) + "'").ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RegexTimeout_MapsToSyntaxError_Not500()
    {
        // A pathological statement must never throw out of the grammar: it is "not SHOW FUNCTIONS" and falls to the parser (syntax error).
        var hostile = "SHOW FUNCTIONS FROM " + string.Concat(Enumerable.Repeat("a ,", 5000)) + "!";
        Should.NotThrow(() => TrinoMetadataQueryHandler.IsShowFunctions(hostile)).ShouldBeFalse();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LikeMatcher_PathologicalPattern_IsLinearTime()
    {
        var name = new string('a', 39) + "b";
        WallClockLimit.ShouldHoldFor(TimeSpan.FromMilliseconds(500), () =>
        {
            for (var i = 0; i < 100; i++)
            {
                TrinoMetadataQueryHandler.MatchesWildcard(name, "%a%a%a%a%a%a%a%a%").ShouldBeTrue();
                TrinoMetadataQueryHandler.MatchesWildcard(name, "%a%a%a%a%a%a%a%a%c").ShouldBeFalse();
            }
        });
        WallClockLimit.ShouldHoldFor(TimeSpan.FromMilliseconds(100), () => TrinoMetadataQueryHandler.MatchesWildcard(name, "%a%a%a%a%a%a%a%a%c").ShouldBeFalse());
    }

    [Theory]
    [InlineData("date_add", "date%", true)]
    [InlineData("date_add", "DATE_ADD", true)]
    [InlineData("date_add", "dat_", false)]
    [InlineData("date", "dat_", true)]
    [InlineData("abs", "%", true)]
    [InlineData("abs", "%%%s", true)]
    [InlineData("abs", "a%c", false)]
    [InlineData("abs", "", true)]
    [InlineData("abs", null, true)]
    public void LikeMatcher_Wildcards(string value, string? pattern, bool expected) =>
        TrinoMetadataQueryHandler.MatchesWildcard(value, pattern).ShouldBe(expected);

    [Theory]
    [InlineData("abs", "a.s")]
    [InlineData("abs", "[a]bs")]
    [InlineData("abs", "(abs)")]
    [InlineData("abs", "^abs$")]
    [InlineData("a+s", "a+s")]
    [InlineData("abs", "ab\\s")]
    [Trait("Category", "Security")]
    public void LikeMatcher_RegexMetacharacters_AreLiteral(string value, string pattern) =>
        TrinoMetadataQueryHandler.MatchesWildcard(value, pattern).ShouldBe(value == pattern);

    [Fact]
    public void ShowFunctionsResult_HasColumnsOneRowPerSignatureAndAppliesLike()
    {
        var admitted = new[] { TargetSqlDialect.PostgreSql, TargetSqlDialect.SqlServer, TargetSqlDialect.Oracle, TargetSqlDialect.Databricks };
        var set = SqlFunctionScopeResolver.Resolve(new SqlFunctionContext.CoreOnly(), admitted, null, true);

        var result = TrinoMetadataQueryHandler.ShowFunctionsResult("SHOW FUNCTIONS LIKE 'upper'", set, "upper", null);

        result.Columns.ShouldBe(["Function", "Return Type", "Argument Types", "Function Type", "Deterministic", "Description", "Scope", "Example"]);
        result.Rows.ShouldNotBeEmpty();
        result.Rows.ShouldAllBe(r => (string)r["Function"]! == "upper" && (string)r["Scope"]! == "core" && (string)r["Function Type"]! == "scalar");
        TrinoMetadataQueryHandler.ShowFunctionsResult("x", set, null, 3).Truncated.ShouldBeTrue();
    }

    [Fact]
    public void PreGuard_LargeNonShowStatement_ReturnsFalse_AndLeadingWhitespaceOrCommentStillMatches()
    {
        TrinoMetadataQueryHandler.IsShowFunctions("SELECT " + new string('x', 1_000_000)).ShouldBeFalse();
        TrinoMetadataQueryHandler.IsShowFunctions("SHOW FUNCTIONS" + new string(' ', 9000)).ShouldBeFalse();
        TrinoMetadataQueryHandler.IsShowFunctions("\r\n  \t SHOW FUNCTIONS").ShouldBeTrue();
        TrinoMetadataQueryHandler.IsShowFunctions("-- note\nSHOW FUNCTIONS FROM a").ShouldBeTrue();
        TrinoMetadataQueryHandler.IsShowFunctions("-- only a comment").ShouldBeFalse();
    }
}

using System.Collections.Immutable;
using System.Security;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Ast.Security;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Compiler;

/// <summary>
/// Without an evaluation fence (Databricks SELECT, all DML) a user expression may only be a form that cannot raise depending on row data:
/// the dialects judge a LIKE escape, a substring bound or a text literal against a typed column only when a row reaches the comparison.
/// </summary>
[Trait("Category", "SqlGate")]
[Trait("Category", "Security")]
public class RowPolicyUnfencedDataErrorTests
{
    private static readonly TableIdentity Emp = new("dbo", "Emp");
    private readonly FastSqlEngine _engine = new();

    private static InMemoryTableCatalog Catalog() => new(new[]
    {
        new TableCatalogEntry(Emp, ImmutableArray.Create(
            new CatalogColumn("Id", "int"), new CatalogColumn("Region", "varchar(20)"), new CatalogColumn("Name", "varchar(50)"),
            new CatalogColumn("HiredOn", "date"), new CatalogColumn("Ref", "uuid"), new CatalogColumn("Doc", "json")), 1)
    }, "dbo");

    private CompileRequest Request(TargetSqlDialect dialect)
    {
        var rowFilters = new DictPolicyProvider();
        rowFilters.Predicates[Emp] = PolicyPredicate.Create(
            new BinaryExpression(
                new ColumnReference(new SqlQualifiedName([new SqlIdentifier("Region", true)])),
                BinaryOperator.Equal, new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) });
        return new CompileRequest
        {
            TargetDialect = dialect,
            AllowExperimentalDialect = true,
            TokenGuards = SqlTokenSecurityOptions.Strict,
            AllowedFunctions = SqlFunctionAllowlists.Build(dialect, null),
            Policy = new GovernancePolicy { RowFilters = rowFilters, Masks = new DictMaskProvider(), Catalog = Catalog() }
        };
    }

    private CompiledSql Compile(string sql, TargetSqlDialect dialect = TargetSqlDialect.DuckDb) => _engine.Compile(sql.AsMemory(), Request(dialect), CancellationToken.None);

    public static TheoryData<string, string> Refused() => new()
    {
        { "substr_start_above_int32", "SELECT Id FROM Emp WHERE substr(Name, 5000000000) = 'x'" },
        { "substr_length_above_int32", "SELECT Id FROM Emp WHERE substr(Name, 1, 2147483648) = 'x'" },
        { "substr_start_below_int32", "SELECT Id FROM Emp WHERE substr(Name, -2147483649) = 'x'" },
        { "substring_from_above_int32", "SELECT Id FROM Emp WHERE substring(Name FROM 5000000000 FOR 1) = 'x'" },
        { "substr_fraction", "SELECT Id FROM Emp WHERE substr(Name, 1.5) = 'x'" },
        { "like_escape_last", "SELECT Id FROM Emp WHERE Name LIKE 'Zebr!' ESCAPE '!'" },
        { "like_escape_before_ordinary", "SELECT Id FROM Emp WHERE Name LIKE 'Ze!br' ESCAPE '!'" },
        { "like_escape_with_bind_pattern", "SELECT Id FROM Emp WHERE Name LIKE __param_p ESCAPE '!'" },
        { "date_text_literal_not_a_date", "SELECT Id FROM Emp WHERE HiredOn = 'garbage'" },
        { "date_text_literal_not_iso", "SELECT Id FROM Emp WHERE HiredOn >= '01/02/2020'" },
        { "date_text_literal_impossible_day", "SELECT Id FROM Emp WHERE HiredOn IN ('2020-02-30', '2020-01-01')" },
        { "date_text_literal_between", "SELECT Id FROM Emp WHERE HiredOn BETWEEN '2020-01-01' AND 'x'" },
        { "uuid_text_literal_not_a_uuid", "SELECT Id FROM Emp WHERE Ref = 'garbage'" },
        { "json_text_literal", "SELECT Id FROM Emp WHERE Doc = '{}'" },
        { "extract_from_text_literal", "SELECT Id FROM Emp WHERE extract(year FROM 'garbage') = 2020" },
        { "in_subquery_text_literal", "SELECT Id FROM Emp WHERE 'garbage' IN (SELECT HiredOn FROM Emp)" },
        { "set_operation_text_literal_with_date", "SELECT 'garbage' FROM Emp UNION ALL SELECT HiredOn FROM Emp" },
        { "case_branch_text_literal_with_date", "SELECT Id FROM Emp WHERE CASE WHEN Id > 1 THEN 'garbage' ELSE HiredOn END IS NULL" },
    };

    public static TheoryData<string, string> Allowed() => new()
    {
        { "substr_in_range", "SELECT Id FROM Emp WHERE substr(Name, 2, 3) = 'abc' AND substr(Name, -5) = 'x' AND substr(Name, 1, 2147483647) = 'x'" },
        { "like_plain_literal", "SELECT Id FROM Emp WHERE Name LIKE 'Zebr%'" },
        { "like_well_formed_escape", "SELECT Id FROM Emp WHERE Name LIKE 'Z!%eb!!ra%' ESCAPE '!' OR Name LIKE 'a!_b' ESCAPE '!'" },
        { "like_bind_pattern", "SELECT Id FROM Emp WHERE Name LIKE __param_p" },
        { "date_text_literal_iso", "SELECT Id FROM Emp WHERE HiredOn >= '2020-01-01' AND HiredOn < '2021-01-01 10:20:30'" },
        { "date_text_literal_with_offset", "SELECT Id FROM Emp WHERE HiredOn > '2020-01-01T10:20:30+02:00'" },
        { "uuid_text_literal", "SELECT Id FROM Emp WHERE Ref = '123e4567-e89b-12d3-a456-426614174000'" },
        { "cast_to_sized_text", "SELECT Id FROM Emp WHERE CAST(Name AS varchar(3)) = 'abc'" },
        { "text_literal_against_text", "SELECT Id FROM Emp WHERE Name = 'x' AND Region IN ('EU', 'US')" },
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public void Unfenced_form_that_can_raise_on_row_data_is_refused(string item, string sql)
    {
        Assert.NotNull(item);
        Assert.Throws<RowPolicyExpressionRejectedException>(() => Compile(sql));
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, TargetSqlDialect.Databricks));
    }

    [Theory]
    [MemberData(nameof(Allowed))]
    public void Unfenced_valid_form_still_compiles(string item, string sql)
    {
        Assert.NotNull(item);
        Assert.False(string.IsNullOrEmpty(Compile(sql).Sql));
        Assert.False(string.IsNullOrEmpty(Compile(sql, TargetSqlDialect.Databricks).Sql));
    }

    [Fact]
    public void Date_part_function_of_a_text_literal_is_refused()
    {
        Assert.ThrowsAny<SecurityException>(() => Compile("SELECT Id FROM Emp WHERE year('garbage') = 2020", TargetSqlDialect.Databricks));
    }

    [Theory]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void Gateway_owned_bind_pattern_with_escape_is_admitted_and_any_other_is_refused(TargetSqlDialect dialect)
    {
        var request = Request(dialect) with { GatewayLikePatternParameters = new HashSet<string> { "gw_tf_0" } };
        var sql = "SELECT Id FROM Emp WHERE LOWER(Name) LIKE __param_gw_tf_0 ESCAPE '!'";
        Assert.False(string.IsNullOrEmpty(_engine.Compile(sql.AsMemory(), request, CancellationToken.None).Sql));
        Assert.ThrowsAny<SecurityException>(() => _engine.Compile(
            "SELECT Id FROM Emp WHERE LOWER(Name) LIKE __param_other ESCAPE '!'".AsMemory(), request, CancellationToken.None));
        Assert.ThrowsAny<SecurityException>(() => Compile(sql, dialect));
    }

    // The escaped literals the gateway renders for tree filters, OData contains/startswith/endswith and the data API (escape '!' before '!', '%', '_').
    [Theory]
    [InlineData("SELECT Id FROM Emp WHERE Name LIKE 'a!%b%' ESCAPE '!'")]
    [InlineData("SELECT Id FROM Emp WHERE Name LIKE '%a!_b!!c' ESCAPE '!'")]
    [InlineData("SELECT Id FROM Emp WHERE (LOWER(Name) LIKE '%x%' ESCAPE '!')")]
    public void Gateway_rendered_escaped_literals_compile_unfenced(string sql)
    {
        Assert.False(string.IsNullOrEmpty(Compile(sql).Sql));
        Assert.False(string.IsNullOrEmpty(Compile(sql, TargetSqlDialect.Databricks).Sql));
    }

    [Fact]
    public void Databricks_emits_the_escape_character_as_a_literal_and_refuses_a_quote()
    {
        var compiled = Compile("SELECT Id FROM Emp WHERE Name LIKE 'a!%' ESCAPE '!'", TargetSqlDialect.Databricks);
        Assert.Contains("ESCAPE '!'", compiled.Sql, StringComparison.Ordinal);
        Assert.DoesNotContain(compiled.Parameters, p => p.Origin == ParameterOrigin.QueryLiteral && Equals(p.Value, "!"));
        Assert.ThrowsAny<Exception>(() => Compile("SELECT Id FROM Emp WHERE Name LIKE 'a''%' ESCAPE ''''", TargetSqlDialect.Databricks));
    }

    [Fact]
    public void Bind_pattern_with_a_backslash_is_not_refused_where_the_generator_neutralises_it()
    {
        var sql = "SELECT Id FROM Emp WHERE Name LIKE __param_p AND Name = __param_p";
        Assert.False(string.IsNullOrEmpty(Compile(sql, TargetSqlDialect.Databricks).Sql));
        Assert.False(string.IsNullOrEmpty(Compile(sql, TargetSqlDialect.PostgreSql).Sql));
    }

    [Fact]
    public void Fenced_dialect_keeps_the_forms_whose_error_only_concerns_visible_rows()
    {
        Assert.False(string.IsNullOrEmpty(Compile("SELECT Id FROM Emp WHERE Name LIKE 'Zebr!' ESCAPE '!'", TargetSqlDialect.SqlServer).Sql));
        Assert.False(string.IsNullOrEmpty(Compile("SELECT Id FROM Emp WHERE substr(Name, 5000000000) = 'x'", TargetSqlDialect.SqlServer).Sql));
    }

    [Fact]
    public void Bind_pattern_is_checked_when_the_value_is_bound()
    {
        var compiled = Compile("SELECT Id FROM Emp WHERE Name LIKE __param_p");
        var bind = compiled.Parameters.Single(p => p.SourceName == "p");
        Assert.Equal(BindFamily.LikePattern, bind.RequiredFamily);
        Assert.True(ClientBindFamilyCheck.Conforms(BindFamily.LikePattern, "Zebra%"));
        Assert.True(ClientBindFamilyCheck.Conforms(BindFamily.LikePattern, "100\\%\\\\"));
        Assert.True(ClientBindFamilyCheck.Conforms(BindFamily.LikePattern, null));
        Assert.False(ClientBindFamilyCheck.Conforms(BindFamily.LikePattern, "Zebr\\"));
        Assert.False(ClientBindFamilyCheck.Conforms(BindFamily.LikePattern, "Ze\\br"));
        Assert.False(ClientBindFamilyCheck.Conforms(BindFamily.LikePattern, 5));
    }

    [Fact]
    public void Bind_used_as_pattern_and_as_comparison_value_is_refused()
    {
        Assert.Throws<RowPolicyExpressionRejectedException>(() => Compile("SELECT Id FROM Emp WHERE Name LIKE __param_p AND Name = __param_p"));
    }
}

namespace Autheris.Tests.Integration;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Capabilities;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

/// <summary>PARTIAL_MASK edge cases and greatest/least NULL semantics on SQL Server (portable SQL, no GREATEST/LEAST).</summary>
public sealed partial class AstCompilerSqlServerExecutionTests
{
    private void SetPartialMask(int prefix, int suffix) =>
        _policies.Masks[(MaskSamples, "secret")] = new MaskSpec(MaskKind.PartialMask,
            new MaskArguments(
                KeepPrefix: MaskParam("m_p", SqlParameterType.Int32), KeepSuffix: MaskParam("m_s", SqlParameterType.Int32), MaskChar: MaskParam("m_c", SqlParameterType.String)),
            new Dictionary<string, PolicyValue>
            {
                ["m_p"] = new(prefix, SqlParameterType.Int32), ["m_s"] = new(suffix, SqlParameterType.Int32), ["m_c"] = new("*", SqlParameterType.String)
            }.ToFrozenDictionary());

    private async Task<Dictionary<int, string?>> MaskedSamplesAsync()
    {
        var rows = await RunAsync("SELECT id, secret FROM masksamples ORDER BY id", "acme");
        return rows.ToDictionary(r => Convert.ToInt32(r[0]), r => (string?)r[1]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_ShortString_FullyMasked()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(2, 4);
        (await MaskedSamplesAsync())[1].ShouldBe("*****");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_LengthAtBoundary_FullyMasked()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(2, 4);
        (await MaskedSamplesAsync())[2].ShouldBe("*****");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_LengthBoundaryPlusOne_RevealsAtMostPrefixAndSuffix()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(2, 4);
        string masked = (await MaskedSamplesAsync())[3]!;
        masked.ShouldBe("ab*defg");
        masked.ShouldNotBe("abcdefg");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_EmptyString_Masked()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(2, 4);
        (await MaskedSamplesAsync())[4].ShouldBe("*****");
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_NullColumn_ReturnsNull()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(2, 4);
        (await MaskedSamplesAsync())[5].ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_NegativePrefixOrSuffix_TreatedAsZero()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(-3, -1);
        var masked = await MaskedSamplesAsync();
        masked[3].ShouldBe("*******");
        masked[1].ShouldBe("**");
        masked[4].ShouldBe("*****");   // empty string: the full-mask branch applies after the clamp
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PartialMask_SurrogatePairs_MatchesLenSemantics()
    {
        if (!_db.IsAvailable) return;
        SetPartialMask(2, 4);
        string raw = string.Concat(Enumerable.Repeat("\U0001F600", 7));
        string masked = (await MaskedSamplesAsync())[6]!;

        // LEN, LEFT and RIGHT count UTF-16 code units under the default collation: two units are kept in front, four at the end.
        masked.ShouldNotBe(raw);
        masked.Count(c => c == '*').ShouldBe(raw.Length - 6);
        masked.ShouldStartWith(raw[..2]);
        masked.ShouldEndWith(raw[^4..]);
    }

    private static PolicyPredicate GreatestLeastPolicy(string function) => PolicyPredicate.Create(
        new BinaryExpression(
            new FunctionCallExpression(new SqlQualifiedName(function),
                new Expression[] { new FunctionCallExpression(new SqlQualifiedName("length"), new Expression[] { Col("Email") }), Col("Id") }),
            BinaryOperator.LessThanOrEqual, new PolicyParameterExpression("__pol_max", SqlParameterType.Int32)),
        new Dictionary<string, PolicyValue> { ["__pol_max"] = new(100, SqlParameterType.Int32) });

    [Fact]
    [Trait("Category", "Security")]
    public async Task WebSql_Greatest_NullArgument_ReturnsNull()
    {
        if (!_db.IsAvailable) return;
        var rows = await RunAsync("SELECT id, greatest(length(email), id), least(length(email), id) FROM orders WHERE id IN (1, 6) ORDER BY id", "acme");
        rows.Count.ShouldBe(2);
        Convert.ToInt32(rows[0][1]).ShouldBe(24);
        Convert.ToInt32(rows[0][2]).ShouldBe(1);
        rows[1][1].ShouldBeNull();   // Trino semantics: a NULL argument yields NULL (row 6 has no email)
        rows[1][2].ShouldBeNull();
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowFilter_GreatestWithNullArgument_ExcludesRow()
    {
        if (!_db.IsAvailable) return;
        // Counter-assertion: without the policy, tenant acme sees rows 1, 2 and 6 (rows 3 and 4 belong to tenant ACME).
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });

        // Row 6 has a NULL email, so greatest(length(email), id) is NULL and NULL propagation excludes it.
        _policies.Predicates[Orders] = GreatestLeastPolicy("greatest");
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2 });
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task RowFilter_LeastWithNullArgument_ExcludesRow()
    {
        if (!_db.IsAvailable) return;
        // Counter-assertion: without the policy, tenant acme sees rows 1, 2 and 6 (rows 3 and 4 belong to tenant ACME).
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2, 6 });

        // Row 6 has a NULL email, so least(length(email), id) is NULL and NULL propagation excludes it.
        _policies.Predicates[Orders] = GreatestLeastPolicy("least");
        Ids(await RunAsync("SELECT id FROM orders", "acme")).ShouldBe(new List<int> { 1, 2 });
    }

    [Theory]
    [InlineData("email IS DISTINCT FROM CAST(NULL AS varchar(200))")]
    [InlineData("email IS NOT DISTINCT FROM CAST(NULL AS varchar(200))")]
    [InlineData("id IS DISTINCT FROM 1")]
    [InlineData("id IS NOT DISTINCT FROM 1")]
    [InlineData("CAST(NULL AS varchar(10)) IS NOT DISTINCT FROM CAST(NULL AS varchar(10))")]
    [InlineData("CAST(NULL AS int) IS DISTINCT FROM id")]
    [Trait("Category", "Security")]
    public async Task IsDistinctFrom_Sql2022NativeAndPortable_ReturnSameRows(string predicate)
    {
        if (!_db.IsAvailable) return;
        string sql = $"SELECT id FROM orders WHERE {predicate}";

        _sqlServerVersion = SqlServerVersion.Sql2017;
        var portable = Ids(await RunAsync(sql, "acme"));

        // the native predicate is a syntax error before SQL Server 2022; the portable form above runs on every version
        if (await ProductMajorVersionAsync() < 16) return;
        _sqlServerVersion = SqlServerVersion.Sql2022;
        var native = Ids(await RunAsync(sql, "acme"));

        native.ShouldBe(portable);
    }

    private async Task<int> ProductMajorVersionAsync()
    {
        await using var conn = new Microsoft.Data.SqlClient.SqlConnection(_db.ConnectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT CAST(SERVERPROPERTY('ProductMajorVersion') AS int)";
        return Convert.ToInt32(await cmd.ExecuteScalarAsync());
    }
}

using System.Collections.Immutable;
using System.Text.RegularExpressions;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

namespace TrinoSqlEngine.Tests.Paging;

public class KeysetSeekCompileTests
{
    private const string Sql = "SELECT id, name FROM crm.customers ORDER BY id";

    private static KeysetTestEnv Env(TargetSqlDialect dialect = TargetSqlDialect.PostgreSql) =>
        new KeysetTestEnv(dialect).Table("customers", [], "id:int", "name:varchar", "region:varchar");

    private static string Hash(KeysetTestEnv env, string sql, params string[] key) =>
        env.Compile(sql, KeysetTestEnv.Key(key)).KeysetKey!.ShapeHash;

    private static CompiledSql Seek(KeysetTestEnv env, string sql, string[] key, params object[] values) =>
        env.Compile(sql, KeysetTestEnv.Key(key), KeysetTestEnv.Seek(Hash(env, sql, key), values));

    [Fact]
    public void KeyInfo_IsReported_WithShapeHash()
    {
        var env = Env();
        var compiled = env.Compile(Sql, KeysetTestEnv.Key("id"));
        Assert.Null(compiled.KeysetUnavailable);
        var key = compiled.KeysetKey!;
        Assert.Equal(["id"], key.Columns.ToArray());
        Assert.Equal([false], key.Descending.ToArray());
        Assert.Equal([0], key.OutputOrdinals.ToArray());
        Assert.Equal(16, key.ShapeHash.Length);
        Assert.Equal(key.ShapeHash, key.ShapeHash.ToLowerInvariant());
        Assert.DoesNotContain(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek);
        Assert.Null(env.Compile(Sql, null).KeysetKey);
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void Seek_GoldenPerDialect(TargetSqlDialect dialect)
    {
        var env = new KeysetTestEnv(dialect).Table("items", [], "tenant_id:int", "sku:int", "label:int");
        var compiled = Seek(env, "SELECT tenant_id, sku FROM crm.items ORDER BY tenant_id DESC, sku", ["tenant_id", "sku"], 10, 20);

        var slots = compiled.Parameters.Where(p => p.Origin == ParameterOrigin.KeysetSeek).ToArray();
        Assert.Equal(2, slots.Length);
        Assert.Equal([10, 20], slots.OrderBy(s => s.SourceName).Select(s => s.Value).ToArray());
        Assert.Equal(["keyset:0", "keyset:1"], slots.Select(s => s.SourceName!).OrderBy(n => n).ToArray());
        // (tenant_id < @0) OR (tenant_id = @0 AND sku > @1): DESC seeks with <, ASC with >, the earlier keys by equality.
        var text = Regex.Replace(compiled.Sql, "[\"`\\[\\]]", string.Empty);
        Assert.True(Regex.IsMatch(text, @"\(items\.tenant_id < \S+\) OR \(items\.tenant_id = \S+ AND items\.sku > \S+\)", RegexOptions.IgnoreCase), text);
        Assert.Contains("ORDER BY", compiled.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetSeek_ValuesOnlyInBoundSlots_NeverInSqlText()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql).Table("people", [], "code:varchar", "n:int");
        string hash = Hash(env, "SELECT code FROM crm.people ORDER BY code", "code");
        var compiled = env.Compile("SELECT code FROM crm.people ORDER BY code", KeysetTestEnv.Key("code"), KeysetTestEnv.Seek(hash, "zz'; DROP TABLE x;--"));

        Assert.DoesNotContain("zz", compiled.Sql);
        Assert.DoesNotContain("DROP", compiled.Sql);
        var slot = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek);
        Assert.Equal("zz'; DROP TABLE x;--", slot.Value);
        Assert.Equal("varchar", slot.ColumnType);

        var numeric = Seek(Env(), Sql, ["id"], 424242);
        Assert.DoesNotContain("424242", numeric.Sql);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Seek_WithoutCandidate_Rejected()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, null, KeysetTestEnv.Seek(hash, 1)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetSeek_WithPageOffset_Rejected()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        var request = env.Request(KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)) with { BindPageOffset = true, PageOffset = 0 };
        Assert.Throws<KeysetSeekRejectedException>(() => env.Engine.Compile(Sql.AsMemory(), request, CancellationToken.None));
        var offsetOnly = env.Request(KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)) with { PageOffset = 3 };
        Assert.Throws<KeysetSeekRejectedException>(() => env.Engine.Compile(Sql.AsMemory(), offsetOnly, CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetSeek_OnDml_Rejected()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        var request = env.Request(KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)) with { Statements = StatementPermissions.Delete };
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Engine.Compile("DELETE FROM crm.customers WHERE id = 5".AsMemory(), request, CancellationToken.None));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetSeek_ShapeHashMismatch_FailsClosed()
    {
        var env = Env();
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, KeysetTestEnv.Key("id"), KeysetTestEnv.Seek("0123456789abcdef", 1)));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(string.Empty, 1)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetSeek_CountOrTypeMismatch_FailsClosed()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        var key = KeysetTestEnv.Key("id");
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, key, KeysetTestEnv.Seek(hash, 1, 2)));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, key, new KeysetSeek(hash, ImmutableArray<object?>.Empty)));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, key, new KeysetSeek(hash, [null])));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, key, KeysetTestEnv.Seek(hash, 1.5)));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, key, KeysetTestEnv.Seek(hash, new object())));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, key, KeysetTestEnv.Seek(hash, true)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keyset_PkChangedBetweenPages_Rejected()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");

        var widened = new KeysetTestEnv(TargetSqlDialect.PostgreSql).Table("customers", [], "id:bigint", "name:varchar");
        Assert.Throws<KeysetSeekRejectedException>(() => widened.Compile(Sql, KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)));

        var composite = "SELECT id, name FROM crm.customers ORDER BY id, name";
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(composite, KeysetTestEnv.Key("id", "name"), KeysetTestEnv.Seek(hash, 1, "a")));
        Assert.Throws<KeysetSeekRejectedException>(() => env.Compile(Sql, KeysetTestEnv.Key("name"), KeysetTestEnv.Seek(hash, 1)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keyset_OrderByChangedShape_Rejected()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        var key = KeysetTestEnv.Key("id");
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile("SELECT id, name FROM crm.customers ORDER BY id DESC", key, KeysetTestEnv.Seek(hash, 1)));
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile("SELECT id, name FROM crm.customers ORDER BY name", key, KeysetTestEnv.Seek(hash, 1)));
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile("SELECT id FROM crm.customers JOIN crm.customers c2 ON c2.id = customers.id ORDER BY id", key, KeysetTestEnv.Seek(hash, 1)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetPredicate_UserWhereWithOr_StillAndedWithSeek()
    {
        var env = Env();
        var compiled = Seek(env, "SELECT id, name FROM crm.customers WHERE id < 5 OR name = 'x' ORDER BY id", ["id"], 3);
        var text = Regex.Replace(compiled.Sql, "[\"`\\[\\]]", string.Empty);
        Assert.Matches(@"WHERE \(\(?customers\.id < .*OR.*name = .*\)\) AND \(\(customers\.id > \S+\)\)|WHERE \(.*\bOR\b.*\) AND \(.*customers\.id > \S+.*\)", text);
        int andAt = text.LastIndexOf(" AND ", StringComparison.Ordinal);
        Assert.True(text.IndexOf(" OR ", StringComparison.Ordinal) < andAt, text);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetPredicate_RowFilterStillApplied()
    {
        var env = Env().Policy("customers", PolicyPredicate.Create(
            new BinaryExpression(new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("region", true) })), BinaryOperator.Equal,
                new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
            new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) }));

        var compiled = Seek(env, Sql, ["id"], 7);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek && Equals(p.Value, 7));
        var policy = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Equal("EU", policy.Value);
        Assert.Contains(compiled.AppliedPredicates, _ => true);
        var text = Regex.Replace(compiled.Sql, "[\"`\\[\\]]", string.Empty);
        Assert.Contains("region", text);
        Assert.Contains("id >", text);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void KeysetPredicate_DoesNotSatisfyRequiredFilterRule()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql).Table("customers", ["id"], "id:int", "name:varchar");
        string hash = Hash(env, "SELECT id, name FROM crm.customers WHERE id = 1 ORDER BY id", "id");

        // the seek compares the key column, but it is the page continuation, not a filter the caller chose
        Assert.Throws<RequiredFilterColumnMissingException>(() => env.Compile(Sql, KeysetTestEnv.Key("id")));
        Assert.Throws<RequiredFilterColumnMissingException>(() => env.Compile(Sql, KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)));
        Assert.Contains(env.Compile("SELECT id, name FROM crm.customers WHERE id = 1 ORDER BY id", KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 0)).Parameters,
            p => p.Origin == ParameterOrigin.KeysetSeek);
    }

    [Fact]
    public void Seek_TemplateCacheReusedAcrossValues()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        var key = KeysetTestEnv.Key("id");
        var first = env.Compile(Sql, key, KeysetTestEnv.Seek(hash, 1));
        long hits = env.Engine.CompileCache.Stats.Hits;
        var second = env.Compile(Sql, key, KeysetTestEnv.Seek(hash, 2));

        Assert.Equal(hits + 1, env.Engine.CompileCache.Stats.Hits);
        Assert.Equal(first.Sql, second.Sql);
        Assert.Equal(1, first.Parameters.Single(p => p.Origin == ParameterOrigin.KeysetSeek).Value);
        Assert.Equal(2, second.Parameters.Single(p => p.Origin == ParameterOrigin.KeysetSeek).Value);
        Assert.Equal(first.KeysetKey, second.KeysetKey);

        // a seek of another value type is another template, a plain compile never reuses a seek template
        long before = env.Engine.CompileCache.Stats.Hits;
        env.Compile(Sql, key, KeysetTestEnv.Seek(hash, 3L));
        Assert.Equal(before, env.Engine.CompileCache.Stats.Hits);
        Assert.DoesNotContain(env.Compile(Sql, key).Parameters, p => p.Origin == ParameterOrigin.KeysetSeek);
    }

    [Fact]
    public void KeyOrdinals_SelectStar_CatalogOrder()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql).Table("items", [], "name:varchar", "id:int", "total:int");
        Assert.Equal([1], env.Compile("SELECT * FROM crm.items ORDER BY id", KeysetTestEnv.Key("id")).KeysetKey!.OutputOrdinals.ToArray());
        Assert.Equal([3], env.Compile("SELECT total, name, items.* FROM crm.items ORDER BY id", KeysetTestEnv.Key("id")).KeysetKey!.OutputOrdinals.ToArray());
        Assert.Equal([2, 0], env.Compile("SELECT id, total, name FROM crm.items ORDER BY name, id", KeysetTestEnv.Key("id", "name")).KeysetKey!.OutputOrdinals.ToArray());
    }

    [Fact]
    public void KeyOrdinals_KeyNotProjected_Unavailable()
    {
        var env = Env();
        var compiled = env.Compile("SELECT name FROM crm.customers ORDER BY id", KeysetTestEnv.Key("id"));
        Assert.Null(compiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.KeyNotProjected, compiled.KeysetUnavailable);
        var transformed = env.Compile("SELECT id + 1 AS id2, name FROM crm.customers ORDER BY id", KeysetTestEnv.Key("id"));
        Assert.Equal(KeysetUnavailableReasons.KeyNotProjected, transformed.KeysetUnavailable);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keyset_KeyNotProjected_NotEligible()
    {
        var env = Env();
        string hash = Hash(env, Sql, "id");
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile("SELECT name FROM crm.customers ORDER BY id", KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keyset_HiddenKeyColumn_NotEligible()
    {
        // the declared key names a column the catalog does not expose to the caller
        var compiled = Env().Compile(Sql, KeysetTestEnv.Key("hidden_id"));
        Assert.Null(compiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, compiled.KeysetUnavailable);

        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql).Table("customers", [], "name:varchar");
        var hidden = env.Compile("SELECT name FROM crm.customers ORDER BY name", KeysetTestEnv.Key("name", "id"));
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, hidden.KeysetUnavailable);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keyset_MaskedKeyColumn_NotEligible()
    {
        var env = Env().Mask("customers", "id");
        var outcome = Record.Exception(() => env.Compile(Sql, KeysetTestEnv.Key("id")));
        if (outcome is null)
        {
            var compiled = env.Compile(Sql, KeysetTestEnv.Key("id"));
            Assert.Null(compiled.KeysetKey);
            Assert.Equal(KeysetUnavailableReasons.KeyMasked, compiled.KeysetUnavailable);
        }
        else
        {
            Assert.IsType<MaskedColumnPredicateException>(outcome);   // the statement itself orders by a masked column
        }
    }

    [Fact]
    public void KeyOrdinals_MaskedKey_Unavailable()
    {
        // masked key that is not part of ORDER BY cannot be a key: the key must be in ORDER BY, so a masked key never yields a KeysetKey
        var env = Env().Mask("customers", "name");
        var compiled = env.Compile("SELECT id, name FROM crm.customers ORDER BY id", KeysetTestEnv.Key("id", "name"));
        Assert.Null(compiled.KeysetKey);
        Assert.NotNull(compiled.KeysetUnavailable);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Keyset_KeyMaskedAtContinuation_Rejected()
    {
        var plain = Env();
        string hash = Hash(plain, Sql, "id");
        var masked = Env().Mask("customers", "id");
        Assert.Throws<KeysetSeekRejectedException>(() => masked.Compile(Sql, KeysetTestEnv.Key("id"), KeysetTestEnv.Seek(hash, 1)));
    }

    [Fact]
    public void Oracle_TextKey_NotEligible_ButNumericKeyIs()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.Oracle).Table("people", [], "code:varchar2(20)", "n:number");
        Assert.Equal(KeysetUnavailableReasons.Shape, env.Compile("SELECT code FROM crm.people ORDER BY code", KeysetTestEnv.Key("code")).KeysetUnavailable);
        Assert.NotNull(env.Compile("SELECT n FROM crm.people ORDER BY n", KeysetTestEnv.Key("n")).KeysetKey);
    }

    [Fact]
    public void Ineligible_WithoutSeek_CompilesAsBefore()
    {
        var env = Env();
        var compiled = env.Compile("SELECT id FROM crm.customers ORDER BY name", KeysetTestEnv.Key("id"));
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, compiled.KeysetUnavailable);
        Assert.Equal(env.Compile("SELECT id FROM crm.customers ORDER BY name", null).Sql, compiled.Sql);
    }

    public static IEnumerable<object[]> AllKeysetDialects() =>
    [
        [TargetSqlDialect.PostgreSql, false, true],
        [TargetSqlDialect.Oracle, false, true],
        [TargetSqlDialect.SqlServer, true, false],
        [TargetSqlDialect.Databricks, true, false],
        [TargetSqlDialect.DuckDb, false, false]
    ];

    [Theory]
    [MemberData(nameof(AllKeysetDialects))]
    [Trait("Category", "Security")]
    public void LeadingNonKeyColumn_NullSafeSeekPredicate_MatchesDialectNullPlacement(
        TargetSqlDialect dialect, bool ascNullsFirst, bool descNullsFirst)
    {
        var env = new KeysetTestEnv(dialect).Table("events", [], "id:integer", "created_at:timestamp");
        const string ascSql = "SELECT id, created_at FROM crm.events ORDER BY created_at ASC, id ASC";
        const string descSql = "SELECT id, created_at FROM crm.events ORDER BY created_at DESC, id ASC";
        var key = KeysetTestEnv.Key("id");
        var ts = new DateTime(2026, 3, 15, 12, 0, 0, DateTimeKind.Utc);

        var ascFirst = env.Compile(ascSql, key);
        Assert.NotNull(ascFirst.KeysetKey);
        Assert.Equal(["created_at", "id"], ascFirst.KeysetKey!.Columns.ToArray());

        // Non-null leading cursor value: when NULLs are LAST, predicate includes OR created_at IS NULL; when NULLs are FIRST, it does not.
        var ascNonNull = env.Compile(ascSql, key, KeysetTestEnv.Seek(ascFirst.KeysetKey.ShapeHash, ts, 42));
        Assert.Equal(!ascNullsFirst, ascNonNull.Sql.Contains("IS NULL", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, ascNonNull.Parameters.Count(p => p.Origin == ParameterOrigin.KeysetSeek));

        // Null leading cursor value: when NULLs are FIRST, emits IS NOT NULL; when NULLs are LAST, omits first disjunct and emits IS NULL AND id > @slot.
        var ascNull = env.Compile(ascSql, key, KeysetTestEnv.Seek(ascFirst.KeysetKey.ShapeHash, null, 42));
        Assert.Equal(ascNullsFirst, ascNull.Sql.Contains("IS NOT NULL", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("IS NULL", ascNull.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Single(ascNull.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek);

        // DESC direction: verify dialect-specific default NULL placement.
        var descFirst = env.Compile(descSql, key);
        Assert.NotNull(descFirst.KeysetKey);
        var descNonNull = env.Compile(descSql, key, KeysetTestEnv.Seek(descFirst.KeysetKey!.ShapeHash, ts, 42));
        Assert.Equal(!descNullsFirst, descNonNull.Sql.Contains("IS NULL", StringComparison.OrdinalIgnoreCase));
        var descNull = env.Compile(descSql, key, KeysetTestEnv.Seek(descFirst.KeysetKey.ShapeHash, null, 42));
        Assert.Equal(descNullsFirst, descNull.Sql.Contains("IS NOT NULL", StringComparison.OrdinalIgnoreCase));

        // Null in the trailing primary key column is always rejected (fail closed).
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile(ascSql, key, KeysetTestEnv.Seek(ascFirst.KeysetKey.ShapeHash, ts, null)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LeadingNonKeyColumn_ExplicitNullOrderingChangesShapeHash_AndMaskedLeadingColumnIsRejected()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql).Table("events", [], "id:integer", "created_at:timestamp");
        var key = KeysetTestEnv.Key("id");

        var nullsLast = env.Compile("SELECT id, created_at FROM crm.events ORDER BY created_at ASC NULLS LAST, id", key);
        var nullsFirst = env.Compile("SELECT id, created_at FROM crm.events ORDER BY created_at ASC NULLS FIRST, id", key);
        Assert.NotNull(nullsLast.KeysetKey);
        Assert.NotNull(nullsFirst.KeysetKey);
        Assert.NotEqual(nullsLast.KeysetKey!.ShapeHash, nullsFirst.KeysetKey!.ShapeHash);

        // Cross-shape continuation is rejected.
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile("SELECT id, created_at FROM crm.events ORDER BY created_at ASC NULLS FIRST, id", key,
                KeysetTestEnv.Seek(nullsLast.KeysetKey.ShapeHash, null, 1)));

        // Unprojected leading column is not eligible.
        var unprojected = env.Compile("SELECT id FROM crm.events ORDER BY created_at ASC, id", key);
        Assert.Equal(KeysetUnavailableReasons.KeyNotProjected, unprojected.KeysetUnavailable);

        // Masked leading column is rejected at continuation time.
        var masked = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("events", [], "id:integer", "created_at:timestamp")
            .Mask("events", "created_at");
        Assert.Throws<KeysetSeekRejectedException>(() =>
            masked.Compile("SELECT id, created_at FROM crm.events ORDER BY created_at ASC NULLS LAST, id", key,
                KeysetTestEnv.Seek(nullsLast.KeysetKey.ShapeHash, null, 1)));
    }

    [Theory]
    [MemberData(nameof(AllKeysetDialects))]
    [Trait("Category", "Security")]
    public void StructuredViewDerivedTable_KeysetSeek_WorksAcrossAllDialectsWithLeadingColumnAndNulls(
        TargetSqlDialect dialect, bool ascNullsFirst, bool descNullsFirst)
    {
        _ = ascNullsFirst;
        var env = new KeysetTestEnv(dialect).Table("events", [], "id:integer", "created_at:timestamp", "region:varchar");
        const string viewSql =
            "SELECT * FROM (\nSELECT id, created_at, region FROM crm.events WHERE id > 0\n) AS v " +
            "WHERE v.region = 'EU' ORDER BY v.created_at DESC, v.id ASC";
        var key = KeysetTestEnv.Key("id");
        var ts = new DateTime(2026, 3, 15, 12, 0, 0, DateTimeKind.Utc);

        var first = env.Compile(viewSql, key);
        Assert.NotNull(first.KeysetKey);
        Assert.Equal(["created_at", "id"], first.KeysetKey!.Columns.ToArray());
        Assert.Equal([1, 0], first.KeysetKey.OutputOrdinals.ToArray());
        Assert.Equal(1, first.KeysetKey.LeadingCount);

        var nextNonNull = env.Compile(viewSql, key, KeysetTestEnv.Seek(first.KeysetKey.ShapeHash, ts, 42));
        Assert.Equal(!descNullsFirst, nextNonNull.Sql.Contains("IS NULL", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, nextNonNull.Parameters.Count(p => p.Origin == ParameterOrigin.KeysetSeek));

        var nextNull = env.Compile(viewSql, key, KeysetTestEnv.Seek(first.KeysetKey.ShapeHash, null, 42));
        Assert.Equal(descNullsFirst, nextNull.Sql.Contains("IS NOT NULL", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("IS NULL", nextNull.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Single(nextNull.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek);

        // Null in trailing PK is rejected.
        Assert.Throws<KeysetSeekRejectedException>(() =>
            env.Compile(viewSql, key, KeysetTestEnv.Seek(first.KeysetKey.ShapeHash, ts, null)));
    }

    [Fact]
    public void LeadingCase_CompilesAndReportsSwitchesAndOrdinals()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "col_a:varchar", "col_b:int");
        const string sql =
            "SELECT id, col_a, col_b FROM crm.items " +
            "ORDER BY CASE __param_sort WHEN 'a' THEN col_a END DESC, CASE __param_sort WHEN 'b' THEN col_b END, id";

        var compiled = env.Compile(sql, KeysetTestEnv.Key("id"));
        Assert.Null(compiled.KeysetUnavailable);
        var key = compiled.KeysetKey!;
        Assert.Equal(2, key.LeadingCount);
        Assert.Equal([-1, -1, 0], key.OutputOrdinals.ToArray());
        Assert.Equal(3, key.LeadingSwitches.Length);
        Assert.NotNull(key.LeadingSwitches[0]);
        Assert.Equal("sort", key.LeadingSwitches[0]!.Branches[0].ParameterName);
        Assert.Equal("a", key.LeadingSwitches[0]!.Branches[0].LiteralValue);
        Assert.Equal(1, key.LeadingSwitches[0]!.Branches[0].OutputOrdinal);
        Assert.Equal(-1, key.LeadingSwitches[0]!.ElseOutputOrdinal);
        Assert.NotNull(key.LeadingSwitches[1]);
        Assert.Equal(2, key.LeadingSwitches[1]!.Branches[0].OutputOrdinal);
        Assert.Null(key.LeadingSwitches[2]);
    }

    [Theory]
    [InlineData(TargetSqlDialect.PostgreSql)]
    [InlineData(TargetSqlDialect.SqlServer)]
    [InlineData(TargetSqlDialect.Oracle)]
    [InlineData(TargetSqlDialect.DuckDb)]
    [InlineData(TargetSqlDialect.Databricks)]
    public void LeadingCase_SeekGoldenPerDialect(TargetSqlDialect dialect)
    {
        var env = new KeysetTestEnv(dialect)
            .Table("items", [], "id:int", "col_a:int", "col_b:int");
        const string sql =
            "SELECT id, col_a, col_b FROM crm.items " +
            "ORDER BY CASE __param_sort WHEN 'a' THEN col_a END DESC, CASE __param_sort WHEN 'b' THEN col_b END, id";

        var key = KeysetTestEnv.Key("id");
        var first = env.Compile(sql, key);
        Assert.Null(first.KeysetUnavailable);
        Assert.NotNull(first.KeysetKey);

        // Simulate @sort = 'a': slot 0 has value 100, slot 1 is NULL, slot 2 (id) has value 42.
        var seek = env.Compile(sql, key, KeysetTestEnv.Seek(first.KeysetKey!.ShapeHash, 100, null, 42));
        var slots = seek.Parameters.Where(p => p.Origin == ParameterOrigin.KeysetSeek).ToArray();
        Assert.Equal(2, slots.Length);
        Assert.Equal([100, 42], slots.OrderBy(s => s.SourceName).Select(s => s.Value).ToArray());
        Assert.Contains("CASE", seek.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("IS NULL", seek.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ORDER BY", seek.Sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("100", seek.Sql);
        Assert.DoesNotContain("42", seek.Sql);
    }

    [Fact]
    public void LeadingCase_HeterogeneousBranchTypes_Rejected()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "name:varchar");
        const string sql =
            "SELECT id, name FROM crm.items " +
            "ORDER BY CASE __param_sort WHEN 'id' THEN id WHEN 'name' THEN name END, id";

        var compiled = env.Compile(sql, KeysetTestEnv.Key("id"));
        Assert.Null(compiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.Shape, compiled.KeysetUnavailable);
    }

    [Fact]
    public void LeadingCase_UnprojectedBranchColumn_Rejected()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "col_a:varchar", "col_b:varchar");
        const string sql =
            "SELECT id, col_a FROM crm.items " +
            "ORDER BY CASE __param_sort WHEN 'a' THEN col_a END, CASE __param_sort WHEN 'b' THEN col_b END, id";

        var compiled = env.Compile(sql, KeysetTestEnv.Key("id"));
        Assert.Null(compiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.KeyNotProjected, compiled.KeysetUnavailable);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LeadingCase_MaskedBranchColumn_Rejected()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "col_a:varchar", "col_b:varchar")
            .Mask("items", "col_b");
        const string sql =
            "SELECT id, col_a, col_b FROM crm.items " +
            "ORDER BY CASE __param_sort WHEN 'a' THEN col_a END, CASE __param_sort WHEN 'b' THEN col_b END, id";

        Assert.Throws<MaskedColumnPredicateException>(() =>
            env.Compile(sql, KeysetTestEnv.Key("id")));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LeadingCase_ValuesOnlyInBoundSlots_NeverInSqlText()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "col_a:varchar");
        const string sql =
            "SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN col_a END DESC, id";
        var key = KeysetTestEnv.Key("id");
        string hash = env.Compile(sql, key).KeysetKey!.ShapeHash;

        var compiled = env.Compile(sql, key, KeysetTestEnv.Seek(hash, "evil'; DROP TABLE items;--", 77));
        Assert.DoesNotContain("evil", compiled.Sql);
        Assert.DoesNotContain("DROP", compiled.Sql);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek && Equals(p.Value, "evil'; DROP TABLE items;--"));
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek && Equals(p.Value, 77));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void LeadingCase_WithRowFilter_RowFilterStillApplied()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "col_a:int", "region:varchar")
            .Policy("items", PolicyPredicate.Create(
                new BinaryExpression(
                    new ColumnReference(new SqlQualifiedName(new[] { new SqlIdentifier("region", true) })),
                    BinaryOperator.Equal,
                    new PolicyParameterExpression("__pol_region", SqlParameterType.String)),
                new Dictionary<string, PolicyValue> { ["__pol_region"] = new("EU", SqlParameterType.String) }));
        const string sql =
            "SELECT id, col_a FROM crm.items ORDER BY CASE __param_sort WHEN 'a' THEN col_a END DESC, id";
        var key = KeysetTestEnv.Key("id");
        string hash = env.Compile(sql, key).KeysetKey!.ShapeHash;

        var compiled = env.Compile(sql, key, KeysetTestEnv.Seek(hash, 50, 7));
        Assert.Contains(compiled.AppliedPredicates, _ => true);
        var policy = Assert.Single(compiled.Parameters, p => p.Origin == ParameterOrigin.Policy);
        Assert.Equal("EU", policy.Value);
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek && Equals(p.Value, 50));
        Assert.Contains(compiled.Parameters, p => p.Origin == ParameterOrigin.KeysetSeek && Equals(p.Value, 7));
    }

    [Fact]
    public void AlternateKey_CompilesAndSeeks_AndTemplateCacheDistinguishesKeys()
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", "code:int", "name:varchar");
        const string sql = "SELECT id, code, name FROM crm.items ORDER BY name, id";

        var onlyCode = KeysetTestEnv.Key("code");
        var codeWithAltId = new KeysetCandidate(["code"], [ImmutableArray.Create("id")]);

        var first = env.Compile(sql, onlyCode);
        Assert.Null(first.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.NotPrimaryKey, first.KeysetUnavailable);

        var second = env.Compile(sql, codeWithAltId);
        Assert.Null(second.KeysetUnavailable);
        Assert.NotNull(second.KeysetKey);
        Assert.Equal(["name", "id"], second.KeysetKey!.Columns.ToArray());

        var seek = env.Compile(sql, codeWithAltId, KeysetTestEnv.Seek(second.KeysetKey.ShapeHash, "alpha", 12));
        Assert.Equal(2, seek.Parameters.Count(p => p.Origin == ParameterOrigin.KeysetSeek));
    }

    [Theory]
    [InlineData("bit")]
    [InlineData("boolean")]
    [InlineData("bool")]
    [InlineData("float")]
    [InlineData("float(53)")]
    [InlineData("real")]
    [InlineData("double")]
    [InlineData("double precision")]
    [InlineData("binary_float")]
    [InlineData("binary_double")]
    [InlineData("time")]
    [InlineData("time(3)")]
    [InlineData("time with time zone")]
    [InlineData("binary(16)")]
    [InlineData("varbinary(max)")]
    [InlineData("bytea")]
    [InlineData("blob")]
    [InlineData("raw(16)")]
    public void UnsupportedKeysetColumnTypes_ReportShapeUnavailableOnPage1(string columnType)
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", $"bad:{columnType}", "ok:varchar");

        // Unsupported type as the key column itself
        var keyCompiled = env.Compile("SELECT bad FROM crm.items ORDER BY bad", KeysetTestEnv.Key("bad"));
        Assert.Null(keyCompiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.Shape, keyCompiled.KeysetUnavailable);

        // Unsupported type as a leading ORDER BY column before a supported PK
        var leadingCompiled = env.Compile("SELECT id, bad FROM crm.items ORDER BY bad, id", KeysetTestEnv.Key("id"));
        Assert.Null(leadingCompiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.Shape, leadingCompiled.KeysetUnavailable);

        // Unsupported type inside a leading CASE branch
        var caseCompiled = env.Compile(
            "SELECT id, bad, ok FROM crm.items ORDER BY CASE __param_sort WHEN 'b' THEN bad END, id",
            KeysetTestEnv.Key("id"));
        Assert.Null(caseCompiled.KeysetKey);
        Assert.Equal(KeysetUnavailableReasons.Shape, caseCompiled.KeysetUnavailable);
    }

    [Theory]
    [InlineData("int")]
    [InlineData("bigint")]
    [InlineData("decimal(18,2)")]
    [InlineData("varchar(64)")]
    [InlineData("date")]
    [InlineData("timestamp")]
    [InlineData("timestamptz")]
    [InlineData("datetime2(7)")]
    [InlineData("datetimeoffset")]
    [InlineData("uuid")]
    [InlineData("uniqueidentifier")]
    public void SupportedKeysetColumnTypes_AreEligibleOnPage1(string columnType)
    {
        var env = new KeysetTestEnv(TargetSqlDialect.PostgreSql)
            .Table("items", [], "id:int", $"lead:{columnType}");

        var compiled = env.Compile("SELECT id, lead FROM crm.items ORDER BY lead, id", KeysetTestEnv.Key("id"));
        Assert.Null(compiled.KeysetUnavailable);
        Assert.NotNull(compiled.KeysetKey);
    }
}

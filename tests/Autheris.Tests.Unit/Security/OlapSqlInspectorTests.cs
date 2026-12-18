namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Threading.Tasks;
using Autheris.Application.Olap;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// BC-OLAP-01..03: the client SQL is judged by DuckDB's own parser. Several expectations about the shape of
/// <c>json_serialize_sql</c> output are assumptions [verify]; each is a test so that a wrong assumption turns red.
/// </summary>
[Trait("Category", "Security")]
public sealed class OlapSqlInspectorTests
{
    private static DuckDbOlapEngine Engine() =>
        new(new DuckDbOlapOptions { Enabled = true, MaxMemory = "256MB", QueryTimeoutSeconds = 10, MaxThreads = 1 }, NullLogger<DuckDbOlapEngine>.Instance);

    private static OlapTableSource Orders()
    {
        var id = new TableIdentifier("sales", "public", "orders");
        var meta = new TableMetadata { Identifier = id, Columns = [new TableColumn { ColumnName = "id", DataType = "int" }, new TableColumn { ColumnName = "name", DataType = "string" }] };
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = [new Dictionary<string, object?> { ["id"] = 1, ["name"] = "a" }];
        return new OlapTableSource(id, rows, meta);
    }

    private static Task<OlapQueryResult> Execute(string sql) =>
        Engine().ExecuteOlapQueryAsync(new OlapQueryRequest(sql, [Orders()]));

    // ---- T3-01 / T3-02 / T3-03: escape strings, statement count, comments ----

    [Theory]
    [InlineData("SELECT E'\\'' ; CREATE MACRO m() AS 1")]
    [InlineData("SELECT E'\\''; SELECT 2")]
    [InlineData("SELECT e'\\'' ; ATTACH 'x.db'")]
    [InlineData("SELECT E'\\'' ; COPY orders TO 'x.csv'")]
    [InlineData("SELECT E'\\'' ; INSTALL httpfs")]
    [InlineData("SELECT E'\\'' ; LOAD httpfs")]
    [InlineData("SELECT E'\\'' ; SET threads=1")]
    [InlineData("SELECT E'\\'' ; PRAGMA database_list")]
    [InlineData("SELECT E'\\'' ; CALL pragma_version()")]
    [InlineData("SELECT U&'\\0041'")]
    [InlineData("SELECT 'a\\' ; SELECT 2")]
    public async Task EscapeStrings_AndHiddenSecondStatements_AreRejected(string sql)
    {
        await Assert.ThrowsAnyAsync<SecurityException>(() => Execute(sql));
    }

    [Theory]
    [InlineData("SELECT id FROM orders; SELECT 2")]
    [InlineData("SELECT id FROM orders; DROP TABLE orders")]
    [InlineData("SELECT id FROM orders /* /* */ ; DROP TABLE orders; */")]
    [InlineData("SELECT id FROM orders -- x\n; SELECT 3")]
    public async Task MultipleStatements_AreRejected(string sql)
    {
        await Assert.ThrowsAnyAsync<SecurityException>(() => Execute(sql));
    }

    [Fact]
    public void TheDuckDbParser_CountsStatements()
    {
        OlapSqlInspector.Inspect("SELECT 1").StatementCount.ShouldBe(1);
        OlapSqlInspector.Inspect("SELECT 1; SELECT 2").StatementCount.ShouldBe(2);
    }

    [Fact]
    public void NonSelectStatements_AreNotSerializable_AndRejected()
    {
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.Inspect("CREATE TABLE t (a INT)"));
    }

    [Fact]
    public void TextFloor_RejectsBackslashEscapeStringsNulAndLength()
    {
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor("SELECT '\\'", 100));
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor("SELECT E'x'", 100));
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor("SELECT U&'x'", 100));
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor("SELECT 1\0", 100));
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor("SELECT 1 FROM t", 5));
        Should.NotThrow(() => OlapSqlInspector.EnforceTextFloor("SELECT DATE '2020-01-01', date'2020-01-02' FROM t", 100));
    }

    [Theory]
    [InlineData("SELECT 'e'")]
    [InlineData("SELECT 'a e' AS x")]
    [InlineData("SELECT 'Dr. E' AS x")]
    [InlineData("SELECT 'it''s e' AS x")]
    [InlineData("SELECT \"e\" FROM t")]
    [InlineData("SELECT DATE '2020-01-01'")]
    public void TextFloor_AcceptsLiteralsThatEndInTheLetterE(string sql)
    {
        Should.NotThrow(() => OlapSqlInspector.EnforceTextFloor(sql, 100));
    }

    [Theory]
    [InlineData("SELECT E'x'")]
    [InlineData("SELECT x, e'x'")]
    [InlineData("SELECT 'a' || E'b'")]
    [InlineData("SELECT U&'x'")]
    [InlineData("SELECT u&\"x\" FROM t")]
    [InlineData("SELECT 'a''' , E'b'")]
    public void TextFloor_RejectsEscapePrefixesOutsideLiterals(string sql)
    {
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor(sql, 100));
    }

    [Theory]
    [InlineData("/* ' */ SELECT U&'!0027' UESCAPE '!'")]
    [InlineData("-- '\nSELECT U&'!0027' UESCAPE '!'")]
    [InlineData("-- '\rSELECT E'abc'")]
    [InlineData("/* /* ' */ ' */ SELECT E'abc'")]
    [InlineData("/* /* ' */ */ SELECT E'abc'")]
    [InlineData("/* comment */E'abc'")]
    public void TextFloor_RejectsEscapePrefixesAfterCommentsWithQuotes(string sql)
    {
        var ex = Should.Throw<OlapSqlRejectedException>(() => OlapSqlInspector.EnforceTextFloor(sql, 200));
        ex.Reason.ShouldBe(OlapSqlRejectionReason.EscapeStringsProhibited);
    }

    [Theory]
    [InlineData("/* safe comment */ SELECT 'hello'")]
    [InlineData("-- safe comment\nSELECT 'hello'")]
    [InlineData("/* /* nested ' quote */ */ SELECT 'hello'")]
    [InlineData("SELECT '/* '' */' AS literal_with_comment_markers")]
    public void TextFloor_AcceptsBenignComments(string sql)
    {
        Should.NotThrow(() => OlapSqlInspector.EnforceTextFloor(sql, 200));
    }

    [Fact]
    public void ParseDatabase_IsSandboxed_AndParsingNeedsNoExtensionInstallOrAutoload()
    {
        (OlapSqlInspector.ReadParseDatabaseSetting("autoload_known_extensions") ?? "").ToLowerInvariant().ShouldBe("false");
        (OlapSqlInspector.ReadParseDatabaseSetting("autoinstall_known_extensions") ?? "").ToLowerInvariant().ShouldBe("false");
        (OlapSqlInspector.ReadParseDatabaseSetting("enable_external_access") ?? "").ToLowerInvariant().ShouldBe("false");

        // json_serialize_sql lives in the statically linked json extension: with autoload off the parse still works.
        OlapSqlInspector.Inspect("SELECT 1").StatementCount.ShouldBe(1);
    }

    // ---- T3-04: blocklist and bounded functions ----

    [Theory]
    [InlineData("SELECT * FROM read_csv('/etc/passwd')")]
    [InlineData("SELECT query('SELECT 1')")]
    [InlineData("SELECT * FROM query_table('orders')")]
    [InlineData("SELECT json_execute_serialized_sql('{}')")]
    [InlineData("SELECT getvariable('x')")]
    [InlineData("SELECT \"read_csv\"('x')")]
    [InlineData("SELECT * FROM range(1000000000)")]
    [InlineData("SELECT repeat('x', 1000000000)")]
    public async Task BlockedFunctions_AreRejected(string sql)
    {
        await Assert.ThrowsAnyAsync<Exception>(() => Execute(sql));
    }

    [Fact]
    public async Task NonSelectKeywords_AreRejected()
    {
        foreach (var sql in new[] { "ATTACH 'x.db'", "COPY orders TO 'x.csv'", "INSTALL httpfs", "LOAD httpfs", "SET threads=1", "PRAGMA database_list", "CALL pragma_version()", "CREATE MACRO m() AS 1" })
        {
            await Assert.ThrowsAnyAsync<SecurityException>(() => Execute(sql));
        }
    }

    // ---- inspection facts ([verify]: shape of the DuckDB AST) ----

    [Fact]
    public void Inspection_ReportsFunctionsTablesAndNoConstructs_ForAPlainJoin()
    {
        var i = OlapSqlInspector.Inspect("SELECT sum(a.id), upper(b.name) FROM orders a JOIN customers b ON a.id = b.id WHERE a.id > 1 GROUP BY b.name");

        i.Functions.ShouldContain("sum");
        i.Functions.ShouldContain("upper");
        i.BaseTables.OrderBy(x => x).ToArray().ShouldBe(new[] { "customers", "orders" });
        i.Constructs.ShouldBeEmpty();
        i.TableFunctions.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("SELECT * FROM a NATURAL JOIN b", OlapSqlInspector.ConstructNaturalJoin)]
    [InlineData("SELECT * FROM a POSITIONAL JOIN b", OlapSqlInspector.ConstructPositionalJoin)]
    [InlineData("SELECT * FROM a CROSS JOIN b", OlapSqlInspector.ConstructCrossJoin)]
    [InlineData("SELECT * FROM a, b", OlapSqlInspector.ConstructCrossJoin)]
    [InlineData("SELECT * FROM a JOIN b ON a.x > b.x", OlapSqlInspector.ConstructNonEquiJoin)]
    [InlineData("SELECT * FROM a JOIN b ON a.x = b.x OR a.y = b.y", OlapSqlInspector.ConstructNonEquiJoin)]
    [InlineData("SELECT COLUMNS(*) FROM a", OlapSqlInspector.ConstructColumns)]
    [InlineData("SELECT COLUMNS('^x') FROM a", OlapSqlInspector.ConstructColumns)]
    [InlineData("SELECT * EXCLUDE (x) FROM a", OlapSqlInspector.ConstructStarExclude)]
    [InlineData("SELECT * REPLACE (1 AS x) FROM a", OlapSqlInspector.ConstructStarReplace)]
    [InlineData("SELECT #1 FROM a", OlapSqlInspector.ConstructPositionalReference)]
    [InlineData("SELECT x, count(*) FROM a GROUP BY ALL", OlapSqlInspector.ConstructGroupByAll)]
    [InlineData("SELECT x FROM a ORDER BY ALL", OlapSqlInspector.ConstructStarOutsideSelectList)]
    [InlineData("SELECT x FROM a QUALIFY row_number() OVER () = 1", OlapSqlInspector.ConstructQualify)]
    [InlineData("SELECT x FROM a USING SAMPLE 10%", OlapSqlInspector.ConstructTableSample)]
    [InlineData("SELECT x FROM a TABLESAMPLE 10%", OlapSqlInspector.ConstructTableSample)]
    [InlineData("SELECT x FROM a, LATERAL (SELECT 1 WHERE a.x = 1) s", OlapSqlInspector.ConstructLateral)]
    public void Inspection_FlagsRiskyConstructs(string sql, string construct)
    {
        OlapSqlInspector.Inspect(sql).Constructs.ShouldContain(construct);
    }

    [Fact]
    public void Inspection_EqualityConjunctionJoin_IsNotNonEqui()
    {
        OlapSqlInspector.Inspect("SELECT * FROM a JOIN b ON a.x = b.x AND a.y = b.y").Constructs.ShouldBeEmpty();
    }

    [Fact]
    public void Inspection_TableFunctionsAndCteNames()
    {
        OlapSqlInspector.Inspect("SELECT * FROM range(3)").TableFunctions.ShouldContain("range");
        OlapSqlInspector.Inspect("WITH j AS (SELECT 1 AS x) SELECT x FROM j").BaseTables.ShouldBeEmpty();
    }

    // ---- policy ----

    [Fact]
    public void FunctionAllowlist_ContainsNoBlockedFunction()
    {
        OlapSqlPolicy.AllowedFunctions.Intersect(OlapSqlPolicy.BlockedFunctions, StringComparer.OrdinalIgnoreCase).ShouldBeEmpty();
        OlapSqlPolicy.AllowedFunctions.ShouldNotContain("columns");
        OlapSqlPolicy.AllowedFunctions.ShouldNotContain("query");
        OlapSqlPolicy.AllowedFunctions.ShouldNotContain("lpad");
    }

    [Theory]
    [InlineData("SELECT sum(x), coalesce(y, 0), lower(z) FROM a")]
    [InlineData("SELECT count(*) FROM a")]
    public void AllowlistedFunctions_PassTheCrossSourcePolicy(string sql)
    {
        var inspection = OlapSqlInspector.Inspect(sql);

        Should.NotThrow(() => OlapSqlPolicy.EnforceCrossSource(inspection, ["a"], allowNonEquiJoins: false));
    }

    [Theory]
    [InlineData("SELECT lpad('x', 10) FROM a")]
    [InlineData("SELECT list_value(1) FROM a")]
    [InlineData("SELECT query('SELECT 1') FROM a")]
    [InlineData("SELECT * FROM a, b")]
    [InlineData("SELECT * FROM unknown_table")]
    [InlineData("SELECT * FROM range(1)")]
    public void UnlistedFunctionsConstructsAndTables_AreRejectedByTheCrossSourcePolicy(string sql)
    {
        var inspection = OlapSqlInspector.Inspect(sql);

        Should.Throw<OlapSqlRejectedException>(() => OlapSqlPolicy.EnforceCrossSource(inspection, ["a"], allowNonEquiJoins: false));
    }

    [Theory]
    [InlineData("WITH orders AS (SELECT * FROM orders) SELECT * FROM orders")]
    [InlineData("WITH ORDERS AS (SELECT 1 AS id) SELECT id FROM orders")]
    public void CteNamedLikeAStagedTable_IsRejected(string sql)
    {
        var inspection = OlapSqlInspector.Inspect(sql);

        Should.Throw<OlapSqlRejectedException>(() => OlapSqlPolicy.EnforceCrossSource(inspection, ["orders"], allowNonEquiJoins: false));
    }

    [Fact]
    public void AllowNonEquiJoins_PermitsCrossAndRangeJoins_ButNothingElse()
    {
        var cross = OlapSqlInspector.Inspect("SELECT * FROM a, b");
        var natural = OlapSqlInspector.Inspect("SELECT * FROM a NATURAL JOIN b");

        Should.NotThrow(() => OlapSqlPolicy.EnforceCrossSource(cross, ["a", "b"], allowNonEquiJoins: true));
        Should.Throw<OlapSqlRejectedException>(() => OlapSqlPolicy.EnforceCrossSource(natural, ["a", "b"], allowNonEquiJoins: true));
    }

    // ---- masked column typing (T 24) ----

    [Fact]
    public async Task StagedMaskedBigintColumn_IsVarcharInDuckDb_AndQueryRuns()
    {
        var id = new TableIdentifier("hr", "public", "people");
        var meta = new TableMetadata { Identifier = id, Columns = [new TableColumn { ColumnName = "salary", DataType = "bigint" }] };
        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows = [new Dictionary<string, object?> { ["salary"] = "***" }];
        var source = new OlapTableSource(id, rows, meta, MaskedColumns: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "salary" });

        var result = await Engine().ExecuteOlapQueryAsync(new OlapQueryRequest("SELECT salary FROM people", [source]));

        result.Rows.Single()[0].ShouldBe("***");
    }

    [Fact]
    public void StagedNames_IncludeTableAndDomainView_AndCollideAfterSanitizing()
    {
        var a = new OlapTableSource(new TableIdentifier("sales", "public", "a-b"), [], new TableMetadata());
        var b = new OlapTableSource(new TableIdentifier("sales", "public", "a_b"), [], new TableMetadata());

        OlapStagedNames.For(a).ToArray().ShouldBe(new[] { "a_b", "sales_a_b" });
        OlapStagedNames.For(a).Intersect(OlapStagedNames.For(b), StringComparer.OrdinalIgnoreCase).ShouldNotBeEmpty();
    }

    // ---- Cost shape: the estimate of SQL the gateway analyzer cannot read is taken from these counts ----

    [Theory]
    [InlineData("FROM a, b, c SELECT a.x", 2, 2, 0, false)]
    [InlineData("SELECT * FROM a CROSS JOIN b", 1, 1, 0, false)]
    [InlineData("SELECT * FROM a JOIN b ON a.id = b.id", 1, 0, 0, false)]
    [InlineData("SELECT 1 UNION ALL SELECT 2 UNION SELECT 3", 0, 0, 2, false)]
    [InlineData("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT n FROM r", 0, 0, 0, true)]
    public void Inspect_ReportsTheCostShape(string sql, int joins, int crossJoins, int setOperations, bool recursive)
    {
        var inspection = OlapSqlInspector.Inspect(sql);

        inspection.JoinCount.ShouldBe(joins);
        inspection.CrossJoinCount.ShouldBe(crossJoins);
        inspection.SetOperationCount.ShouldBe(setOperations);
        inspection.HasRecursiveCte.ShouldBe(recursive);
    }
}

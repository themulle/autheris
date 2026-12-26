namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Services;
using Shouldly;
using Xunit;

/// <summary>Prepared statements, bind values and session defaults of the Trino channel, with the statement texts the clients send.</summary>
public sealed class TrinoStatementResolverTests
{
    private static readonly Dictionary<string, string> None = [];

    private static TrinoResolvedStatement Resolve(string sql, TrinoSession? session = null, params (string Name, string Sql)[] prepared) =>
        TrinoStatementResolver.Resolve(sql, session ?? new TrinoSession("sales", "dbo"), prepared.ToDictionary(p => p.Name, p => p.Sql));

    private static TrinoStatementException Refused(string sql, TrinoSession? session = null, params (string Name, string Sql)[] prepared) =>
        Should.Throw<TrinoStatementException>(() => Resolve(sql, session, prepared));

    [Fact]
    public void PythonClient_ExecuteImmediate_BecomesThePlainStatementWithTypedParameters()
    {
        var resolved = Resolve("EXECUTE IMMEDIATE 'SELECT id FROM sales.dbo.orders WHERE name = ? AND amount > ? AND note <> ''it''''s ?''' USING 'O''Brien',DECIMAL '12.50'");

        resolved.Sql.ShouldBe("SELECT id FROM sales.dbo.orders WHERE name = @trino_1 AND amount > @trino_2 AND note <> 'it''s ?'");
        resolved.Parameters!["trino_1"].ShouldBe("O'Brien");
        resolved.Parameters["trino_2"].ShouldBe(12.50m);
        resolved.DataSource.ShouldBe("sales");
        resolved.Update.ShouldBeNull();
    }

    [Fact]
    public void PythonClient_ProbesExecuteImmediateWithoutParameters() =>
        Resolve("EXECUTE IMMEDIATE 'SELECT 1'").Sql.ShouldBe("SELECT 1");

    [Fact]
    public void JdbcDriver_PrepareExecuteDeallocate_IsCarriedByTheClient()
    {
        var prepare = Resolve("PREPARE statement1 FROM SELECT id FROM orders WHERE id = ? LIMIT ?");
        prepare.Sql.ShouldBeNull();
        prepare.Update!.UpdateType.ShouldBe("PREPARE");
        prepare.Update.AddedPrepare.ShouldBe(("statement1", "SELECT id FROM orders WHERE id = ? LIMIT ?"));

        var execute = Resolve("EXECUTE statement1 USING BIGINT '42', INTEGER '10'", null, ("statement1", "SELECT id FROM orders WHERE id = ? LIMIT ?"));
        execute.Sql.ShouldBe("SELECT id FROM \"dbo\".orders WHERE id = @trino_1 LIMIT 10");
        execute.Parameters!.Keys.ShouldBe(["trino_1"]);
        execute.Parameters["trino_1"].ShouldBe(42L);

        Resolve("DEALLOCATE PREPARE statement1", null, ("statement1", "SELECT 1")).Update!.DeallocatedPrepare.ShouldBe("statement1");
    }

    [Fact]
    public void DescribeInputAndOutput_NameTheParametersAndTheStatement()
    {
        var prepared = ("statement1", "SELECT id FROM orders WHERE id = ? AND name = ? LIMIT ?");

        Resolve("DESCRIBE INPUT statement1", null, prepared).DescribedParameters.ShouldBe(3);

        var output = Resolve("DESCRIBE OUTPUT statement1", null, prepared);
        output.Session.DescribeOutput.ShouldBeTrue();
        output.Sql.ShouldBe("SELECT id FROM \"dbo\".orders WHERE id = NULL AND name = NULL LIMIT 1");
        output.Parameters.ShouldBeNull();
    }

    public static TheoryData<string, object> Literals => new()
    {
        { "true", true },
        { "-5", -5L },
        { "9223372036854775807", long.MaxValue },
        { "-9223372036854775808", long.MinValue },
        { "TINYINT '-1'", -1L },
        { "INTEGER '-2147483648'", (long)int.MinValue },
        { "1.5", 1.5m },
        { "DECIMAL '-0.10'", -0.10m },
        { "DOUBLE '0.1'", 0.1d },
        { "1E2", 100d },
        { "REAL '1.5'", 1.5d },
        { "''", string.Empty },
        { "'%_\\'", "%_\\" },
        { "DATE '2026-02-28'", new DateOnly(2026, 2, 28) },
        { "TIME '10:11:12.123456'", new TimeOnly(10, 11, 12).Add(TimeSpan.FromMicroseconds(123456)) },
        { "TIMESTAMP '2026-03-01 10:11:12.123456'", new DateTime(2026, 3, 1, 10, 11, 12).AddMicroseconds(123456) },
        { "TIMESTAMP '2026-03-01 10:11:12.000000 UTC'", new DateTimeOffset(2026, 3, 1, 10, 11, 12, TimeSpan.Zero) },
        { "TIMESTAMP '2026-07-01 10:11:12.000000 UTC+02:00'", new DateTimeOffset(2026, 7, 1, 10, 11, 12, TimeSpan.FromHours(2)) },
        { "TIMESTAMP '2026-07-01 10:11:12.000000 Europe/Berlin'", new DateTimeOffset(2026, 7, 1, 10, 11, 12, TimeSpan.FromHours(2)) },
        { "TIMESTAMP '2026-10-25 02:30:00 Europe/Berlin'", new DateTimeOffset(2026, 10, 25, 2, 30, 0, TimeSpan.FromHours(2)) },
        { "UUID '12151fd2-7586-11e9-8f9e-2a86e4085a59'", Guid.Parse("12151fd2-7586-11e9-8f9e-2a86e4085a59") }
    };

    [Theory]
    [MemberData(nameof(Literals))]
    public void UsingValue_IsReadAsATypedValue(string literal, object expected)
    {
        var value = Resolve($"EXECUTE p USING {literal}", null, ("p", "SELECT id FROM orders WHERE id = ?")).Parameters!["trino_1"];

        value.ShouldBe(expected);
        value.ShouldBeOfType(expected.GetType());
    }

    [Theory]
    [InlineData("NULL")]
    [InlineData("CAST(NULL AS VARCHAR)")]
    public void UsingNull_IsWrittenAsTheKeyword(string literal)
    {
        var resolved = Resolve($"EXECUTE p USING {literal}, 5", null, ("p", "SELECT id FROM orders WHERE id = ? OR id = ?"));

        resolved.Sql.ShouldBe("SELECT id FROM \"dbo\".orders WHERE id = NULL OR id = @trino_2");
        resolved.Parameters!.Keys.ShouldBe(["trino_2"]);
    }

    [Fact]
    public void UsingBinary_IsReadAsBytes() =>
        ((byte[])Resolve("EXECUTE p USING X'0aFF'", null, ("p", "SELECT id FROM orders WHERE id = ?")).Parameters!["trino_1"]!).ShouldBe([0x0a, 0xff]);

    [Theory]
    [InlineData("TINYINT '300'", "INVALID_LITERAL")]
    [InlineData("INTEGER '1.5'", "INVALID_LITERAL")]
    [InlineData("DATE '2026-02-30'", "INVALID_LITERAL")]
    [InlineData("TIMESTAMP '2026-03-29 02:30:00 Europe/Berlin'", "INVALID_LITERAL")]
    [InlineData("TIMESTAMP '2026-03-01 10:11:12 Nowhere/Town'", "INVALID_LITERAL")]
    [InlineData("DECIMAL '0.1234567890123456789012345678901234567890'", "INVALID_LITERAL")]
    [InlineData("UUID 'x'", "INVALID_LITERAL")]
    [InlineData("infinity()", "NOT_SUPPORTED")]
    [InlineData("ARRAY[1,2]", "NOT_SUPPORTED")]
    [InlineData("1 + 1", "NOT_SUPPORTED")]
    [InlineData("current_user", "NOT_SUPPORTED")]
    [InlineData("(SELECT 1)", "NOT_SUPPORTED")]
    [InlineData("JSON '{}'", "NOT_SUPPORTED")]
    [Trait("Category", "Security")]
    public void UsingValue_ThatIsNoExactScalarLiteral_IsRefused(string literal, string errorName)
    {
        var refusal = Refused($"EXECUTE p USING {literal}", null, ("p", "SELECT id FROM orders WHERE id = ?"));

        refusal.ErrorName.ShouldBe(errorName);
    }

    [Theory]
    [InlineData("EXECUTE p", "INVALID_PARAMETER_USAGE")]
    [InlineData("EXECUTE p USING 1, 2", "INVALID_PARAMETER_USAGE")]
    [InlineData("SELECT id FROM orders WHERE id = ?", "INVALID_PARAMETER_USAGE")]
    [InlineData("EXECUTE missing USING 1", "NOT_FOUND")]
    [InlineData("DEALLOCATE PREPARE missing", "NOT_FOUND")]
    [InlineData("DESCRIBE OUTPUT missing", "NOT_FOUND")]
    [InlineData("PREPARE q FROM EXECUTE p USING 1", "NOT_SUPPORTED")]
    [InlineData("EXECUTE IMMEDIATE 'EXECUTE p USING 1'", "NOT_SUPPORTED")]
    [InlineData("EXECUTE IMMEDIATE 'EXECUTE IMMEDIATE ''SELECT 1'''", "NOT_SUPPORTED")]
    [InlineData("EXECUTE IMMEDIATE 'USE hr.dbo'", "NOT_SUPPORTED")]
    [InlineData("SET SESSION query_max_run_time = '1h'", "NOT_SUPPORTED")]
    [InlineData("START TRANSACTION ISOLATION LEVEL READ COMMITTED, READ WRITE", "NOT_SUPPORTED")]
    [InlineData("COMMIT", "NOT_SUPPORTED")]
    public void ImpossibleRequests_CarryATrinoErrorName(string sql, string errorName) =>
        Refused(sql, null, ("p", "SELECT id FROM orders WHERE id = ?")).ErrorName.ShouldBe(errorName);

    [Theory]
    [InlineData("EXECUTE p USING 'x'")]
    [InlineData("EXECUTE p USING -1")]
    [InlineData("EXECUTE p USING NULL")]
    [Trait("Category", "Security")]
    public void RowCountParameter_MustBeAWholeNumber(string sql) =>
        Refused(sql, null, ("p", "SELECT id FROM orders LIMIT ?")).ErrorName.ShouldBe("TYPE_MISMATCH");

    [Fact]
    [Trait("Category", "Security")]
    public void WriteStatement_StaysAWriteStatementBehindExecute()
    {
        Resolve("EXECUTE IMMEDIATE 'DELETE FROM sales.dbo.orders WHERE id = ?' USING 1").Sql.ShouldBe("DELETE FROM sales.dbo.orders WHERE id = @trino_1");
        Resolve("PREPARE p FROM DELETE FROM sales.dbo.orders").Update!.AddedPrepare!.Value.Sql.ShouldBe("DELETE FROM sales.dbo.orders");
    }

    [Theory]
    [InlineData("SELECT * FROM orders", "SELECT * FROM \"dbo\".orders", "sales")]
    [InlineData("SELECT * FROM hr.salaries", "SELECT * FROM hr.salaries", "sales")]
    [InlineData("SELECT * FROM sales.dbo.orders o JOIN items i ON i.id = o.id", "SELECT * FROM sales.dbo.orders o JOIN \"dbo\".items i ON i.id = o.id", "sales")]
    [InlineData("SELECT * FROM hr.dbo.salaries", "SELECT * FROM hr.dbo.salaries", null)]
    [InlineData("SELECT * FROM hr.dbo.salaries s JOIN orders o ON o.id = s.id JOIN dbo.items i ON i.id = o.id",
        "SELECT * FROM hr.dbo.salaries s JOIN \"sales\".\"dbo\".orders o ON o.id = s.id JOIN \"sales\".dbo.items i ON i.id = o.id", null)]
    [InlineData("WITH orders AS (SELECT * FROM orders) SELECT * FROM orders", "WITH orders AS (SELECT * FROM \"dbo\".orders) SELECT * FROM orders", "sales")]
    [InlineData("SELECT * FROM (WITH orders AS (SELECT 1 AS id FROM items) SELECT * FROM orders) a JOIN orders b ON a.id = b.id",
        "SELECT * FROM (WITH orders AS (SELECT 1 AS id FROM \"dbo\".items) SELECT * FROM orders) a JOIN \"dbo\".orders b ON a.id = b.id", "sales")]
    [InlineData("SELECT id FROM orders WHERE EXISTS (SELECT 1 FROM items)", "SELECT id FROM \"dbo\".orders WHERE EXISTS (SELECT 1 FROM \"dbo\".items)", "sales")]
    public void SessionDefaults_ApplyToUnqualifiedNamesOnly(string sql, string expected, string? dataSource)
    {
        var resolved = Resolve(sql);

        resolved.Sql.ShouldBe(expected);
        resolved.DataSource.ShouldBe(dataSource);
    }

    [Theory]
    [InlineData("SELECT main.air1.id FROM main.air1 WHERE main.air1.id > 5 ORDER BY main.air1.id", "SELECT air1.id FROM main.air1 WHERE air1.id > 5 ORDER BY air1.id")]
    [InlineData("SELECT \"sales\".main.\"air1\".id FROM main.air1", "SELECT \"air1\".id FROM main.air1")]
    [InlineData("SELECT dbo.orders.* FROM orders", "SELECT orders.* FROM \"dbo\".orders")]
    [InlineData("SELECT main.air1.id FROM main.air1 air1", "SELECT main.air1.id FROM main.air1 air1")]
    [InlineData("SELECT o.address.city FROM main.air1 o", "SELECT o.address.city FROM main.air1 o")]
    public void ColumnThatRepeatsTheSchemaOfItsTable_IsShortened(string sql, string expected) => Resolve(sql).Sql.ShouldBe(expected);

    [Fact]
    [Trait("Category", "Security")]
    public void SessionSchema_IsWrittenAsOneQuotedName() =>
        Resolve("SELECT * FROM orders", new TrinoSession("sales", "a\".b; --")).Sql.ShouldBe("SELECT * FROM \"a\"\".b; --\".orders");

    [Fact]
    public void WithoutSession_TheStatementIsUnchanged()
    {
        var resolved = Resolve("SELECT * FROM orders", TrinoSession.Empty);

        resolved.Sql.ShouldBe("SELECT * FROM orders");
        resolved.DataSource.ShouldBeNull();
    }

    [Fact]
    public void Use_AnnouncesTheNewDefaults()
    {
        Resolve("USE hr.dbo").Update.ShouldBe(new TrinoSessionUpdate("USE", "hr", "dbo"));
        Resolve("USE \"My Schema\"").Update.ShouldBe(new TrinoSessionUpdate("USE", null, "My Schema"));
        Refused("USE dbo", TrinoSession.Empty).ErrorName.ShouldBe("MISSING_CATALOG_NAME");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void DeeplyNestedStatement_IsPassedOnOrRefused_NeverFatal()
    {
        var nested = "SELECT * FROM orders WHERE " + new string('(', 20_000) + "1 = 1" + new string(')', 20_000);

        foreach (var depth in new[] { 50, 200, 1_000 })
        {
            var text = "SELECT * FROM orders WHERE " + new string('(', depth) + "1 = 1" + new string(')', depth);
            var refusal = Record.Exception(() => Resolve(text));
            (refusal is null or TrinoStatementException).ShouldBeTrue(refusal?.ToString());
        }

        // the engine refuses the text; it goes to the pipeline unchanged and gets the pipeline's error
        Resolve(nested).Sql.ShouldBe(nested);
        Should.Throw<Exception>(() => Resolve("EXECUTE p", null, ("p", nested))).ShouldNotBeOfType<InsufficientExecutionStackException>();
    }

    [Theory]
    [InlineData("SELECT dbo.o.id FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.p WHERE hr.p.id = dbo.o.id)", "SELECT o.id FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.p WHERE p.id = o.id)")]
    [InlineData("SELECT dbo.o.id FROM dbo.o WHERE dbo.o.id IN (SELECT dbo.o.id FROM dbo.o)", "SELECT o.id FROM dbo.o WHERE o.id IN (SELECT o.id FROM dbo.o)")]
    [InlineData("SELECT dbo.o.* FROM dbo.o JOIN (SELECT hr.p.id FROM hr.p) x ON x.id = dbo.o.id ORDER BY dbo.o.id", "SELECT o.* FROM dbo.o JOIN (SELECT p.id FROM hr.p) x ON x.id = o.id ORDER BY o.id")]
    // the name of the table inside of a common table expression with the same name, and next to another query
    [InlineData("WITH o AS (SELECT dbo.o.id FROM dbo.o WHERE dbo.o.id > 1 ORDER BY dbo.o.id) SELECT o.id FROM o", "WITH o AS (SELECT o.id FROM dbo.o WHERE o.id > 1 ORDER BY o.id) SELECT o.id FROM o")]
    [InlineData("SELECT dbo.o.id FROM dbo.o UNION ALL SELECT hr.o.id FROM hr.o", "SELECT o.id FROM dbo.o UNION ALL SELECT o.id FROM hr.o")]
    [InlineData("SELECT dbo.o.id FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.o WHERE hr.o.id = 7)", "SELECT o.id FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.o WHERE o.id = 7)")]
    // no table fits: the text stays and the compiler answers
    [InlineData("SELECT dbo.o.id FROM dbo.o AS a", "SELECT dbo.o.id FROM dbo.o AS a")]
    [InlineData("SELECT dbo.o.id FROM hr.o", "SELECT dbo.o.id FROM hr.o")]
    public void QualifiedColumn_IsShortened_WhenTheNameIsUnique(string sql, string expected) => Resolve(sql).Sql.ShouldBe(expected);

    [Theory]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM (SELECT 5 AS id) o WHERE dbo.o.id = o.id)")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (WITH o AS (SELECT 5 AS id) SELECT 1 FROM o WHERE dbo.o.id = 7)")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.p AS o WHERE dbo.o.id = 7)")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM UNNEST(ARRAY[1]) AS O(id) WHERE dbo.o.id = 7)")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.p, LATERAL (SELECT 1) o WHERE dbo.o.id = 7)")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM (hr.p JOIN hr.q ON 1 = 1) o WHERE dbo.o.id = 7)")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.o WHERE dbo.o.id = 7)")]
    [InlineData("SELECT dbo.o.id FROM dbo.o, hr.o")]
    [InlineData("SELECT * FROM dbo.o JOIN hr.o ON dbo.o.id = hr.o.id")]
    [InlineData("WITH o AS (SELECT 5 AS id) SELECT dbo.o.id FROM dbo.o, o")]
    [InlineData("SELECT * FROM dbo.o WHERE EXISTS (SELECT 1 FROM hr.o WHERE EXISTS (SELECT 1 FROM hr.p WHERE dbo.o.id = 7))")]
    [Trait("Category", "Security")]
    public void QualifiedColumn_WhoseShortNameCouldMeanAnotherRelation_IsRefused(string sql)
    {
        Refused(sql).ErrorName.ShouldBe("AMBIGUOUS_NAME");
        Refused("EXECUTE p", null, ("p", sql)).ErrorName.ShouldBe("AMBIGUOUS_NAME");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ManyTablesAndQualifiedColumns_AreResolvedInLinearTime()
    {
        var columns = string.Join(",", Enumerable.Range(0, 2_500).Select(static i => "d.t.c"));
        var tables = string.Join(",", Enumerable.Range(0, 2_500).Select(static i => "d.t" + i)) + ",d.t";
        var started = System.Diagnostics.Stopwatch.StartNew();

        Resolve($"SELECT {columns} FROM {tables}").Sql!.ShouldStartWith("SELECT t.c,t.c,");

        started.Elapsed.ShouldBeLessThan(TimeSpan.FromSeconds(10));
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ParameterCount_IsLimited()
    {
        var values = string.Join(",", Enumerable.Repeat("1", TrinoStatementResolver.MaxParameters + 1));

        Refused($"EXECUTE p USING {values}", null, ("p", "SELECT 1")).ErrorName.ShouldBe("TOO_MANY_ARGUMENTS");
    }

    [Fact]
    public void TextThatDoesNotParse_IsPassedOnUnchanged() =>
        TrinoStatementResolver.Resolve("SELEKT 1", new TrinoSession("sales"), None).Sql.ShouldBe("SELEKT 1");
}

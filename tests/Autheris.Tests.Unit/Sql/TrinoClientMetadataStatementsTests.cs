namespace Autheris.Tests.Unit.Sql;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Interfaces;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Model;
using Autheris.Tests.Unit.Catalog;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>
/// The metadata statements of the Trino clients, word for word: <c>trino-python-client</c> 0.341.0 (SQLAlchemy dialect), the JDBC driver
/// and the CLI of Trino 484. Bound values arrive as the parameters the statement resolver creates.
/// </summary>
public sealed class TrinoClientMetadataStatementsTests
{
    private static readonly TableMetadata Orders = Typed("sales", "orders", ("id", "bigint"), ("amount", "decimal(18,2)"), ("Placed At", "datetime2"));
    private static readonly TableMetadata Invoices = Wp0.Table("sales", "invoices", columns: ["id"]);
    private static readonly TableMetadata Salaries = Wp0.Table("hr", "salaries", columns: ["salary"]);

    private static TableMetadata Typed(string domain, string name, params (string Name, string Type)[] columns) =>
        Wp0.Table(domain, name, columns: [.. columns.Select(static c => c.Name)]) with
        {
            Columns = [.. columns.Select(static c => new TableColumn { ColumnName = c.Name, DataType = c.Type })]
        };

    private static async Task<GovernedSqlResult> RunAsync(string sql, TrinoSession? session = null, params object?[] values)
    {
        var resolved = values.Length == 0
            ? TrinoStatementResolver.Resolve(sql, session ?? new TrinoSession("sales", "dbo", "Ada"), new Dictionary<string, string>())
            : TrinoStatementResolver.Resolve(
                "EXECUTE p USING " + string.Join(",", values.Select(v => v is string s ? "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'" : v)),
                session ?? new TrinoSession("sales", "dbo", "Ada"),
                new Dictionary<string, string> { ["p"] = sql });
        TableMetadata[] visible = [Orders, Invoices, Salaries];
        var result = await TrinoMetadataQueryHandler.TryExecuteAsync(
            resolved.Sql, Wp0.User("S-1-5-21-USER"), Wp0.Tables(visible),
            Wp0.Consents([.. visible.Select(t => Wp0.Allow(t.Identifier, "S-1-5-21-USER", [.. t.Columns.Select(c => c.ColumnName)]))]),
            Wp0.Options(), null, TrinoMetadataVisibilityFakes.AllowAll(visible), session: resolved.Session, parameters: resolved.Parameters);
        return result.ShouldNotBeNull();
    }

    private static string[] Column(GovernedSqlResult result, string name) => [.. result.Rows.Select(r => r[name]?.ToString() ?? "<null>")];

    private static string[] Types(GovernedSqlResult result) => [.. result.ColumnDescriptions!.Select(c => TrinoColumnTypes.Map(c, []).Name)];

    [Fact]
    public async Task SqlAlchemy_ListsCatalogsSchemasTablesAndViews()
    {
        Column(await RunAsync("SELECT \"table_cat\"\nFROM \"system\".\"jdbc\".\"catalogs\""), "table_cat").ShouldBe(["hr", "sales", "system"]);
        Column(await RunAsync("SELECT \"schema_name\"\nFROM \"information_schema\".\"schemata\""), "schema_name").ShouldBe(["dbo", "information_schema"]);
        Column(await RunAsync("SELECT \"schema_name\"\nFROM \"information_schema\".\"schemata\"\nWHERE \"schema_name\" = ?", null, "dbo"), "schema_name").ShouldBe(["dbo"]);
        Column(await RunAsync("SELECT \"table_name\"\nFROM \"information_schema\".\"tables\"\nWHERE \"table_schema\" = ?\n  AND \"table_type\" = 'BASE TABLE'", null, "dbo"), "table_name")
            .ShouldBe(["invoices", "orders"]);
        (await RunAsync("SELECT \"table_name\"\nFROM \"information_schema\".\"tables\"\nWHERE \"table_schema\" = ?\n  AND \"table_type\" = 'VIEW'", null, "dbo")).Rows.ShouldBeEmpty();
        (await RunAsync("SELECT \"view_definition\"\nFROM \"information_schema\".\"views\"\nWHERE \"table_schema\" = ?\n  AND \"table_name\" = ?", null, "dbo", "orders")).Rows.ShouldBeEmpty();
        Column(await RunAsync("SELECT \"table_name\"\nFROM \"information_schema\".\"tables\"\nWHERE \"table_schema\" = ?\n  AND \"table_name\" = ?", null, "dbo", "orders"), "table_name").ShouldBe(["orders"]);
        (await RunAsync("SELECT \"comment\"\nFROM \"system\".\"metadata\".\"table_comments\"\nWHERE \"catalog_name\" = ?\n  AND \"schema_name\" = ?\n  AND \"table_name\" = ?", null, "sales", "dbo", "orders"))
            .Rows.Count.ShouldBe(1);
    }

    [Fact]
    public async Task SqlAlchemy_ReadsTheColumnsOfATable()
    {
        var result = await RunAsync(
            """
            SELECT
                "column_name",
                "data_type",
                "column_default",
                UPPER("is_nullable") AS "is_nullable",
                "comment"
            FROM "information_schema"."columns"
            WHERE "table_schema" = ?
              AND "table_name" = ?
            ORDER BY "ordinal_position" ASC
            """, null, "dbo", "orders");

        result.Columns.ShouldBe(["column_name", "data_type", "column_default", "is_nullable", "comment"]);
        Column(result, "column_name").ShouldBe(["id", "amount", "Placed At"]);
        Column(result, "data_type").ShouldBe(["bigint", "decimal(18,2)", "timestamp(3)"]);
        Column(result, "is_nullable").ShouldAllBe(v => v == "YES");
    }

    [Fact]
    public async Task JdbcDriver_DatabaseMetaData()
    {
        Column(await RunAsync("SELECT TABLE_CAT\nFROM system.jdbc.catalogs\nORDER BY TABLE_CAT"), "TABLE_CAT").ShouldBe(["hr", "sales", "system"]);
        Column(await RunAsync("SELECT TABLE_SCHEM, TABLE_CATALOG\nFROM system.jdbc.schemas\nWHERE TABLE_CATALOG = 'sales' AND TABLE_SCHEM LIKE 'd%' ESCAPE '\\'\nORDER BY TABLE_CATALOG, TABLE_SCHEM"), "TABLE_SCHEM")
            .ShouldBe(["dbo"]);
        var tables = await RunAsync(
            "SELECT TABLE_CAT, TABLE_SCHEM, TABLE_NAME, TABLE_TYPE, REMARKS,\n  TYPE_CAT, TYPE_SCHEM, TYPE_NAME,   SELF_REFERENCING_COL_NAME, REF_GENERATION\nFROM system.jdbc.tables" +
            "\nWHERE TABLE_CAT = 'sales' AND TABLE_SCHEM LIKE 'dbo' ESCAPE '\\' AND TABLE_NAME LIKE '%' ESCAPE '\\' AND TABLE_TYPE IN ('TABLE', 'VIEW')" +
            "\nORDER BY TABLE_TYPE, TABLE_CAT, TABLE_SCHEM, TABLE_NAME");
        Column(tables, "TABLE_NAME").ShouldBe(["invoices", "orders"]);
        (await RunAsync("SELECT TABLE_CAT, TABLE_NAME\nFROM system.jdbc.tables\nWHERE TABLE_CAT = 'sales' AND false")).Rows.ShouldBeEmpty();

        var columns = await RunAsync(
            "SELECT TABLE_CAT, TABLE_SCHEM, TABLE_NAME, COLUMN_NAME, DATA_TYPE,\n  TYPE_NAME, COLUMN_SIZE, BUFFER_LENGTH, DECIMAL_DIGITS, NUM_PREC_RADIX,\n  NULLABLE, REMARKS, COLUMN_DEF, SQL_DATA_TYPE, SQL_DATETIME_SUB,\n" +
            "  CHAR_OCTET_LENGTH, ORDINAL_POSITION, IS_NULLABLE,\n  SCOPE_CATALOG, SCOPE_SCHEMA, SCOPE_TABLE,\n  SOURCE_DATA_TYPE, IS_AUTOINCREMENT, IS_GENERATEDCOLUMN\nFROM system.jdbc.columns" +
            "\nWHERE TABLE_CAT = 'sales' AND TABLE_NAME LIKE 'orders' ESCAPE '\\'\nORDER BY TABLE_CAT, TABLE_SCHEM, TABLE_NAME, ORDINAL_POSITION");
        Column(columns, "TYPE_NAME").ShouldBe(["bigint", "decimal(18,2)", "timestamp(3)"]);
        Column(columns, "DATA_TYPE").ShouldBe(["-5", "3", "93"]);
        Types(columns)[4].ShouldBe("bigint");
        Types(columns)[16].ShouldBe("bigint");
        Column(await RunAsync("SELECT TABLE_TYPE\nFROM system.jdbc.table_types\nORDER BY TABLE_TYPE"), "TABLE_TYPE").ShouldBe(["TABLE", "VIEW"]);
    }

    [Fact]
    public async Task JdbcDriver_EmptyMetadataSets_KeepTheirColumns()
    {
        var procedures = await RunAsync(
            "SELECT PROCEDURE_CAT, PROCEDURE_SCHEM, PROCEDURE_NAME,\n   null, null, null, REMARKS, PROCEDURE_TYPE, SPECIFIC_NAME\nFROM system.jdbc.procedures\nORDER BY PROCEDURE_CAT, PROCEDURE_SCHEM, PROCEDURE_NAME, SPECIFIC_NAME LIMIT 0");
        procedures.Rows.ShouldBeEmpty();
        procedures.Columns.ShouldBe(["PROCEDURE_CAT", "PROCEDURE_SCHEM", "PROCEDURE_NAME", "_col3", "_col4", "_col5", "REMARKS", "PROCEDURE_TYPE", "SPECIFIC_NAME"]);
        Types(procedures)[7].ShouldBe("bigint");

        var keys = await RunAsync(
            "SELECT  CAST(NULL AS varchar) TABLE_CAT,  CAST(NULL AS varchar) TABLE_SCHEM,  CAST(NULL AS varchar) TABLE_NAME,  CAST(NULL AS varchar) COLUMN_NAME,  CAST(NULL AS smallint) KEY_SEQ,  CAST(NULL AS varchar) PK_NAME WHERE false");
        keys.Rows.ShouldBeEmpty();
        Types(keys).ShouldBe(["varchar", "varchar", "varchar", "varchar", "smallint", "varchar"]);

        var types = await RunAsync(
            "SELECT TYPE_NAME, DATA_TYPE, PRECISION, LITERAL_PREFIX, LITERAL_SUFFIX,\nCREATE_PARAMS, NULLABLE, CASE_SENSITIVE, SEARCHABLE, UNSIGNED_ATTRIBUTE,\nFIXED_PREC_SCALE, AUTO_INCREMENT, LOCAL_TYPE_NAME, MINIMUM_SCALE, MAXIMUM_SCALE,\nSQL_DATA_TYPE, SQL_DATETIME_SUB, NUM_PREC_RADIX\nFROM system.jdbc.types\nORDER BY DATA_TYPE");
        Column(types, "TYPE_NAME").ShouldContain("varchar");
    }

    [Fact]
    public async Task Cli_ShowAndDescribe()
    {
        Column(await RunAsync("SHOW CATALOGS"), "Catalog").ShouldBe(["hr", "sales", "system"]);
        Column(await RunAsync("SHOW SCHEMAS"), "Schema").ShouldBe(["dbo", "information_schema"]);
        Column(await RunAsync("SHOW SCHEMAS FROM system"), "Schema").ShouldBe(["information_schema", "jdbc", "metadata"]);
        Column(await RunAsync("SHOW TABLES"), "Table").ShouldBe(["invoices", "orders"]);
        Column(await RunAsync("SHOW TABLES FROM hr.dbo"), "Table").ShouldBe(["salaries"]);
        Column(await RunAsync("SHOW TABLES LIKE 'o\\_%' ESCAPE '\\'"), "Table").ShouldBeEmpty();
        Column(await RunAsync("SELECT table_name FROM information_schema.tables WHERE table_schema = 'dbo'"), "table_name").ShouldBe(["invoices", "orders"]);

        foreach (var sql in new[] { "SHOW COLUMNS FROM orders", "DESCRIBE sales.dbo.orders", "DESC dbo.\"orders\"", "SHOW COLUMNS IN sales.dbo.orders" })
        {
            var described = await RunAsync(sql);
            described.Columns.ShouldBe(["Column", "Type", "Extra", "Comment"]);
            Column(described, "Column").ShouldBe(["id", "amount", "Placed At"]);
            Column(described, "Type").ShouldBe(["bigint", "decimal(18,2)", "timestamp(3)"]);
        }

        Column(await RunAsync("SHOW COLUMNS FROM orders LIKE 'a%'"), "Column").ShouldBe(["amount"]);
        Column(await RunAsync("SHOW CREATE TABLE orders"), "Create Table")
            .ShouldBe(["CREATE TABLE sales.dbo.orders (\n   id bigint,\n   amount decimal(18,2),\n   \"Placed At\" timestamp(3)\n)"]);
        var session = await RunAsync("SHOW SESSION");
        session.Columns.ShouldBe(["Name", "Value", "Default", "Type", "Description"]);
        session.Rows.ShouldBeEmpty();
    }

    [Fact]
    public async Task StatementsWithoutATable()
    {
        (await RunAsync("SELECT 1")).Rows.Single()["_col0"].ShouldBe(1);
        Types(await RunAsync("SELECT 1")).ShouldBe(["integer"]);
        (await RunAsync("SELECT version()")).Rows.Single()["_col0"].ShouldBe(TrinoSession.GatewayVersion);
        var names = await RunAsync("SELECT current_user, current_catalog AS c, current_schema");
        names.Rows.Single().Values.ShouldBe(["Ada", "sales", "dbo"]);
        (await RunAsync("SELECT ? AS a, ? AS b", null, "x", 5)).Rows.Single().Values.ShouldBe(["x", 5L]);
    }

    [Fact]
    public async Task Select_SupportsSimpleFiltersOrderAndLimit()
    {
        const string prefix = "SELECT t.table_name AS n FROM information_schema.tables t WHERE ";
        Column(await RunAsync(prefix + "t.table_name IN ('orders', 'x') OR table_name LIKE 'inv%' ORDER BY 1 DESC"), "n").ShouldBe(["orders", "invoices"]);
        Column(await RunAsync(prefix + "NOT (table_name <> 'orders') AND table_type IS NOT NULL ORDER BY n LIMIT 5"), "n").ShouldBe(["orders"]);
        Column(await RunAsync(prefix + "1 = 1 ORDER BY table_name LIMIT 1"), "n").ShouldBe(["invoices"]);
        (await RunAsync(prefix + "table_name NOT IN ('x', NULL)")).Rows.ShouldBeEmpty();
        (await RunAsync(prefix + "table_name NOT IN ('x', CAST(NULL AS varchar))")).Rows.ShouldBeEmpty();
        Column(await RunAsync("SELECT column_name FROM information_schema.columns WHERE table_name = 'orders' AND ordinal_position >= 2 AND comment IS NULL"), "column_name").ShouldBe(["amount", "Placed At"]);
        Column(await RunAsync("SELECT column_name FROM information_schema.columns WHERE table_name = 'orders' AND ordinal_position IN (2, 3, 9999999999)"), "column_name").ShouldBe(["amount", "Placed At"]);
        Column(await RunAsync("SELECT column_name FROM information_schema.columns WHERE table_name = 'orders' AND ordinal_position NOT IN (1, 3)"), "column_name").ShouldBe(["amount"]);
        Column(await RunAsync("SELECT table_name FROM hr.information_schema.tables"), "table_name").ShouldBe(["salaries"]);
    }

    /// <summary>No tested client sends these; an expression that builds text or nests is refused, so a small statement never costs much memory or time.</summary>
    [Theory]
    [InlineData("replace(table_name, 'a', 'aaaaaaaaaa')")]
    [InlineData("concat(table_name, table_name)")]
    [InlineData("table_name || table_name")]
    [InlineData("lpad(table_name, 1000000000, 'x')")]
    [InlineData("repeat(table_name, 1000000000)")]
    [InlineData("format('%1000000000s', table_name)")]
    [InlineData("length(table_name)")]
    [InlineData("upper(upper(table_name))")]
    [InlineData("upper('a')")]
    [InlineData("coalesce(table_name, 'a')")]
    [InlineData("nullif(table_name, 'a')")]
    [InlineData("CASE WHEN true THEN table_name END")]
    [InlineData("CAST(table_name AS varchar)")]
    [InlineData("DISTINCT table_name")]
    [Trait("Category", "Security")]
    public async Task OtherExpressions_AreRefused(string expression)
    {
        (await Should.ThrowAsync<NotSupportedException>(() => RunAsync($"SELECT {expression} FROM information_schema.tables"))).Message.ShouldBe(TrinoJdbcMetadataShapes.NotSupportedMessage);
        if (!expression.StartsWith("DISTINCT", StringComparison.Ordinal))
        {
            await Should.ThrowAsync<NotSupportedException>(() => RunAsync($"SELECT table_name FROM information_schema.tables WHERE {expression} = 'a'"));
            await Should.ThrowAsync<NotSupportedException>(() => RunAsync($"SELECT table_name FROM information_schema.tables ORDER BY {expression}"));
        }
    }

    [Theory]
    [InlineData("SELECT replace(replace('a', 'a', 'aaaaaaaaaa'), 'a', 'aaaaaaaaaa')")]
    [InlineData("SELECT length('a' || 'b')")]
    [Trait("Category", "Security")]
    public async Task ExpressionsWithoutATable_AreNotEvaluatedHere(string sql) =>
        (await TrinoMetadataQueryHandler.TryExecuteAsync(
            sql, Wp0.User("S-1-5-21-USER"), Wp0.Tables(Orders), Wp0.Consents(), Wp0.Options(), null, TrinoMetadataVisibilityFakes.AllowAll(Orders))).ShouldBeNull();

    [Fact]
    public async Task ColumnQualifier_MustNameTheRelation() =>
        await Should.ThrowAsync<NotSupportedException>(() => RunAsync("SELECT other.table_name FROM information_schema.tables"));

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenAndMissingTables_GiveTheSameError()
    {
        var hidden = Wp0.Table("sales", "hidden", columns: ["secret"]);
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(Orders);
        async Task<string> ErrorOf(string sql) => (await Should.ThrowAsync<TrinoStatementException>(() => TrinoMetadataQueryHandler.TryExecuteAsync(
            sql, Wp0.User("S-1-5-21-USER"), Wp0.Tables(Orders, hidden), Wp0.Consents(Wp0.Allow(Orders.Identifier, "S-1-5-21-USER", "id")), Wp0.Options(), null, visibility,
            session: new TrinoSession("sales", "dbo")))).Message;

        foreach (var statement in new[] { "DESCRIBE {0}", "SHOW COLUMNS FROM {0}", "SHOW CREATE TABLE {0}" })
        {
            (await ErrorOf(string.Format(null, statement, "hidden"))).ShouldBe((await ErrorOf(string.Format(null, statement, "absent"))).Replace("absent", "hidden", StringComparison.Ordinal));
        }

        (await ErrorOf("USE hidden_schema")).ShouldBe("Schema 'sales.hidden_schema' does not exist or is not accessible.");
        (await ErrorOf("USE hr.dbo")).ShouldBe("Schema 'hr.dbo' does not exist or is not accessible.");
    }

    [Theory]
    [InlineData("(", ")")]
    [InlineData("NOT (", ")")]
    [InlineData("upper(", ")")]
    [Trait("Category", "Security")]
    public async Task DeeplyNestedFilter_IsRefused_BeforeAnyRead(string open, string close)
    {
        foreach (var depth in new[] { 33, 2_000 })
        {
            var inner = open == "upper(" ? "table_name" : "table_name = 'a'";
            var filter = string.Concat(Enumerable.Repeat(open, depth)) + inner + string.Concat(Enumerable.Repeat(close, depth)) + (open == "upper(" ? " = 'A'" : string.Empty);

            await Should.ThrowAsync<NotSupportedException>(() => RunAsync("SELECT table_name FROM information_schema.tables WHERE " + filter));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Evaluation_StopsWhenItIsCancelled()
    {
        var query = TrinoMetadataSelect.All(TrinoJdbcMetadataShapes.Tables);

        Should.Throw<OperationCanceledException>(() => query.Apply(Enumerable.Repeat(new object?[5], 10), null, new System.Threading.CancellationToken(canceled: true)));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task LongFlatFilter_IsAnswered_AndATooLongStatementIsRefused()
    {
        string Filter(int terms) => "SELECT table_name FROM information_schema.tables WHERE " + string.Join(" OR ", Enumerable.Range(0, terms).Select(i => $"table_name = 't{i}'")) + " OR table_name = 'orders'";

        Column(await RunAsync(Filter(900)), "table_name").ShouldBe(["orders"]);
        await Should.ThrowAsync<NotSupportedException>(() => RunAsync(Filter(1_100))); // the engine takes 1,000 terms in one chain
        (await Should.ThrowAsync<WebSqlStatementShapeException>(() => RunAsync(Filter(3_000)))).Hint.ShouldContain("at most 65536 characters");
    }

    [Fact]
    [Trait("Category", "Security")]
    public void Rows_AreChargedWhileTheyAreCollected()
    {
        IEnumerable<object?[]> Endless(Action<int> read)
        {
            for (var i = 0; ; i++)
            {
                read(i);
                yield return ["c", "s", i + new string('x', 50_000), "BASE TABLE", null];
            }
        }

        var query = TrinoMetadataSelect.All(TrinoJdbcMetadataShapes.Tables);
        var rows = 0;
        var refusal = Record.Exception(() => query.Apply(Endless(i => rows = i < 1_000_000 ? i : throw new InvalidOperationException("read too much")), null));

        refusal.ShouldBeOfType<TrinoSqlEngine.Ast.Capabilities.SqlLimitExceededException>();
        rows.ShouldBeLessThan(1_000_000);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task CatalogReads_ShareTheTimeLimitOfTheStatement()
    {
        var discovery = Substitute.For<Autheris.Application.Catalog.Discovery.IDiscoveryService>();
#pragma warning disable CA2012 // the call only configures the substitute
        discovery.ListAsync(null!, null!, default).ReturnsForAnyArgs(call => Endless(call.Arg<System.Threading.CancellationToken>()));
#pragma warning restore CA2012
        var visibility = TrinoMetadataVisibilityFakes.AllowAll(Orders) with { Discovery = discovery };
        var options = new Autheris.Domain.Options.GatewayOptions { WebSql = new Autheris.Domain.Options.WebSqlOptions { ExecutionTimeoutSeconds = 1 } };

        var refusal = await Should.ThrowAsync<TimeoutException>(() => TrinoMetadataQueryHandler.TryExecuteAsync(
            "SELECT table_name FROM information_schema.tables", Wp0.User("S-1-5-21-USER"), Wp0.Tables(Orders), Wp0.Consents(Wp0.Allow(Orders.Identifier, "S-1-5-21-USER", "id")),
            options, null, visibility).WaitAsync(TimeSpan.FromSeconds(20)));
        refusal.Message.ShouldBe("The metadata statement exceeded the execution time limit.");

        static async ValueTask<Autheris.Application.Catalog.Discovery.DiscoveryPage> Endless(System.Threading.CancellationToken ct) =>
            await new TaskCompletionSource<Autheris.Application.Catalog.Discovery.DiscoveryPage>().Task.WaitAsync(ct);
    }
}

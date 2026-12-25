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
    public async Task Select_SupportsDistinctFunctionsAliasesAndRowRanges()
    {
        Column(await RunAsync("SELECT DISTINCT t.table_schema FROM information_schema.tables t"), "table_schema").ShouldBe(["dbo"]);
        Column(await RunAsync("SELECT lower(table_name) AS n FROM information_schema.tables WHERE lower(table_name) IN ('orders', 'x') OR table_name LIKE 'inv%' ORDER BY 1 DESC"), "n")
            .ShouldBe(["orders", "invoices"]);
        Column(await RunAsync("SELECT table_name FROM information_schema.tables ORDER BY table_name OFFSET 1 LIMIT 5"), "table_name").ShouldBe(["orders"]);
        Column(await RunAsync("SELECT CASE WHEN table_name = 'orders' THEN 'o' ELSE coalesce(NULL, table_name) END AS c FROM information_schema.tables ORDER BY table_name"), "c").ShouldBe(["invoices", "o"]);
        Column(await RunAsync("SELECT column_name FROM information_schema.columns WHERE table_name = 'orders' AND ordinal_position BETWEEN 2 AND 3 AND comment IS NULL"), "column_name").ShouldBe(["amount", "Placed At"]);
        Column(await RunAsync("SELECT table_catalog || '.' || table_name AS n FROM hr.information_schema.tables"), "n").ShouldBe(["hr.salaries"]);
    }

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
        foreach (var depth in new[] { TrinoMetadataSelect.MaxDepth + 10, 2_000 })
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

        Column(await RunAsync(Filter(500)), "table_name").ShouldBe(["orders"]);
        await Should.ThrowAsync<NotSupportedException>(() => RunAsync(Filter(900)));
    }
}

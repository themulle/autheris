namespace Autheris.Application.Mcp.Services;

using System.Globalization;
using System.Text;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Errors;
using Autheris.Application.Sql.Paging;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;

/// <summary>The WebSQL section of the agent query guide. Rendered only while WebSQL is enabled.</summary>
public static partial class McpQueryGuideBuilder
{
    /// <summary>The sentence that states the single supported form of a row limit and its Trino clause order; tests pin it verbatim.</summary>
    internal const string LimitLiteralSentence =
        "`OFFSET`, `LIMIT` and `FETCH` take integer literals only (in Trino order: `OFFSET n` before `LIMIT m` or `FETCH`; `LIMIT m OFFSET n` is a syntax error); a parameter in their place is not supported. Use `page.size` to choose the rows per call.";

    private static void AppendSql(StringBuilder sb, IReadPathSwitches? switches, WebSqlOptions? webSql)
    {
        if (webSql is not { Enabled: true } || (switches is McpEffectiveToolSet && !Tool(switches, McpDatasetTools.QuerySql)))
        {
            return;
        }

        sb.AppendLine("## SQL Queries (WebSQL)");
        sb.AppendLine();
        sb.AppendLine("Governed SQL runs under the caller's row filters, column masks and consent.");
        sb.AppendLine();

        AppendSqlEntryPoints(sb, switches);
        AppendSqlDialect(sb, webSql, switches?.ProceduresEnabled == true);
        AppendSqlLanguageRules(sb);
        AppendSqlParameters(sb, webSql);
        AppendSqlRecursion(sb, webSql);
        AppendSqlPaging(sb, webSql);
        AppendSqlView(sb, Tool(switches, McpDatasetTools.QuerySql));
        AppendSqlRefusals(sb);
        AppendSqlTimeStamps(sb);
        AppendSqlLimitsAndResponse(sb, webSql);
        AppendSqlErrors(sb);
        AppendSqlExample(sb);
    }

    private static void AppendSqlEntryPoints(StringBuilder sb, IReadPathSwitches? switches)
    {
        sb.AppendLine("### Entry Points");
        sb.AppendLine("- **HTTP:** `POST /api/v1/sql` with a JSON body `{ \"sql\", \"parameters\", \"dataSource\", \"view\", \"page\", \"next\", \"resultCache\" }` (`resultCache` accepts `{ \"maxAgeSeconds\"?: <int >= 0>, \"store\"?: <bool> }`, `\"default\"`, or deprecated `\"bypass\"` alias for `{ \"maxAgeSeconds\": 0 }`), or the statement alone as `text/plain` or `application/sql`. The OpenAPI document is `GET /api/v1/sql/openapi.json`.");
        if (Tool(switches, McpDatasetTools.QuerySql))
        {
            sb.AppendLine($"- **MCP Tool:** `{McpDatasetTools.QuerySql}` takes the same fields as the HTTP body (`sql`, `parameters`, `dataSource`, `page.size`, `next`; no `resultCache`), also `maskedAggregates`, and returns the same body. While a `next` is returned, call it again with that `next` and the same statement and parameters.");
        }

        if (Tool(switches, McpDatasetTools.AnalyzeQuery))
        {
            sb.AppendLine($"- **Static Check (`{McpDatasetTools.AnalyzeQuery}`):** Validates a read-only SQL statement without executing it (`sql`, optional `dataSource`, optional allowlisted `targetScope`), returning the execution verdict, the output columns you get masked (`maskedColumns`), cost estimate, and index hints (no data values).");
        }

        if (Tool(switches, McpDatasetTools.SearchCatalog))
        {
            sb.AppendLine($"- **Table Names:** `{McpDatasetTools.SearchCatalog}` returns each table's `sqlName` (`<catalog>.<schema>.<table>`).");
        }

        sb.AppendLine();
    }

    private static void AppendSqlDialect(StringBuilder sb, WebSqlOptions webSql, bool proceduresEnabled)
    {
        sb.AppendLine("### Dialect & Names");
        sb.Append("- Trino grammar, one statement per request. Only `SELECT` is accepted.");
        if (webSql.AllowDml)
        {
            sb.Append(" `INSERT`, `UPDATE` and `DELETE` are enabled on this instance and are governed like reads.");
        }

        sb.AppendLine();
        if (proceduresEnabled)
        {
            sb.AppendLine("- **Governed stored procedures (`CALL`):** invoke declared procedures with `CALL <procedure_name>(@p1, ...)`, named arguments `CALL <procedure_name>(param => @p1, ...)`, or `CALL <procedure_name>()`. Every argument must be a bound `@name` parameter (inline literals and raw `EXEC` are refused); execution delegates to the governed procedure pipeline with full consent, masking, row-scope and audit enforcement.");
        }
        sb.AppendLine("- Use `LIMIT n`, not `TOP n`, and write `OFFSET n` before `LIMIT m` or `FETCH` (for example `OFFSET 10 LIMIT 50` or `OFFSET 10 ROWS FETCH NEXT 50 ROWS ONLY`; `LIMIT m OFFSET n` fails with 400 `SQL_SYNTAX_ERROR`). Name tables `<dataSource>.<schema>.<table>`, or `<schema>.<table>` in the request's `dataSource` (or the gateway's default data source). Physical database- or server-qualified names are refused (`INVALID_IDENTIFIER_QUALIFICATION`).");
        sb.AppendLine("- **Latest row per key:** use `LEFT JOIN LATERAL (SELECT ... FROM <table2> WHERE <table2>.<key> = <table1>.<key> ORDER BY <ts> DESC LIMIT 1) AS latest ON true` (or `CROSS JOIN LATERAL` to drop keys with no match). On SQL Server sources this compiles to `OUTER APPLY` / `CROSS APPLY` with `TOP (n)`; `ON` on `LEFT`/`INNER JOIN LATERAL` must be `ON true`." + SqlDialectGuidance.LateralNote);
        sb.AppendLine();
    }

    /// <summary>Language rules agents otherwise learn by trial and error; each is pinned by a test against the parser or the rewriter.</summary>
    private static void AppendSqlLanguageRules(StringBuilder sb)
    {
        sb.AppendLine("### Language Rules");
        sb.AppendLine("- **Every statement names a table.** A statement without a table (`SELECT <expression>` without `FROM`) is refused (403 `" + GovernedSqlErrorCodes.PolicyViolation + "`, with a `hint`), so a function cannot be probed on its own and such a refusal says nothing about any data source. Probe on a table of the source (`SELECT <expression> FROM <source>.<schema>.<table> LIMIT 1`) or ask `SHOW FUNCTIONS FROM <source>`.");
        sb.AppendLine("- **Fixed instants:** `TIMESTAMP '2026-10-01 00:00:00'` (also with `T`), `DATE '2026-10-01'` and `TIME '08:30:00'` (not on Oracle and Databricks sources), written in ISO form without a zone. A zone or offset inside the literal (`TIMESTAMP '2026-10-01 00:00:00 UTC'`) is refused (422 `" + GovernedSqlErrorCodes.ConstructNotSupported + "`); use `convert_timezone` instead." + SqlDialectGuidance.TimeZoneNote);
        sb.AppendLine("- **Relative instants:** `CURRENT_TIMESTAMP - INTERVAL '30' DAY`, `current_date - INTERVAL '1' MONTH`. An interval has one field and a non-negative integer (`INTERVAL '-30' DAY` is refused; subtract instead).");
        sb.AppendLine("- **Date parts:** `EXTRACT(field FROM x)` works on every source with the fields `YEAR`, `QUARTER`, `MONTH`, `WEEK` (ISO week), `DAY`, `DAY_OF_WEEK` (ISO: Monday = 1 ... Sunday = 7), `DAY_OF_YEAR`, `HOUR`, `MINUTE`, `SECOND` (Oracle: no `DAY_OF_WEEK`; SQL Server and Oracle: no `YEAR_OF_WEEK`). `date_trunc('month', x)`, `date_add('day', n, x)` and `year(x)` ... `second(x)` are translated for every source. Remainders: `mod(a, b)` or `a % b`.");
        sb.AppendLine("- **No `FORMAT`:** `format`, `date_format` and `to_char` are not general functions (refused with 403 `" + GovernedSqlErrorCodes.FunctionNotPermitted + "` where the source has no such function). Build labels from `EXTRACT(...)`, `date_trunc(...)` or `CAST(x AS varchar)` with `concat(...)`; on SQL Server also `datename(month, x)`.");
        sb.AppendLine("- **Quoted names:** names are case-sensitive and an unquoted name is folded to lower case, so a name with upper-case letters or a name that is a keyword goes in double quotes in every part of `<source>.<schema>.<table>` and in column names (`src.public.\"Orders\"`, `\"CustomerName\"`, `\"where\"`); copy `sqlName` exactly. A wrong case answers 403 `" + GovernedSqlErrorCodes.PolicyDenied + "` (the same answer as for a table you cannot read) and a keyword as an unquoted name 400 `" + GovernedSqlErrorCodes.SyntaxError + "`, both with the `hint`: " + SqlCompilerErrorMapper.QuotedNamesHint + " Names with umlauts, spaces or other characters also go in double quotes (`\"Menge kg\"`; a double quote inside is doubled). A dot or control character inside a quoted name is refused (400 `" + GovernedSqlErrorCodes.SyntaxError + "`), and any name starting with `" + ReservedIdentifierException.Prefix + "`, quoted or not, is reserved (400 `" + GovernedSqlErrorCodes.ReservedIdentifier + "`).");
        sb.AppendLine("- **LIKE on SQL Server:** the pattern is a string literal, a parameter, or a `||` / `concat(...)` of string literals and parameters (`col LIKE @p`, `col LIKE '%' || @p || '%'`). `%` and `_` are wildcards; `[` and `\\` match themselves (`[a-z]` is literal text, not a character class). `ESCAPE` is allowed only with a string-literal pattern. Any other pattern (a column, a function over a column) is refused (422 `" + GovernedSqlErrorCodes.ConstructNotSupported + "`, `like_pattern_expression`, with a `hint`); use `POSITION(expr IN col) > 0` instead.");
        sb.AppendLine("- **Selectable sort:** `" + SelectableSortPattern + "`: one `CASE` per sort column (columns of different types in one `CASE` do not mix), ending with a unique column. A masked column in any branch is refused (403 `" + GovernedSqlErrorCodes.FilterOnMaskedColumn + "`).");
        sb.AppendLine("- **Tables with a row policy:** " + SqlDialectGuidance.RowPolicyRule);
        sb.AppendLine();
    }

    private static void AppendSqlParameters(StringBuilder sb, WebSqlOptions webSql)
    {
        sb.AppendLine("### Parameters");
        sb.AppendLine("- Write `@name` in the statement and pass the value in `parameters` under `name` or `@name`. Names ignore case; two spellings of one name are refused (400 `BAD_REQUEST`). Inside a string literal or a quoted identifier, `@name` is text.");
        sb.AppendLine("- Values are string, number, boolean or null; an object is refused (400). Every `@name` in the statement needs a value.");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- **Lists:** a JSON array is a list parameter. It is allowed only as the single item of `IN (@ids)` or `NOT IN (@ids)` (`SQL_LIST_PARAM_POSITION`). All elements have one type: string, number or boolean (`SQL_LIST_PARAM_TYPE`). No element is null (`SQL_LIST_PARAM_NULL`). At most {webSql.MaxListParameterValues} distinct values (fewer on some data sources) and {webSql.MaxListParameters} lists per request (`SQL_LIST_PARAM_TOO_LARGE`).");
        sb.AppendLine("- **Reserved names:** parameter names starting with `__` or with another gateway-internal prefix are reserved and refused (403 `SQL_POLICY_VIOLATION`).");
        sb.Append("- ").Append(LimitLiteralSentence).Append(" A parameter there answers 400 `" + GovernedSqlErrorCodes.SyntaxError + "` with the `hint`: ")
            .AppendLine(SqlCompilerErrorMapper.ParameterInRowCountHint);
        sb.AppendLine();
    }

    /// <summary>Recursive CTEs: whether this instance enables them, the form the compiler accepts, and the derived-table form of a limited anchor.</summary>
    private static void AppendSqlRecursion(StringBuilder sb, WebSqlOptions webSql)
    {
        sb.AppendLine("### Recursion (`WITH RECURSIVE`)");
        if (!webSql.AllowRecursiveCte)
        {
            sb.AppendLine("- `WITH RECURSIVE` is disabled on this instance (an operator setting): a recursive statement answers 422 `" + GovernedSqlErrorCodes.ConstructNotSupported + "` whatever its form.");
            sb.AppendLine();
            return;
        }

        sb.AppendLine("- `WITH RECURSIVE` is enabled on this instance for `SELECT` statements: `WITH RECURSIVE r (col, ...) AS (<anchor> UNION ALL <recursive member that reads r>) SELECT ... FROM r`. A CTE that reads itself without the keyword `RECURSIVE` answers 422 `" + GovernedSqlErrorCodes.ConstructNotSupported + "`.");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- On SQL Server sources the gateway sets the recursion depth ({webSql.MaxRecursionDepth} levels) and a statement beyond it answers 422 `{GovernedSqlErrorCodes.LimitExceeded}`; on Oracle sources a cycle answers the same. On PostgreSQL and Databricks sources the gateway sets no depth, so carry a level column and stop at a fixed level in the recursive member. `OPTION (MAXRECURSION n)` in the statement is a syntax error.");
        sb.AppendLine("- An anchor with its own `ORDER BY ... LIMIT` is a derived table: `SELECT x.* FROM (SELECT ... ORDER BY ... LIMIT 1) AS x`. The parenthesized form `(SELECT ... LIMIT 1) UNION ALL ...` answers 422 `" + GovernedSqlErrorCodes.ConstructNotSupported + "` with that `hint`.");
        sb.AppendLine("- SQL Server refuses in the recursive member a subquery in `SELECT` or `WHERE`, `TOP`/`LIMIT`, aggregates, `GROUP BY`, `DISTINCT` and outer joins. To take one row per step, rank in a derived table: `SELECT n.k FROM (SELECT t.k, ROW_NUMBER() OVER (ORDER BY t.k) AS rn FROM <table> AS t JOIN r AS p ON t.k > p.k) AS n WHERE n.rn = 1`.");
        sb.AppendLine();
    }

    private static void AppendSqlPaging(StringBuilder sb, WebSqlOptions webSql)
    {
        sb.AppendLine("### Paging (`page`, `next`)");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- Request a page with `\"page\": {{ \"size\": n }}` (1 to {WebSqlPagingLimits.MaxPageSize(webSql)}). On `POST /api/v1/sql` with `view`, `\"page\": {{ \"size\": n, \"offset\": k }}` (0 to {webSql.Paging.MaxOffset}, requires `view.orderBy` when `k > 0`, cannot be combined with `next`) starts directly at offset `k`. The answer carries `page` (`number`, `offset`, `size`) and, while more rows exist, `next`.");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- For the following page send the same `sql`, `parameters` and `dataSource` with `\"next\": \"<token>\"`. `page` may be left out; if sent, its `size` must match. The token is signed and bound to the statement, the parameter values, the caller, the data source and the transport, and it expires after {webSql.Paging.TokenLifetimeMinutes} minutes. Otherwise: 400 `SQL_PAGING_TOKEN_INVALID`.");
        sb.AppendLine("- A paged statement needs a top-level `ORDER BY` and no `LIMIT` or `OFFSET` of its own. End the `ORDER BY` with a unique column (for example the primary key); the gateway adds no ordering.");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- `pagingUnavailable` says why there is no `next`: `order_by_required`, `statement_has_limit` or `federated` (the rows come back unpaged under the normal row limit); `offset_limit` (the next offset would exceed {webSql.Paging.MaxOffset} and the statement does not qualify for key continuation); `caller_not_bindable` (the caller has no stable identity).");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Beyond {webSql.Paging.MaxOffset} rows:** `next` continues by key (no offset limit) when the statement reads a single table with no `JOIN`, `WITH`, `GROUP BY`, `HAVING`, `DISTINCT`, window function or own `LIMIT`/`OFFSET`, and its `ORDER BY` has plain columns (or `CASE @sort WHEN ... THEN <column> END` items) that end with the full key: the primary key, else a unique index without NULLs (at most {KeysetLimits.MaxKeyColumns} items; on Oracle not a text key). Every `ORDER BY` column is in the `SELECT`, unmasked and not renamed by an alias."));
        sb.AppendLine("- Paging is refused together with `wait_timeout` and for statements other than `SELECT` (400 `SQL_PAGING_UNSUPPORTED`).");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- **Agent tokens:** the answer is inspected before it is returned, at most {SemanticPromptGuardrail.MaxInspectedChars} characters of text values per answer. A page above that is cut after the last whole row that fits: `rowCount` is the rows delivered, `truncated` is `true`, and `next` continues with the first row not delivered. Keep `page.size` unchanged.");
        sb.AppendLine();
    }

    private static void AppendSqlView(StringBuilder sb, bool queryToolEnabled)
    {
        sb.AppendLine("### Structured View (`view`, for data grids)");
        AppendSqlViewRules(sb, queryToolEnabled);
        sb.AppendLine();
    }

    private static void AppendSqlRefusals(StringBuilder sb)
    {
        sb.AppendLine("### What Is Refused");
        sb.AppendLine("- **Masked columns** come back masked (`columns[].masked: true`). They cannot be used in `WHERE`, `JOIN ... ON` or `ORDER BY` (403 `FILTER_ON_MASKED_COLUMN`), nor grouped or aggregated (403 `AGGREGATION_ON_MASKED_COLUMN`).");
        AppendMaskedAggregatesOption(sb);
        AppendSqlFunctionRule(sb);
        sb.AppendLine("- **Comments:** single-line `--` and non-nested `/* */` comments are accepted on WebSQL and stripped before execution (never sent to the data source; optimizer hints are not passed on). Nested block comments — and any comment on surfaces where comments are disallowed — are refused (400 `SQL_COMMENT_NOT_PERMITTED`).");
        sb.AppendLine();
    }

    private static void AppendMaskedAggregatesOption(StringBuilder sb)
    {
        sb.AppendLine("- **Shape without values (`maskedAggregates`):** `\"maskedAggregates\": \"null\"` (the string, not JSON `null`) returns a select item that aggregates a masked column as a typed `NULL` with `masked: true` instead of refusing the statement: the same columns, types, groups and row count as for a caller who sees the column. The whole item is `NULL`, also `COALESCE(SUM(x), 0)`. Use it to check the shape of a report that later runs under a scope with clear columns.");
        sb.AppendLine("- **Still refused with the option:** a masked column in `WHERE`, `JOIN`, `GROUP BY`, `HAVING`, `ORDER BY`, `FILTER` or `OVER (...)`, also through an alias, a CTE or a subquery. A `hint` asks for `CAST(... AS type)` when the type of an item cannot be derived. In a join, qualify every column and give every item its own alias: a clear column that shares its name with a masked column of another table is returned as `NULL` too. An error inside a replaced item (for example a missing `GROUP BY` column) shows only for a caller who sees the column. Send the option again with `next`; it works for `SELECT` on one SQL source, not with `CALL`, `materialize`, Parquet, cross-source or semantic statements.");
    }

    private static void AppendSqlTimeStamps(StringBuilder sb)
    {
        sb.AppendLine("### Time Stamps & Time Zones");
        AppendSqlTimeStampAndZoneRules(sb, includeFormatDetails: false);
        sb.AppendLine();
    }

    private static void AppendSqlLimitsAndResponse(StringBuilder sb, WebSqlOptions webSql)
    {
        sb.AppendLine("### Limits & Response");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- Statements up to {webSql.MaxQueryLength} characters; request bodies up to 2 MB. Execution stops after {webSql.ExecutionTimeoutSeconds} s (504 `SQL_TIMEOUT`).");
        sb.AppendLine(CultureInfo.InvariantCulture,
            $"- Without `LIMIT` at most {webSql.DefaultMaxRows} rows; a `LIMIT` above {webSql.MaxAllowedRows} is capped. `truncated: true` (and the header `X-Autheris-Truncated: true`) means that more rows existed.");
        sb.AppendLine("- Response: `columns` (`name`, `type` as a Trino type name such as `integer`, `varchar`, `decimal(12,2)` or `timestamp(3) with time zone`, `nullable`, `masked`), `rows` (objects by column name; arrays in column order with `?format=arrays`), `rowCount`, `truncated`, and when present `page`, `next`, `pagingUnavailable`, `resultCache` (`status`, `ageSeconds`, `reason` including `max_age` and `store_disabled`) and `indexHints`. `indexHints` lists tables read without a usable index and the columns an index would help with: `reason: NO_USABLE_INDEX` when the declared indexes do not fit, `INDEXES_UNKNOWN` when the catalog declares no index beyond the key (the source may still have one; do not rewrite a statement for that alone).");
        sb.AppendLine();
    }

    private static void AppendSqlErrors(StringBuilder sb)
    {
        sb.AppendLine("### Errors");
        sb.AppendLine("- Errors are `application/problem+json`: `type` (`urn:autheris:error:<CODE>`), `title`, `status`, `detail`, `code`, `traceId`, `correlationId`, `instance`; some also carry the optional members `line`, `column`, `limit`, `hint`, `function`, `reason`, `construct`, `columnName` or `retryAfterSeconds`. Branch on `code`, never on `detail`.");
        sb.AppendLine("- Common codes: 400 `SQL_SYNTAX_ERROR`, `SQL_COMMENT_NOT_PERMITTED`, `UNKNOWN_COLUMN` (with `columnName` when all referenced tables are visible to the caller; hidden or denied columns return 403 `SQL_POLICY_DENIED`), `SQL_PARAMETER_MISSING`, `SQL_LIST_PARAM_*`, `SQL_PAGING_TOKEN_INVALID`; 403 `SQL_POLICY_DENIED`, `SQL_POLICY_VIOLATION`, `SQL_FUNCTION_NOT_PERMITTED` (with `function`, and `reason: federated` when the function is permitted only on a single source), `FILTER_ON_MASKED_COLUMN`, `AGGREGATION_ON_MASKED_COLUMN`; 422 `SQL_CONSTRUCT_NOT_SUPPORTED` (with `construct`), `SQL_LIMIT_EXCEEDED`, `SQL_DATA_ERROR`; 429 `RATE_LIMIT_EXCEEDED` (with `Retry-After`); 504 `SQL_TIMEOUT`.");
        sb.AppendLine();
    }

    private static void AppendSqlExample(StringBuilder sb)
    {
        sb.AppendLine("### Example: A Stored Statement Run With Values (HTTP)");
        sb.AppendLine("The statement text stays fixed; only `parameters` change between runs (demo data set):");
        sb.AppendLine();
        sb.AppendLine("```json");
        sb.AppendLine(WebSqlGuideExample.RequestJson);
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("For the next page send the same body with `\"next\": \"<value of next>\"` instead of `page`.");
    }
}

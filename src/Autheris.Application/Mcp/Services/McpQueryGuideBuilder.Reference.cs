namespace Autheris.Application.Mcp.Services;

using System;
using System.Globalization;
using System.Text;
using Autheris.Application.Analytics;
using Autheris.Application.Common;
using Autheris.Application.Sql;
using Autheris.Application.Sql.Materialization;
using Autheris.Application.Sql.View;
using Autheris.Domain.Options;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Emit;
using TrinoSqlEngine.Ast.Visitors;

public static partial class McpQueryGuideBuilder
{
    internal const string OptionalFilterPattern = "(@p IS NULL OR col = @p)";
    internal const string SelectableSortPattern = "ORDER BY CASE @sort WHEN 'name' THEN name END, CASE @sort WHEN 'created' THEN created END, id";

    /// <summary>
    /// Builds the standalone, token-independent and instance-independent WebSQL language reference.
    /// Contains WebSQL rules, value formats, paging, view, timezone, and error codes only.
    /// </summary>
    public static string BuildWebSqlReference(string? version = null)
    {
        var sb = new StringBuilder(8192);
        AppendReferenceHeader(sb, "# Autheris WebSQL Reference", version);
        sb.AppendLine("This reference describes Autheris WebSQL (governed ANSI/Trino-style SQL). Every statement runs under the caller's row filters, column masks, and consent.");
        sb.AppendLine();

        AppendWebSqlEntryAndLimits(sb);
        AppendWebSqlNamesAndLiterals(sb);
        AppendWebSqlResponseAndValueForms(sb);
        AppendWebSqlParametersAndLists(sb);
        AppendWebSqlClauseOrderAndPaging(sb);
        AppendWebSqlSelectableSort(sb);
        AppendWebSqlViewSection(sb);
        AppendWebSqlTimeZoneSection(sb);
        AppendWebSqlMasksCommentsAndFunctions(sb);
        AppendWebSqlErrorReference(sb);
        AppendWebSqlExampleSection(sb);

        return NormalizeLf(sb.ToString());
    }

    /// <summary>
    /// Builds the standalone, token-independent and instance-independent GraphQL language reference.
    /// Contains GraphQL rules, value forms, connections, filters, aggregations, metrics, stored queries, and error codes only.
    /// </summary>
    public static string BuildGraphQlReference(string? version = null)
    {
        var sb = new StringBuilder(8192);
        AppendReferenceHeader(sb, "# Autheris GraphQL Reference", version);
        sb.AppendLine("This reference describes the Autheris GraphQL query dialect. Every operation runs under the caller's row filters, column masks, and consent.");
        sb.AppendLine();

        AppendGraphQlEntryAndLimits(sb);
        AppendGraphQlValueFormsAndCoercion(sb);
        AppendGraphQlListsAndConnections(sb);
        AppendGraphQlOrderingSection(sb);
        AppendGraphQlFilterSection(sb);
        AppendGraphQlAggregationSection(sb);
        AppendGraphQlMetricsSection(sb);
        AppendGraphQlStoredQueriesSection(sb);
        AppendGraphQlMasksAndScopesSection(sb);
        AppendGraphQlSubscriptionsSection(sb);
        AppendGraphQlErrorReference(sb);

        return NormalizeLf(sb.ToString());
    }

    private static void AppendReferenceHeader(StringBuilder sb, string title, string? version)
    {
        sb.AppendLine(title);
        if (!string.IsNullOrWhiteSpace(version))
        {
            sb.Append("Version: ").AppendLine(version.Trim());
        }

        sb.AppendLine();
    }

    private static string NormalizeLf(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');

    // ---- WebSQL reference sections ---------------------------------------------------------------------------------------------

    private static void AppendWebSqlEntryAndLimits(StringBuilder sb)
    {
        sb.AppendLine("## 1. Execution Endpoints & Effective Limits");
        sb.AppendLine();
        sb.AppendLine("- **HTTP Execution:** `POST /api/v1/sql` accepts a JSON body `{ \"sql\", \"parameters\", \"dataSource\", \"view\", \"page\", \"next\", \"datasetFacts\", \"resultCache\", \"materialize\" }`, or raw statement text with `Content-Type: text/plain` or `application/sql`. Optional `resultCache` accepts `{ \"maxAgeSeconds\"?: <int >= 0>, \"store\"?: <bool> }` (default `store: true`; `maxAgeSeconds` is clamped to the source TTL and `0` never serves from cache), `\"default\"`, or deprecated `\"bypass\"` (alias for `{ \"maxAgeSeconds\": 0 }`).");
        sb.AppendLine("- **Response Formats & Async:** Query parameters support `?format=objects` (default), `?format=arrays`, `?format=parquet` (or `Accept: application/vnd.apache.parquet`), and `?wait_timeout=<duration>` (async statement polling via `GET /api/v1/sql/statements/{statementId}` and cancellation via `DELETE /api/v1/sql/statements/{statementId}`).");
        sb.AppendLine("- **OpenAPI Contract:** `GET /api/v1/sql/openapi.json` returns the WebSQL OpenAPI schema when enabled.");
        sb.AppendLine("- **Result Materialization:** `POST /api/v1/sql/materializations` (or `\"materialize\": true`) snapshots a governed result handle for follow-up queries against `materialized.\"<handle>\"`; inspect status with `GET /api/v1/sql/materializations/{handle}` (`410 Gone` `MATERIALIZATION_EXPIRED` once expired, evicted, or invalidated by governance changes).");
        sb.AppendLine($"- **MCP Tool:** `{McpDatasetTools.QuerySql}` takes `sql`, `parameters`, `dataSource`, `page` (`{{ \"size\" }}`), `next`, `view`, `maskedAggregates`, and `datasetFacts` (no `resultCache`) and returns the same JSON result body.");
        sb.AppendLine($"- **Catalog Discovery:** Use `{McpDatasetTools.SearchCatalog}` and `{McpDatasetTools.DescribeDataset}` to find each table's `sqlName` (`<dataSource>.<schema>.<table>`).");
        sb.AppendLine($"- **Effective Limits (Token- & Instance-Independent):** Row caps, statement length limits, offset limits, list-parameter caps, query duration timeouts, and concurrency bounds vary by installation, tier, and scope. Inspect your calling token's active bounds via `{McpDatasetTools.DescribeMyAccess}` (called without a target) or `GET /api/v1/me/limits`.");
        sb.AppendLine("- **The Answer Tells You:** Responses report `truncated: true` (and HTTP header `X-Autheris-Truncated: true`) when more rows existed, `staleAsOf` (header `X-Autheris-Stale-As-Of`) with the load time when rows of a data product could not be refreshed, `pagingUnavailable` when no `next` token can be issued, and `Retry-After` / `retryAfterSeconds` on HTTP `429` or `503`.");
        sb.AppendLine();
    }

    private static void AppendWebSqlNamesAndLiterals(StringBuilder sb)
    {
        sb.AppendLine("## 2. Names, Quoting & Literals");
        sb.AppendLine();
        sb.AppendLine($"- **Table Qualification:** Name tables `<dataSource>.<schema>.<table>` or `<schema>.<table>` (resolved in the request's `dataSource` or the installation default). Physical database- or server-qualified names (such as 4-part names or unauthorized 3-part names) are rejected (`{GovernedSqlErrorCodes.InvalidIdentifierQualification}`).");
        sb.AppendLine("- **Statement Classes:** One statement per request (an optional trailing `;` is accepted). Read-only `SELECT` is permitted by default; `INSERT`, `UPDATE`, and `DELETE` require DML to be enabled on the installation and permitted by the token. DDL is rejected.");
        sb.AppendLine("- **Identifiers & Quoting:** Unquoted identifiers allow ASCII letters, digits (not leading), and `_`. Identifiers with non-ASCII characters, spaces, or reserved keywords must use double quotes `\"...\"` (escape a literal double quote as `\"\"`).");
        sb.AppendLine("- **Forbidden Identifier Characters:** Dots (`.`) and control characters inside quoted identifiers are rejected (`" + GovernedSqlErrorCodes.SyntaxError + "`).");
        sb.AppendLine($"- **Reserved Prefix:** Any identifier (quoted or unquoted) starting with `{ReservedIdentifierException.Prefix}` (case-insensitive) is reserved and rejected (`{GovernedSqlErrorCodes.ReservedIdentifier}`).");
        sb.AppendLine($"- **String Literals & Hardening:** Use standard single-quoted `'...'` literals with `''` escaping. Disallowed forms include backslash escapes (`\\`) inside strings, `E'...'` and `UESCAPE` constructors, dollar-quoted strings (`$$...$$`), variable substitution sequences (`${{...}}`), time-travel syntax (`FOR TIMESTAMP AS OF` / `FOR VERSION AS OF`), and dialect-differential bracket sequences (`[` / `]` or comment markers inside literals where restricted). Rejected literals raise `{GovernedSqlErrorCodes.LiteralNotPermitted}` or `{GovernedSqlErrorCodes.SyntaxError}`; pass client values via `@name` parameters instead.");
        sb.AppendLine();
    }

    private static void AppendWebSqlResponseAndValueForms(StringBuilder sb)
    {
        sb.AppendLine("## 3. Result Shape & Value Forms");
        sb.AppendLine();
        sb.AppendLine("- **JSON Body:** `columns` (`name`, `type` as a Trino type name, `nullable`, `masked`), `rows` (objects keyed by column name, or arrays in column order with `?format=arrays`), `rowCount`, `truncated`, and when present `staleAsOf`, `totalCount`, `page` (`number`, `offset`, `size`), `next`, `pagingUnavailable`, `resultCache` (`status`: `hit` | `miss` | `store` | `bypass` | `ineligible`, `ageSeconds`, `reason` such as `max_age` or `store_disabled`), `datasetFacts`, and `indexHints`.");
        sb.AppendLine("- **`columns[].type` Trino Types:** Examples include `boolean`, `tinyint`, `smallint`, `integer`, `bigint`, `real`, `double`, `decimal(p,s)`, `varchar`, `date`, `time(3)`, `timestamp(3)`, `timestamp(3) with time zone`, `uuid`, and `varbinary`.");
        sb.AppendLine("- **`timestamp with time zone` / Zoned Values:** Converted to UTC and written in ISO 8601 with a `Z` suffix (`yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'`, omitting trailing zero fractional digits, e.g., `2026-03-01T12:00:00Z`).");
        sb.AppendLine("- **Zone-less `timestamp` (including `convert_timezone` output):** Written as wall-clock time **without `Z`** (`yyyy-MM-dd'T'HH:mm:ss.FFFFFFF`, e.g., `2026-03-01T12:00:00`).");
        sb.AppendLine("- **`date`:** ISO calendar date `yyyy-MM-dd` (e.g., `2026-03-01`).");
        sb.AppendLine("- **`time`:** `HH:mm:ss.FFFFFFF` (e.g., `14:30:05.125`).");
        sb.AppendLine("- **`interval` / Duration:** Invariant constant format `[-][d.]hh:mm:ss[.fffffff]` (e.g., `1.02:03:04`).");
        sb.AppendLine("- **`uuid`:** Canonical lowercase hyphenated 36-character string (`\"D\"` format, e.g., `11111111-2222-3333-4444-555555555555`).");
        sb.AppendLine("- **`varbinary`:** Standard Base64 string.");
        sb.AppendLine("- **Numbers & Non-Finite Floats:** Integers and finite decimals/floats are JSON numbers; non-finite floating-point values are written as strings `\"NaN\"`, `\"Infinity\"`, and `\"-Infinity\"`. `null` values are JSON `null`.");
        sb.AppendLine();
    }

    private static void AppendWebSqlParametersAndLists(StringBuilder sb)
    {
        sb.AppendLine("## 4. Parameters, Optional Filters & Lists");
        sb.AppendLine();
        sb.AppendLine($"- **Named Placeholders:** Write `@name` in the SQL text and supply values in `parameters` keyed by `name` or `@name` (case-insensitive; duplicate spellings differing only in case or leading `@` are refused with 400 `BAD_REQUEST`). Inside string literals or quoted identifiers, `@name` is plain text. Missing parameters fail with `{GovernedSqlErrorCodes.ParameterMissing}`.");
        sb.AppendLine("- **Scalar Types:** Parameter values accept JSON string, number, boolean, or `null` (JSON objects are refused with 400).");
        sb.AppendLine($"- **Temporal Strings:** Under row-policy type conformance, string parameters bound to temporal columns accept `yyyy-MM-dd` (date), `yyyy-MM-ddTHH:mm:ss[.FFFFFFF]` or `yyyy-MM-dd HH:mm:ss[.FFFFFFF]` (zone-less timestamp), or zoned forms ending in `Z` or `+/-HH:mm` (within `-14:00`..`+14:00`, colon required, converted to UTC). Invalid temporal or incompatible values fail with `{GovernedSqlErrorCodes.DataError}`.");
        sb.AppendLine($"- **Optional Filter Pattern:** `{OptionalFilterPattern}` is an optional filter: JSON `null` drops the condition, whereas omitting `@p` from `parameters` fails with `{GovernedSqlErrorCodes.ParameterMissing}`.");
        sb.AppendLine($"- **List Parameters:** A JSON array in `parameters` is a list parameter. It is allowed only as the single item of `IN (@ids)` or `NOT IN (@ids)` (`{GovernedSqlErrorCodes.ListParamPosition}`). All elements must belong to one scalar family—string, number (do not mix approximate floating-point values with exact integers/decimals), or boolean (`{GovernedSqlErrorCodes.ListParamType}`). `null` elements (and empty strings on Oracle) are refused (`{GovernedSqlErrorCodes.ListParamNull}`). Distinct list count and lists-per-request bounds depend on the installation and target data source (`{GovernedSqlErrorCodes.ListParamTooLarge}`; check `{McpDatasetTools.DescribeMyAccess}` or `GET /api/v1/me/limits`).");
        sb.AppendLine($"- **Reserved Parameter Names:** Names starting with `__` or another gateway-internal prefix are refused (`{GovernedSqlErrorCodes.PolicyViolation}`).");
        sb.AppendLine();
    }

    private static void AppendWebSqlClauseOrderAndPaging(StringBuilder sb)
    {
        sb.AppendLine("## 5. Clause Order, Paging & Keyset Rules");
        sb.AppendLine();
        sb.AppendLine("### Clause Order (`OFFSET` before `LIMIT` / `FETCH`)");
        sb.AppendLine("- Trino grammar requires `[ORDER BY ...] [OFFSET n [ROW | ROWS]] [LIMIT m | FETCH {FIRST | NEXT} [m] {ROW | ROWS} {ONLY | WITH TIES}]`.");
        sb.AppendLine($"- **`OFFSET` must precede `LIMIT` or `FETCH`:** e.g. `SELECT id FROM invoices ORDER BY id OFFSET 10 LIMIT 5` or `OFFSET 10 ROWS FETCH NEXT 5 ROWS ONLY` is valid; `LIMIT 5 OFFSET 10` is a syntax error (`{GovernedSqlErrorCodes.SyntaxError}`).");
        sb.AppendLine($"- `TOP n` is not accepted (`{GovernedSqlErrorCodes.SyntaxError}`).");
        sb.AppendLine("- " + LimitLiteralSentence);
        sb.AppendLine();
        sb.AppendLine("### Paging (`page`, `next`) & Keyset Seek Continuation");
        sb.AppendLine("- Request a page with `\"page\": { \"size\": n }` (bounded by the installation/scope page-size limit). The answer includes `page` (`number`, `offset`, `size`), `truncated`, and while more eligible rows exist, `next`.");
        sb.AppendLine($"- For the following page, resend the identical `sql`, `parameters`, and `dataSource` with `\"next\": \"<token>\"` (`page` may be omitted; if sent, `page.size` must match). Tokens are signed, bound to the statement, parameter values, caller, data source, and transport, and expire after the installation's token lifetime (`{GovernedSqlErrorCodes.PagingTokenInvalid}` on mismatch or expiry).");
        sb.AppendLine($"- Paging is refused together with `?wait_timeout`, Parquet output, or non-`SELECT` statements (`{GovernedSqlErrorCodes.PagingUnsupported}`).");
        sb.AppendLine("- **Keyset Continuation Beyond Offset Limit:** Up to the installation offset ceiling, pages advance by offset unless continuing a keyset page. Beyond the offset limit, keyset seek continuation applies automatically when the statement meets all keyset rules:");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"  - Single-table `SELECT` (no `WITH`, `DISTINCT`, `GROUP BY`, `HAVING`, window functions in projections, or statement `LIMIT`/`OFFSET`), or a 1-level structured `view` wrapper over an eligible single-table `SELECT` (at most {KeysetLimits.MaxKeyColumns} sort columns)."));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"  - Target table has a declared primary key or a non-nullable unique index of 1 to {KeysetLimits.MaxKeyColumns} columns (primary key takes precedence; when no primary key is declared, any non-nullable unique index from `describe_dataset` `indexes` may serve as the trailing tie-breaker; not a metric view; on Oracle, text/varchar key columns are ineligible for keyset continuation)."));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"  - Top-level `ORDER BY` has zero or more leading sort items (plain column references or deterministic `CASE @param WHEN <literal> THEN <column> END` / `CASE WHEN @param = <literal> THEN <column> END` expressions) followed by every key column once in trailing slots (total at most {KeysetLimits.MaxKeyColumns} items, no alias shadowing)."));
        sb.AppendLine("  - Every `ORDER BY` column (including every column referenced in a leading `CASE` branch) is projected in the output and is unmasked for the caller.");
        sb.AppendLine("  - Continuation uses a NULL-safe expanded `OR` seek predicate matching the dialect's `NULLS FIRST` / `NULLS LAST` ordering.");
        sb.AppendLine("- **`pagingUnavailable` Values:** When `next` cannot be issued, `pagingUnavailable` reports one of:");
        sb.AppendLine("  - `order_by_required`: statement has no top-level `ORDER BY` (rows returned unpaged up to the row limit).");
        sb.AppendLine("  - `statement_has_limit`: statement specifies its own `LIMIT`, `OFFSET`, or `FETCH` (rows returned unpaged up to the row limit).");
        sb.AppendLine("  - `federated`: cross-source query (rows returned unpaged up to the row limit).");
        sb.AppendLine("  - `offset_limit`: next offset exceeds the installation offset limit and the statement is not keyset-eligible.");
        sb.AppendLine("  - `caller_not_bindable`: caller lacks a bindable stable identity for token signing.");
        sb.AppendLine("  - `procedure`: stored procedure `CALL` result (single page only; not continuable).");
        sb.AppendLine();
    }

    private static void AppendWebSqlSelectableSort(StringBuilder sb)
    {
        sb.AppendLine("## 6. Selectable Sort");
        sb.AppendLine();
        sb.AppendLine($"- For dynamic sorting inside a fixed statement, use separate `CASE` expressions per sort column and type, ending with a unique tie-breaker (such as the primary key): `{SelectableSortPattern}`.");
        sb.AppendLine("- Do not mix incompatible column types in a single `CASE`, and never reference masked columns in any `CASE` branch (`" + GovernedSqlErrorCodes.FilterOnMaskedColumn + "`). When `@sort` is `null`, ordering falls through to the unique tie-breaker.");
        sb.AppendLine("- The `CASE @sort WHEN <literal> THEN <column> END` (and searched `CASE WHEN @sort = <literal> THEN <column> END`) pattern continues past the offset limit with keyset tokens when all referenced sort columns and the trailing primary key or non-nullable unique index are projected and unmasked (total at most " + KeysetLimits.MaxKeyColumns.ToString(CultureInfo.InvariantCulture) + " `ORDER BY` items). For arbitrary grid sorting over a single table, you may also omit `ORDER BY` from the base statement and pass `view.orderBy`.");
        sb.AppendLine();
    }

    private static void AppendWebSqlViewSection(StringBuilder sb)
    {
        sb.AppendLine("## 7. Structured View (`view`)");
        sb.AppendLine();
        AppendSqlViewRules(sb, queryToolEnabled: true);
        sb.AppendLine();
    }

    private static void AppendSqlViewRules(StringBuilder sb, bool queryToolEnabled)
    {
        sb.AppendLine($"- An app keeps the statement fixed and sends the filter, sort and total count of a grid as an optional `view` object{(queryToolEnabled ? $" (`{McpDatasetTools.QuerySql}` takes the same `view` argument)" : string.Empty)}. The view is not SQL: it only narrows and sorts what the statement already returns and never reads more than the statement. Row rules, masks and consent apply to the statement as without a view.");
        sb.AppendLine("- `view.filter` is one condition or a group `{ \"and\": [...] }`, `{ \"or\": [...] }` or `{ \"not\": {...} }`. A condition is `{ \"column\", \"op\", \"value\", \"caseInsensitive\"? }` (`eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `contains`, `startsWith`, `endsWith`), `{ \"column\", \"op\", \"values\" }` (`in`, `notIn`, `between` with two values) or `{ \"column\", \"op\" }` (`isNull`, `isNotNull`). Values are string, number or boolean and are bound; `contains`, `startsWith` and `endsWith` match literally (wildcards are escaped), and letter case follows the data source collation unless `\"caseInsensitive\": true` is set (supported only on `contains`, `startsWith`, `endsWith`, emitting case-insensitive matching on every dialect).");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- `view.groupBy` is a non-empty array of up to {WebSqlViewComposer.MaxGroupByColumns} output column names. `view.aggregates` is a non-empty array of up to {WebSqlViewComposer.MaxAggregates} `{{ \"fn\": \"sum\" | \"avg\" | \"min\" | \"max\" | \"count\", \"column\"?, \"as\" }}` entries (`column` is optional for `count` -> `COUNT(*)`; `as` must be a unique identifier that does not collide with any statement output column). When `groupBy` or `aggregates` is used, `view.orderBy` may name `groupBy` columns or aggregate `as` aliases; masked columns in `groupBy` or `aggregates` are refused (403 `{GovernedSqlErrorCodes.AggregationOnMaskedColumn}`)."));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- `view.orderBy` is `[{{ \"column\", \"direction\": \"asc\" | \"desc\" }}]` (up to {WebSqlViewComposer.MaxOrderByColumns} entries); end it with a unique column for stable paging. On an ungrouped single-table `SELECT` with a declared primary key or a non-nullable unique index, missing key columns are appended automatically as `ASC` tie-breakers so keyset continuation works past the offset limit. A `view` request may also pass `page.offset` (0 up to the installation `Paging:MaxOffset`, requiring `view.orderBy` when > 0 and not combinable with `next`) for random-access grid jumps; beyond `MaxOffset`, keyset continuation via `next` stays in effect. `view.totalCount: true` adds `totalCount` (rows or groups before paging; a second governed statement; not with `wait_timeout`, Parquet, or ungrouped aggregates)."));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- Columns are the output columns the statement names (or the active catalog columns for `SELECT *` / `SELECT t.*` over a single governed table). Every expression must be aliased, column names must be unique, and the statement must not have an `ORDER BY` without `LIMIT`. Fixed filter caps: depth {WebSqlViewComposer.MaxFilterDepth}, {WebSqlViewComposer.MaxFilterLeaves} conditions, {WebSqlViewComposer.MaxStringValueLength} characters per string. A masked column in `filter` or `orderBy` is refused (403 `{GovernedSqlErrorCodes.FilterOnMaskedColumn}`). Anything else outside this model is 400 `{WebSqlViewException.ErrorCode}`."));
        sb.AppendLine($"- Installations can disable `view` for restricted token scopes; tokens holding such a scope receive 403 `{WebSqlViewException.ViewNotAllowedCode}` when sending `view` (fixed statements without `view` remain allowed).");
        sb.AppendLine("- Example: `{ \"sql\": \"SELECT auftrag, kunde, werk, betrag FROM erp.sales.auftraege WHERE datum >= @ab\", \"parameters\": { \"ab\": \"2026-01-01\" }, \"view\": { \"filter\": { \"and\": [ { \"column\": \"werk\", \"op\": \"in\", \"values\": [\"Ehingen\", \"Nenzing\"] }, { \"column\": \"betrag\", \"op\": \"gte\", \"value\": 2500 } ] }, \"orderBy\": [ { \"column\": \"betrag\", \"direction\": \"desc\" }, { \"column\": \"auftrag\" } ], \"totalCount\": true }, \"page\": { \"size\": 100 } }`.");
    }

    private static void AppendWebSqlTimeZoneSection(StringBuilder sb)
    {
        sb.AppendLine("## 8. `convert_timezone`");
        sb.AppendLine();
        AppendSqlTimeStampAndZoneRules(sb, includeFormatDetails: true);
        sb.AppendLine();
    }

    private static void AppendSqlTimeStampAndZoneRules(StringBuilder sb, bool includeFormatDetails)
    {
        if (includeFormatDetails)
        {
            sb.AppendLine("- **Forms:** Unqualified `convert_timezone(from_zone, to_zone, ts)` (converts a plain timestamp, `TIMESTAMP '...'` literal, `CAST(... AS timestamp)`, or nested `convert_timezone` call) and `convert_timezone(to_zone, zoned_ts)` (converts a `timestamp with time zone` value). Qualified calls such as `schema.convert_timezone(...)` are rejected.");
            sb.AppendLine($"- **Dialect Support:** Supported on PostgreSQL, SQL Server, and DuckDB (3-arg on DuckDB and federated queries requires `CAST(col AS timestamp)` for bare columns and string literal zones; the 2-arg form is not supported on DuckDB or federated queries). Unsupported dialects fail with `{GovernedSqlErrorCodes.FunctionUnsupportedDialect}`.");
            AppendTimeZoneForms(sb);
            sb.AppendLine("- **Zones & Limits:** `from_zone` and `to_zone` must be exact, case-sensitive IANA zone names (for example `'Europe/Berlin'`, `'UTC'`, up to 64 characters) passed as string literals or scalar `@zone` parameters (never list parameters or columns).");
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
                $"- **Engine Caps & Mask Guard:** At most {TimeZoneCallValidator.MaxCallsPerStatement} calls per statement and nesting depth at most {TimeZoneCallValidator.MaxNestingDepth}. A masked column in the value (directly, inside an expression, or behind a CTE or derived table) fails with `{GovernedSqlErrorCodes.TimeZoneArgument}`."));
            sb.AppendLine("- **Return Value Form:** Returns a zone-less `timestamp` representing wall-clock time in `to_zone`, serialized in JSON **without `Z`** (`yyyy-MM-dd'T'HH:mm:ss.FFFFFFF`, e.g. `2026-03-01T12:00:00`).");
            sb.AppendLine($"- **Errors:** `{GovernedSqlErrorCodes.TimeZoneInvalid}` (400), `{GovernedSqlErrorCodes.TimeZoneArgument}` (422), `{GovernedSqlErrorCodes.FunctionUnsupportedDialect}` (422), `{GovernedSqlErrorCodes.TimeZoneUnavailable}` (503).");
            return;
        }

        sb.AppendLine("- Temporal values use culture-invariant ISO 8601 strings: `timestamp with time zone` values (and UTC values) are converted to UTC and written with a `Z` suffix (`yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'`, for example `2026-03-01T12:00:00Z`); zone-less `timestamp` values (including `convert_timezone` output) are written as wall-clock time **without `Z`** (`yyyy-MM-dd'T'HH:mm:ss.FFFFFFF`, for example `2026-03-01T12:00:00`); `date` values as `YYYY-MM-DD` (for example `2026-10-05`); `time` values as `HH:mm:ss` (with fractional seconds when present).");
        AppendTimeZoneForms(sb);
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- `convert_timezone(from_zone, to_zone, ts)` and `convert_timezone(to_zone, zoned_ts)` return the wall-clock time in `to_zone`. Zones are IANA names (`Europe/Berlin`), given as string literals or scalar parameters. The result is a `timestamp` without zone, written without `Z` as local time in `to_zone`. At most {TimeZoneCallValidator.MaxCallsPerStatement} calls per statement (max nesting depth {TimeZoneCallValidator.MaxNestingDepth}); 2-arg form is not supported on DuckDB or federated queries. Errors: `{GovernedSqlErrorCodes.TimeZoneInvalid}` (400), `{GovernedSqlErrorCodes.TimeZoneArgument}` (422), `{GovernedSqlErrorCodes.FunctionUnsupportedDialect}` (422), `{GovernedSqlErrorCodes.TimeZoneUnavailable}` (503)."));
    }

    /// <summary>Which form takes which value, and the two patterns agents need most; the same text in the query guide and the WebSQL reference.</summary>
    private static void AppendTimeZoneForms(StringBuilder sb)
    {
        sb.AppendLine("- **Which form fits which value:** `convert_timezone(to_zone, zoned_ts)` takes a value that is known to have a time zone: a column with zone (`datetimeoffset` on SQL Server, `timestamptz` on PostgreSQL), `CURRENT_TIMESTAMP`, `MIN` or `MAX` of these, and a column of a CTE or derived table that comes from them. A zone-less value that holds UTC (`datetime`/`datetime2` on SQL Server, `timestamp` on PostgreSQL) takes `convert_timezone('UTC', 'Europe/Berlin', ts)`. Any other argument fails with 422 `" + GovernedSqlErrorCodes.TimeZoneArgument + "`, which says nothing about whether the source supports time zones; its `hint` names the call and the permitted form. A statement over several sources needs the three-argument form with `CAST(ts AS timestamp)` and zone literals.");
        sb.AppendLine("- **Now in local time:** `convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP)`; today's local date is `CAST(convert_timezone('Europe/Berlin', CURRENT_TIMESTAMP) AS date)`. `current_date` and `LOCALTIMESTAMP` follow the zone of the database server or session.");
        sb.AppendLine("- **One local day:** convert the limits, not the column, so an index on the column stays usable: `ts >= convert_timezone('Europe/Berlin', 'UTC', CAST(@day AS timestamp)) AND ts < convert_timezone('Europe/Berlin', 'UTC', date_add('day', 1, CAST(@day AS timestamp)))`. On a table with a row policy the cast of a parameter is refused; write the day as a literal, `TIMESTAMP '2026-03-29 00:00:00'`. Never use a fixed offset; it is wrong for half of the year. The limits are UTC values without zone. SQL Server compares them with a `datetimeoffset` column as UTC; PostgreSQL compares them with a `timestamptz` column in the zone of the session, so when that is not UTC compare the converted column instead: `convert_timezone('Europe/Berlin', ts)`.");
        sb.AppendLine("- **A cast does not convert:** `CAST(zoned_ts AS timestamp)` drops the zone. SQL Server keeps the wall-clock time of the stored offset, PostgreSQL uses the zone of the session, so the result is not UTC in general. Inside `convert_timezone` such a cast is refused on these sources (422 `" + GovernedSqlErrorCodes.TimeZoneArgument + "`): pass the value with its zone to the two-argument form. In a statement over several sources the cast gives UTC.");
    }

    private static void AppendWebSqlMasksCommentsAndFunctions(StringBuilder sb)
    {
        sb.AppendLine("## 9. Masks, Restricted Scopes, Comments & Functions");
        sb.AppendLine();
        sb.AppendLine($"- **Masked Columns (`columns[].masked: true`):** Values are returned masked. Masked columns cannot appear in `WHERE`, `JOIN ... ON`, `HAVING`, or `ORDER BY` (403 `{GovernedSqlErrorCodes.FilterOnMaskedColumn}`), in `GROUP BY` or aggregates (403 `{GovernedSqlErrorCodes.AggregationOnMaskedColumn}`), or in `convert_timezone` (422 `{GovernedSqlErrorCodes.TimeZoneArgument}`).");
        sb.AppendLine($"- **Restricted Scopes (`{McpDatasetTools.DescribeMyAccess}`):** Calling `{McpDatasetTools.DescribeMyAccess}` for a dataset reports `restrictedScope: true` when the token carries a restricted scope and lists `scopeClearRequiredColumns` (columns masked only for the restricted scope that the same caller reads according to the base rule, so no access request is needed).");
        sb.AppendLine($"- **Comments:** Line comments (`-- ...`) and non-nested block comments (`/* ... */`) are accepted and stripped before execution (optimizer hints are not forwarded). Nested block comments (`/* ... /* ... */`) are rejected (400 `{GovernedSqlErrorCodes.CommentNotPermitted}`).");
        AppendWebSqlFunctionReference(sb);
        sb.AppendLine();
    }

    private static void AppendWebSqlErrorReference(StringBuilder sb)
    {
        sb.AppendLine("## 10. Error Envelopes & Error Codes");
        sb.AppendLine();
        sb.AppendLine("- **HTTP Error Envelope (`application/problem+json`):** RFC 7807/9457 problem body containing `type` (`urn:autheris:error:<CODE>`, or `urn:autheris:problem:websql-execution-timeout` on 504), `title`, `status`, `detail`, `code`, `traceId`, `correlationId`, `instance`, and optional allowlisted extension members (`line`, `column`, `limit`, `hint`, `retryAfterSeconds`, `function`, `construct`, `columnName`, `reason`). Always branch on `code`, never on `detail`.");
        sb.AppendLine($"- **MCP `{McpDatasetTools.QuerySql}` Error Envelope:** Tool failure (`isError: true`) with JSON `{{\"error\":{{\"code\",\"message\"}}}}` and optional members `detail`, `hint`, `line`, `column`, `limit`, `estimatedCost`, `maxAllowedCost`, `retryAfterSeconds`.");
        sb.AppendLine();
        sb.AppendLine("### Error Code Catalogue");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.SyntaxError + "` (400): Invalid SQL syntax (`line` and `column` included when available).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ParameterMissing + "` (400): A required `@name` parameter was not supplied.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ListParamPosition + "` (400): A list parameter was used outside `IN (@ids)` / `NOT IN (@ids)`.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ListParamType + "` (400): A list parameter has mixed/unsupported element types or a list was passed to a scalar slot.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ListParamNull + "` (400): A list parameter contains `null` (or an empty string on Oracle).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ListParamTooLarge + "` (400): A list parameter or request exceeds the allowed list-parameter limits.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ListParamUnsupported + "` (400): List parameters are not supported for the statement.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.LiteralNotPermitted + "` (400): A string literal contains a disallowed sequence; pass the value in `parameters`.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.CommentNotPermitted + "` (400): Nested block comments or disallowed comments (`line`, `column`, `hint`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ReservedIdentifier + "` (400): An identifier uses the reserved `autheris_` prefix.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.InvalidIdentifierQualification + "` (400): Physical database- or server-qualified table name rejected.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.UnknownColumn + "` (400): Referenced column does not exist on fully visible tables (`columnName`, `hint`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.RequiredFilterColumnMissing + "` (400): A dataset-required filter column was not constrained.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.TypeMismatch + "` (400): A comparison of types that do not match, such as a date column with a number.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.AggregationInvalidFunctionForType + "` (400): Aggregate function is invalid for its column type.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.TimeZoneInvalid + "` (400): Time zone name is not an allowed IANA identifier.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.PagingUnsupported + "` (400): Paging requested on a non-`SELECT`, with `wait_timeout`, or with Parquet.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.PagingTokenInvalid + "` (400): `next` token is malformed, expired, or bound to a different query/caller/source.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.QueryCostExceeded + "` (400): Estimated statement cost exceeds the allowed limit.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.StatementRejected + "` (400): The target data source rejected the statement.");
        sb.AppendLine("- `" + WebSqlViewException.ErrorCode + "` (400): Invalid structured `view` specification (MCP may report `INVALID_PARAMS`).");
        sb.AppendLine("- `BAD_REQUEST` / `INVALID_JSON` / `MISSING_REQUIRED_FIELD` (400): Malformed JSON body, missing `sql`, or duplicate parameter spellings.");
        sb.AppendLine("- `UNAUTHORIZED` (401): Authentication is required.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.PolicyDenied + "` (403): Table or column is denied, inactive, hidden, or unresolvable.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.PolicyViolation + "` (403): Statement rejected by gateway security policy (including reserved `__` parameter names).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.StatementNotPermitted + "` (403): Statement class (e.g. DDL or disabled DML) is not permitted.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.EndpointDisabled + "` (403): WebSQL endpoint is disabled by configuration.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.FunctionNotPermitted + "` (403): Function not permitted (`function`, `hint`; `reason: federated` when the function is permitted only on a single data source).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.FilterOnMaskedColumn + "` (403): Masked column used in filter, join, or ordering.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.AggregationOnMaskedColumn + "` (403): Masked column used in grouping or aggregation.");
        sb.AppendLine("- `" + WebSqlViewException.ViewNotAllowedCode + "` (403): Structured `view` is disabled for the caller's token scope.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.UnfilteredDml + "` (403): `UPDATE` or `DELETE` without a restricting `WHERE` clause.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.CheckOptionViolation + "` (403): DML write violated row-policy check option.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.DmlWriteConnectionMissing + "` (403): Data source has no dedicated DML write connection.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.DmlNotSupportedForSource + "` (403): Data source has no transaction (Databricks); DML is not supported on it.");
        sb.AppendLine("- `TRANSPORT_NOT_ALLOWED` (403): Data source does not permit the WebSQL or MCP transport.");
        sb.AppendLine("- `READ_ONLY_TOKEN` (403): Read-only token attempted a DML statement.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.MethodNotAllowed + "` (405): Non-read statement sent over a read-only GET surface.");
        sb.AppendLine("- `NOT_ACCEPTABLE` (406): `Accept` header requests an unsupported response media type.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ConstraintViolation + "` (409): DML statement violated a data constraint.");
        sb.AppendLine("- `" + WebSqlMaterializationExpiredException.ErrorCode + "` (410): Materialized result handle expired, was evicted, or was invalidated (`reason`).");
        sb.AppendLine("- `PAYLOAD_TOO_LARGE` (413): Request body exceeds the size limit.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ConstructNotSupported + "` (422): SQL construct is unsupported for the data source (`construct`, `hint`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.LimitExceeded + "` (422): Statement exceeds a compiler or recursion limit (`limit`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.DataError + "` (422): Parameter or data value could not be converted or stored.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.NumericNotRepresentable + "` (422): A numeric value of the result is outside the range or precision the gateway returns. An Oracle `NUMBER` with more than 28 digits is returned rounded to 28 digits; a value outside the range of decimal, a stored PostgreSQL `numeric` with more than 28 digits, and a numeric key (paging cursor, join key, authorized key set) with 28 or more digits are refused. Cast the value in the statement, for example `CAST(x AS numeric(28,10))` or to text.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.TimeZoneArgument + "` (422): Invalid `convert_timezone` arguments, call/depth cap exceeded, or masked column (`line`, `column`; the `hint` names the call and the permitted form).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.FunctionUnsupportedDialect + "` (422): `convert_timezone` form is not supported for this dialect.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.RowPolicyExpressionNotAllowed + "` (422): Expression could raise on hidden rows under an active row policy (`hint`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.AffectedRowsLimit + "` (422): DML statement exceeded the affected-row cap.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.RateLimitExceeded + "` / `SCOPE_CONCURRENCY_EXCEEDED` / `TOO_MANY_REQUESTS` (429): Quota, rate, or scope concurrency limit reached (`Retry-After` / `retryAfterSeconds`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.WriteBudgetExhausted + "` (429): DML write budget exhausted (`Retry-After` / `retryAfterSeconds`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.CompilerInvariant + "` / `" + GovernedSqlErrorCodes.CheckedExecutionRequired + "` / `INTERNAL_ERROR` (500): Unexpected internal invariant or server failure.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.DialectNotSupported + "` (501): Target data source dialect is not supported.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.ProviderError + "` / `" + SourceDriftErrors.SchemaMismatchCode + "` / `" + SourceDriftErrors.PermissionDeniedCode + "` (502): Data source execution error, schema drift, or source privilege denial.");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.SourceUnavailable + "` / `" + GovernedSqlErrorCodes.TimeZoneUnavailable + "` / `" + GovernedSqlErrorCodes.ServiceUnavailable + "` (503): Data source, time-zone service, or quota service temporarily unavailable (`Retry-After: 5`).");
        sb.AppendLine("- `" + GovernedSqlErrorCodes.Timeout + "` (504): Statement execution timed out (`QUERY_TIMEOUT` in MCP).");
        sb.AppendLine("- MCP-only codes: `TOOL_NOT_AVAILABLE`, `INVALID_PARAMS`, `REQUEST_BLOCKED`, `TOKEN_BUDGET_EXCEEDED`, `QUERY_TIMEOUT`, `EXECUTION_FAILED`.");
        sb.AppendLine();
    }

    private static void AppendWebSqlExampleSection(StringBuilder sb)
    {
        sb.AppendLine("## 11. Example: Parameterized Request (HTTP)");
        sb.AppendLine();
        sb.AppendLine("The statement text stays fixed while `parameters` change between runs:");
        sb.AppendLine();
        sb.AppendLine("```json");
        sb.AppendLine(WebSqlGuideExample.RequestJson);
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("For subsequent pages, resend the same `sql`, `parameters`, and `dataSource` with `\"next\": \"<token>\"`.");
    }

    // ---- GraphQL reference sections --------------------------------------------------------------------------------------------

    private static void AppendGraphQlEntryAndLimits(StringBuilder sb)
    {
        sb.AppendLine("## 1. Execution Endpoints & Effective Limits");
        sb.AppendLine();
        sb.AppendLine("- **HTTP Endpoint:** `POST /graphql` with JSON `{ \"query\", \"variables\", \"operationName\" }`.");
        sb.AppendLine($"- **MCP Tool:** `{McpDatasetTools.QueryGraphQl}` executes governed GraphQL queries (`query`, optional `variables`, optional `datasetFacts: true` adding `extensions.autheris.roots`). Results match `POST /graphql`; failures return `{{error:{{code,message}}, errors:[...]}}` with the GraphQL `errors` list, and `data` next to `errors` is a normal partial result.");
        sb.AppendLine($"- **Dataset & Schema Discovery:** Use `{McpDatasetTools.SearchCatalog}` and `{McpDatasetTools.DescribeDataset}` to find `<tableField>` names, filter/sort types, connections, and relations.");
        sb.AppendLine($"- **Effective Limits (Token- & Instance-Independent):** Maximum response rows, response bytes, allowed offset, execution depth, query complexity, root fields per operation, aggregate row budgets, subscription caps, introspection availability, and persisted-query-only mode depend on the installation, tier, and token scope. Inspect your calling token's active bounds via `{McpDatasetTools.DescribeMyAccess}` (called without a target) or `GET /api/v1/me/limits`.");
        sb.AppendLine("- **The Answer Tells You:** Responses report `pageInfo.hasNextPage` on connections, `truncated` on aggregations and `datasetFacts`, `Retry-After` / `retryAfterSeconds` on throttling, and structural errors (`QUERY_TOO_COMPLEX`, `QUERY_TOO_DEEP`, `INVALID_QUERY_OPTION`, `GRAPHQL_VALIDATION_FAILED`) when bounds or disabled features are hit.");
        sb.AppendLine();
    }

    private static void AppendGraphQlValueFormsAndCoercion(StringBuilder sb)
    {
        sb.AppendLine("## 2. Value Forms & Input Coercion");
        sb.AppendLine();
        sb.AppendLine("- **Entity Scalars:** Table entity fields expose `String`, `Int` (32-bit), `Long` (64-bit), `Float`, `Decimal`, and `Boolean`. Temporal table columns map to GraphQL `String` in entity selections and `AutherisDateTimeFilter`.");
        sb.AppendLine("- **Aggregate Typed Slots:** Typed `_aggregate` and `queryMetrics` results expose `kind` (`STRING`, `INT`, `DECIMAL`, `FLOAT`, `BOOLEAN`, `DATE_TIME`) with a single populated `*Value` field; `dateTimeValue` uses GraphQL `DateTime` in ISO-8601 round-trip UTC format (`yyyy-MM-ddTHH:mm:ss.fffffffZ`, e.g., `2026-03-01T12:00:00.0000000Z`).");
        sb.AppendLine("- **Filter Input Coercion:**");
        sb.AppendLine("  - Numeric and boolean filters accept typed literals or invariant-culture strings; `Int` rejects values outside signed 32-bit range (`INVALID_QUERY`).");
        sb.AppendLine("  - Calendar `date` columns accept `yyyy-MM-dd` or ISO-8601 timestamps (converted to UTC date); timestamp columns parse ISO-8601 strings in invariant culture treating zone-less strings as UTC.");
        sb.AppendLine("  - `isNull` requires a boolean (`true` or `false`); `isNull: null` is rejected (`INVALID_QUERY`).");
        sb.AppendLine("  - Comparison operators (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `contains`, `startsWith`, `endsWith`) accept an explicit `null` operand (bound NULL matching no rows); `in`, `nin`, `isNull`, and whole column filter objects reject `null`.");
        sb.AppendLine();
    }

    private static void AppendGraphQlListsAndConnections(StringBuilder sb)
    {
        sb.AppendLine("## 3. Root Lists vs. Relay Connections (`where`, `first`, `offset`, `after`)");
        sb.AppendLine();
        sb.AppendLine("- **Root List Fields (`<tableField>(where, orderBy, first, offset)`):**");
        sb.AppendLine("  - `first` defaults to `100` (bounded by the caller's max response rows); `offset` defaults to `0` (bounded by the installation/caller `MaxAllowedOffset`; nested relation lists do not support `offset > 0`). Out-of-range `first` or `offset` values fail with `INVALID_QUERY_OPTION`.");
        sb.AppendLine("  - When a table lacks a key or requires caller-chosen column sorting, use `first`/`offset` up to the offset limit or manual keyset paging with `where: { <col>: { gt: $last } }` and `orderBy: [{ <col>: ASC }]`.");
        sb.AppendLine("- **Relay Keyset Connections (`<tableField>Connection(first, after, where, orderBy)`):**");
        sb.AppendLine("  - Returns `edges { cursor node { ... } }`, `pageInfo { hasNextPage hasPreviousPage startCursor endCursor }`, and `totalCount`.");
        sb.AppendLine("  - `first` defaults to `100`. `totalCount` counts rows matching `where` under caller row rules (independent of `first`/`after`), adds an extra count query and cost (select only when needed), and is `null` if the count could not be determined.");
        sb.AppendLine("  - Pass `pageInfo.endCursor` as `after`. Cursors are HMAC-signed and bound to the caller, table, key directions, `where` filter, and selected fields; changing filter, direction, or selection rejects the cursor (`INVALID_QUERY`). Only `first` may vary between pages.");
        sb.AppendLine("  - Connections require a primary key or unique index with unmasked key columns; otherwise they fail with `KEYSET_PAGINATION_UNAVAILABLE`.");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("query ($after: String) {");
        sb.AppendLine("  ordersConnection(first: 100, after: $after, orderBy: [{ id: ASC }]) {");
        sb.AppendLine("    edges {");
        sb.AppendLine("      cursor");
        sb.AppendLine("      node { id status amount }");
        sb.AppendLine("    }");
        sb.AppendLine("    pageInfo { hasNextPage hasPreviousPage startCursor endCursor }");
        sb.AppendLine("    totalCount");
        sb.AppendLine("  }");
        sb.AppendLine("}");
        sb.AppendLine("```");
        sb.AppendLine();
    }

    private static void AppendGraphQlOrderingSection(StringBuilder sb)
    {
        sb.AppendLine("## 4. Key Order & Sorting (`orderBy`)");
        sb.AppendLine();
        AppendOrderingRules(sb);
        sb.AppendLine();
    }

    private static void AppendOrderingRules(StringBuilder sb)
    {
        sb.AppendLine("- Pass `orderBy` as a list of single-field sort objects using `AutherisSortDirection` (`ASC` or `DESC`), e.g. `orderBy: [{ createdAt: DESC }, { id: ASC }]`.");
        sb.AppendLine("- On the root list field (`<tableField>`), `orderBy` may name any column readable in clear text; the table's default key order is appended as a tie-breaker, so `first`/`offset` pages stay stable.");
        sb.AppendLine("- On `<tableField>Connection`, `orderBy` may only name a prefix of the table's key columns in key order (the primary key, else the first unique index); each named key column may set its own direction. Any other `orderBy` is rejected with `INVALID_QUERY`. Without `orderBy` the connection pages in key order.");
        sb.AppendLine("- A connection needs a primary key or unique index; without one it fails with `KEYSET_PAGINATION_UNAVAILABLE`.");
        sb.AppendLine("- For a caller-chosen sort column, page the root list with `first`/`offset` (bounded by `MaxAllowedOffset`). For a table without a key, page by hand on a column with unique values: `where: { <col>: { gt: $last } }` with `orderBy: [{ <col>: ASC }]` and `first`, passing the last value of the previous page as `$last`.");
    }

    private static void AppendGraphQlFilterSection(StringBuilder sb)
    {
        sb.AppendLine("## 5. Filter Operators (`where`)");
        sb.AppendLine();
        AppendFilterOperatorRules(sb);
        sb.AppendLine("- Null rules: passing `null` for `and`, `or`, `not`, `in`, `nin`, `isNull`, a member of `and`/`or`, or a whole column filter object is rejected with `INVALID_QUERY`; `{}` means no filter, and `not: {}` matches no rows.");
        sb.AppendLine();
    }

    private static void AppendFilterOperatorRules(StringBuilder sb)
    {
        sb.AppendLine("Filter predicates use typed `where` input objects with the following operators:");
        sb.AppendLine();
        sb.AppendLine("- **Comparison:** `eq`, `neq`, `gt`, `gte`, `lt`, `lte`");
        sb.AppendLine("- **Set Membership:** `in`, `nin` (pass a non-null list)");
        sb.AppendLine("- **Nullability:** `isNull` (`true` or `false`)");
        sb.AppendLine("- **String Matching:** `contains`, `startsWith`, `endsWith`");
        sb.AppendLine("- **Logical Combinators:** `and: [...]`, `or: [...]`, `not: { ... }`");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("where: {");
        sb.AppendLine("  and: [");
        sb.AppendLine("    { status: { in: [\"PAID\", \"SHIPPED\"] } }");
        sb.AppendLine("    { amount: { gte: 100 } }");
        sb.AppendLine("    { cancelledAt: { isNull: true } }");
        sb.AppendLine("  ]");
        sb.AppendLine("}");
        sb.AppendLine("```");
    }

    private static void AppendGraphQlAggregationSection(StringBuilder sb)
    {
        sb.AppendLine("## 6. Aggregate Fields, Flat Groups & Time Buckets (`_aggregate`, `_groups`)");
        sb.AppendLine();
        sb.AppendLine("Typed governed aggregation is exposed as `<tableField>_aggregate(groupBy, timeBuckets, aggregates, where, orderBy, limit)` with k-anonymity enforcement:");
        sb.AppendLine();
        sb.AppendLine("- **Aggregate Functions (`AggregateFn`):** `COUNT`, `COUNT_DISTINCT`, `SUM`, `AVG`, `MIN`, `MAX`.");
        sb.AppendLine("- **Time Buckets (`timeBuckets`):** `{ column: <timestampCol>, bucket: HOUR | DAY | WEEK | MONTH | QUARTER | YEAR, timeZone: \"<IANA zone>\" }`; when `timeZone` is omitted, the installation default applies (typically `\"UTC\"`).");
        sb.AppendLine("- **Aggregate Ordering (`orderBy`):** `{ column: <col> | alias: \"<alias>\", direction: ASC | DESC }`.");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"- **Time-Bucket Limit:** `limit` defaults to `100`. With `timeBuckets`, `limit` must not exceed `{AggregationOptions.MaxTimeBucketedLimit}` groups (`AggregationOptions.MaxTimeBucketedLimit`); a larger value is refused with `{AggregationErrorCodes.TimeBucketLimitExceeded}` before execution. Lower `limit`, narrow `where`, or use a coarser bucket."));
        sb.AppendLine("- **K-Anonymity Metadata:** Results return `groups { key { ... } rowCount isMergedOther aggregates { alias kind intValue decimalValue floatValue stringValue dateTimeValue } }`, plus `count`, `suppressed`, `suppressedGroupsCount`, `minimumGroupSize`, `minimumGroupSizeSource`, `mergedIntoOther`, and `truncated`.");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("query {");
        sb.AppendLine("  orders_aggregate(");
        sb.AppendLine("    groupBy: [status]");
        sb.AppendLine("    timeBuckets: [{ column: createdAt, bucket: DAY, timeZone: \"UTC\" }]");
        sb.AppendLine("    aggregates: [{ fn: SUM, column: amount, alias: \"total_amount\" }, { fn: COUNT, alias: \"order_count\" }]");
        sb.AppendLine("    orderBy: [{ alias: \"total_amount\", direction: DESC }]");
        sb.AppendLine("    limit: 50");
        sb.AppendLine("  ) {");
        sb.AppendLine("    groups { key { status createdAt } rowCount isMergedOther aggregates { alias kind decimalValue intValue } }");
        sb.AppendLine("    suppressed minimumGroupSize mergedIntoOther truncated");
        sb.AppendLine("  }");
        sb.AppendLine("}");
        sb.AppendLine("```");
        sb.AppendLine();
        sb.AppendLine("**Flat rows (`<tableField>_groups`):** the same governed aggregation with the selection as the spec, returning one flat row per group. Selected column fields are the group columns (`DateTime` group columns accept `bucket` and `timeZone` arguments), `count` and `<column>_sum|avg|min|max|count_distinct` are the aggregates (alias them freely), `_isMergedOther` marks the merged OTHER row, and `where`, `orderBy` (`{ column: <col> | alias: \"<responseKey>\" }`), and `limit` work as above. Selecting no columns returns one whole-table row. K-anonymity metadata appears in `extensions.autherisAggregation.<responseKey>` (`count`, `suppressed`, `suppressedGroupsCount`, `minimumGroupSize`, `minimumGroupSizeSource`, `mergedIntoOther`, `truncated`).");
        sb.AppendLine();
        sb.AppendLine("```graphql");
        sb.AppendLine("query {");
        sb.AppendLine("  orders_groups(orderBy: [{ column: status }], limit: 10) { status total: count totalAmount: amount_sum }");
        sb.AppendLine("}");
        sb.AppendLine("```");
        sb.AppendLine();
    }

    private static void AppendGraphQlMetricsSection(StringBuilder sb)
    {
        sb.AppendLine("## 7. Semantic Metrics (`queryMetrics`)");
        sb.AppendLine();
        sb.AppendLine("- `queryMetrics(metrics, groupBy, where, timeGranularity, orderBy, limit)` queries governed semantic metrics.");
        sb.AppendLine("- `where` uses `MetricFilter`: `and`, `or`, `not`, or `dimension: { name: \"<dim>\", where: { string | int | long | float | decimal | boolean | dateTime } }` (one typed leaf).");
        sb.AppendLine("- `orderBy` takes `[{ dimension | metric, direction: ASC | DESC }]`.");
        sb.AppendLine("- Results return `metrics`, `manifestVersion`, `groups { dimensions { name kind stringValue intValue decimalValue floatValue booleanValue dateTimeValue } rowCount isMergedOther values { alias kind ... } }`, k-anonymity metadata (`count`, `suppressed`, `suppressedGroupsCount`, `minimumGroupSize`, `minimumGroupSizeSource`, `mergedIntoOther`, `truncated`), and `metricDefinitions`.");
        sb.AppendLine();
    }

    private static void AppendGraphQlStoredQueriesSection(StringBuilder sb)
    {
        sb.AppendLine("## 8. Stored Queries with Variables");
        sb.AppendLine();
        sb.AppendLine("A stored query (a trusted document, saved report, or application query) keeps fixed GraphQL text and passes filters, sorting, and paging via variables (`<tableField>_filter`, `<tableField>_order_by`, `<tableField>_column`, `<tableField>_aggregate_input`, `<tableField>_aggregate_order_by`, `<tableField>_time_bucket_input`, `AutherisSortDirection`). Variables obey the same masking rules as literals.");
        sb.AppendLine();
        sb.AppendLine("- **Optional filter:** Pass the whole `where` as one variable (`$where: orders_filter`). `null`, `{}` or an omitted variable means no filter.");
        sb.AppendLine("- **Operand variables:** A `null` operand on `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `contains`, `startsWith`, or `endsWith` matches no row; `null` on `in`, `nin`, `isNull`, or a whole column filter is rejected. Make conditions optional via the whole `where` or an `and` member variable.");
        sb.AppendLine("- **Fixed condition plus optional filter:** `where: { and: [{ status: { eq: \"PAID\" } }, $filter] }` with `$filter: orders_filter! = {}`. Pass `{}` or omit `$filter` for no extra filter; a `null` member inside `and` or `or` is rejected.");
        sb.AppendLine("- **Selectable sort order:** Pass `orderBy` as `$orderBy: [orders_order_by!]` (`null` or omitted means default key order), or parameterize direction on a connection (`orderBy: [{ id: $dir }]` with `$dir: AutherisSortDirection! = ASC`).");
        sb.AppendLine("- **Paging:** Always declare a default for `$first` (for example `$first: Int = 50` on root lists or `$first: Int = 10` on connections): a page size variable without a default is priced as the maximum page by cost analysis. Pass `pageInfo.endCursor` as `$after` while keeping the other variables unchanged.");
        sb.AppendLine("- **Aggregates:** `groupBy`, `timeBuckets`, `aggregates`, `where`, `orderBy`, and `limit` accept variables; `aggregates` is required.");
        sb.AppendLine();
        sb.AppendLine("Root list with optional filter, selectable order, and offset paging:");
        sb.AppendLine();
        AppendExample(sb, ListExample);
        sb.AppendLine("Connection with a fixed condition, optional filter, selectable direction, and cursor paging:");
        sb.AppendLine();
        AppendExample(sb, ConnectionExample);
        sb.AppendLine("Aggregate with variable arguments:");
        sb.AppendLine();
        AppendExample(sb, AggregateExample);
    }

    private static void AppendGraphQlMasksAndScopesSection(StringBuilder sb)
    {
        sb.AppendLine("## 9. Masked Columns, Keys, Relations & Restricted Scopes");
        sb.AppendLine();
        AppendMaskedColumnRules(sb, includeDescribeMyAccess: true);
        sb.AppendLine($"- **Relation Join Keys:** Joining over a masked key column is rejected (`RELATION_KEY_MASKED` within a source, `CROSS_SOURCE_KEY_MASKED` across sources; cross-source joins disabled on the instance return `CROSS_SOURCE_RELATION_NOT_ENABLED`).");
        sb.AppendLine($"- **Masked Value Signals:** Response extensions record masked response pointers under `extensions.maskedFields`; non-string scalar fields whose masked value cannot parse as their GraphQL scalar type return `null` with a `MASKED` field error.");
        sb.AppendLine("- **Table-Roots-Only Token Scopes:** Tokens carrying a table-roots-only restricted scope may only select catalog table root fields (`<tableField>`, `<tableField>Connection`, `<tableField>_aggregate`, `<tableField>_groups`) and `__typename`; schema introspection (`__schema`, `__type`), non-table roots, mutations, and subscriptions are refused (`403 ROOT_FIELD_NOT_ALLOWED`).");
        sb.AppendLine();
    }

    private static void AppendMaskedColumnRules(StringBuilder sb, bool includeDescribeMyAccess, bool includeAnalyzeQuery = false)
    {
        sb.AppendLine("- **Masked Columns (`access: mask`):** Values come back masked. A masked column cannot be used in `where`, `orderBy` or a join (`FILTER_ON_MASKED_COLUMN`), nor grouped or aggregated (`AGGREGATION_ON_MASKED_COLUMN`). In SQL, `maskedAggregates: \"null\"` returns such an aggregate as a typed `NULL` instead (see the SQL guide).");
        sb.AppendLine("- **Keys Over Masked Columns:** The primary key, key order and indexes are listed even when a key column is masked, so a query can be planned along the key (for example a query that an app later runs under a scope where those columns are clear). Under this token, filter, order and join only on clear columns; a key or index over a denied or hidden column is not listed.");
        if (includeDescribeMyAccess)
        {
            sb.AppendLine($"- **Restricted Scopes:** `{McpDatasetTools.DescribeMyAccess}` returns `restrictedScope: true` when this token carries a restricted scope (for example an agent scope). A column in `scopeClearRequiredColumns` is masked only for the restricted scope of this token; the same person reads it as the base rule says (for example in an app that runs with the person's own scope), so no access request is needed for it. Do not ask the person to request access for these columns.");
        }

        if (includeAnalyzeQuery)
        {
            sb.AppendLine($"- **Cross-Scope Read Check (`{McpDatasetTools.AnalyzeQuery}`):** Use `{McpDatasetTools.AnalyzeQuery}` with `sql` and an allowlisted `targetScope` to verify statically (zero database execution, zero values returned) whether the same person's query is authorized under that scope, its estimated cost against the scope's limit, and query index hints.");
        }
    }

    private static void AppendGraphQlSubscriptionsSection(StringBuilder sb)
    {
        sb.AppendLine("## 10. Subscriptions");
        sb.AppendLine();
        sb.AppendLine("- When GraphQL Subscriptions are enabled on the installation, WebSocket subscriptions stream governed change-data-capture events (`Subscription` root type). Open connections validate caller identity, per-subject concurrency limits, and periodic token revocation checks.");
        sb.AppendLine();
    }

    private static void AppendGraphQlErrorReference(StringBuilder sb)
    {
        sb.AppendLine("## 11. Error Envelope & Error Codes");
        sb.AppendLine();
        sb.AppendLine("- **GraphQL Response Envelope:** Errors appear in the top-level `errors` array (`message`, `path`, `locations`, `extensions.code`). Partial `data` alongside `errors` is valid. Outside Development, denied/unknown schema probes are shielded into uniform messages without leaking table/column names.");
        sb.AppendLine($"- **MCP `{McpDatasetTools.QueryGraphQl}` Error Envelope:** A failed call sets `isError: true` and returns `{{\"error\":{{\"code\",\"message\"}},\"errors\":[...]}}` where `error.code` comes from the first GraphQL error (`EXECUTION_FAILED` if none).");
        sb.AppendLine();
        sb.AppendLine("### Error Codes");
        sb.AppendLine("- **Request, Parse & Validation:** `INVALID_JSON`, `MISSING_REQUIRED_FIELD`, `GRAPHQL_PARSE_FAILED`, `GRAPHQL_VALIDATION_FAILED`, `GRAPHQL_VARIABLE_INVALID`, `QUERY_TOO_COMPLEX`, `QUERY_TOO_DEEP`, `INTERNAL_SERVER_ERROR`.");
        sb.AppendLine("- **Authentication, Scope & Transport:** `UNAUTHENTICATED`, `UNAUTHORIZED`, `FORBIDDEN`, `ACCESS_DENIED`, `ROOT_FIELD_NOT_ALLOWED`, `TRANSPORT_NOT_ALLOWED`, `READ_ONLY_TOKEN`.");
        sb.AppendLine("- **Query, Paging & Governance:** `INVALID_QUERY`, `INVALID_QUERY_OPTION`, `KEYSET_PAGINATION_UNAVAILABLE`, `REQUIRED_FILTER_COLUMN_MISSING`, `FILTER_ON_MASKED_COLUMN`, `COLUMN_NOT_RELEASED`, `MASKED`, `RELATION_KEY_MASKED`, `CROSS_SOURCE_KEY_MASKED`, `CROSS_SOURCE_RELATION_NOT_ENABLED`, `ROW_POLICY_EXPRESSION_NOT_ALLOWED`, `RESPONSE_TOO_LARGE`, `NOT_IMPLEMENTED`.");
        sb.AppendLine($"- **Aggregations & Metrics:** `{AggregationErrorCodes.AliasInvalid}`, `{AggregationErrorCodes.ArgumentInvalid}`, `{AggregationErrorCodes.InvalidFunctionForType}`, `{AggregationErrorCodes.LimitExceeded}`, `{AggregationErrorCodes.OrderInvalid}`, `{AggregationErrorCodes.ResultTypeMismatch}`, `AGGREGATION_COLUMN_UNAVAILABLE`, `AGGREGATION_ROW_CAP_EXCEEDED`, `AGGREGATION_DISABLED`, `AGGREGATION_ON_MASKED_COLUMN`, `AGG_NEGATED_FILTER_REJECTED`, `{AggregationErrorCodes.PrivacyRestricted}`, `{AggregationErrorCodes.TimeBucketUnsupported}`, `{AggregationErrorCodes.TimeBucketLimitExceeded}`, `{AggregationErrorCodes.NotSupported}`, `{AggregationErrorCodes.UnknownMetric}`, `{AggregationErrorCodes.MetricFilterInvalid}`.");
        sb.AppendLine("- **Rate Limits, Timeouts & Availability:** `RATE_LIMIT_EXCEEDED`, `RATE_LIMIT`, `TOO_MANY_REQUESTS`, `SCOPE_CONCURRENCY_EXCEEDED`, `TIMEOUT`, `UNAVAILABLE` (observe `Retry-After` / `retryAfterSeconds`).");
        sb.AppendLine("- **Mutations & Governance Workflows (when enabled):** `TARGET_NOT_WRITABLE`, `WRITE_POLICY_INVALID`, `ROW_CHECK_VIOLATION`, `IDEMPOTENCY_KEY_REQUIRED`, `IDEMPOTENCY_CONFLICT`, `SERVER_STAMPED_COLUMN_REJECTED`, `REQUIRED_ROW_FILTER_MISSING`, `PRIMARY_KEY_REQUIRED`, `DML_WRITE_CONNECTION_MISSING`, `DML_NOT_SUPPORTED_FOR_SOURCE`, `WRITE_BUDGET_EXHAUSTED`, `TARGET_NOT_FOUND`, `DUPLICATE_PENDING_REQUEST`, `ALREADY_COVERED`, `PENDING_REQUEST_LIMIT_EXCEEDED`, `BUNDLE_LIMIT_EXCEEDED`, `INVALID_COLUMNS`, `COLUMN_METADATA_UNAVAILABLE`, `CONSENT_REQUEST_NOT_FOUND`, `PRECONDITION_FAILED`, `WORKFLOW_MODE_MISMATCH`, `FOUR_EYES_SAME_APPROVER`, `GRANT_END_DATE_REQUIRED`, `GRANT_DURATION_EXCEEDS_APPROVER_LIMIT`, `JUSTIFICATION_TOO_SHORT`, `JUSTIFICATION_TOO_LONG`, `REQUEST_ALREADY_DECIDED`, `SELF_GRANT_SECRET_REFUSED`, `SELF_GRANT_EXCEEDS_CEILING`, `DECISION_NOT_PERMITTED`, `ACCESS_REQUEST_NOT_PENDING`, `INVALID_STATE`, `CONSENT_ON_ATTRIBUTE_SOURCE`, `CONSENT_NOT_EXTENDABLE`, `INDIVIDUAL_GRANT_REQUIRES_EXPIRY`, `INDIVIDUAL_GRANT_EXPIRY_IN_PAST`, `INDIVIDUAL_GRANT_EXCEEDS_MAXIMUM`, `INDIVIDUAL_GRANT_REQUIRES_FOUR_EYES`, `INDIVIDUAL_GRANT_RENEWAL_BY_GRANTEE`, `INDIVIDUAL_GRANT_RENEWAL_REQUIRES_CAMPAIGN`, `INDIVIDUAL_GRANT_DISABLED_FOR_REALM`, `INDIVIDUAL_GRANT_REQUIRES_JUSTIFICATION`, `INDIVIDUAL_GRANT_INDETERMINATE`, `SYNC_FAILED`, `GDPR_SUBJECT_SCOPE_UNRESOLVED`.");
        sb.AppendLine("- **MCP Tool Envelope Codes:** `TOOL_NOT_AVAILABLE`, `TOKEN_BUDGET_EXCEEDED`, `QUERY_TIMEOUT`, `EXECUTION_FAILED`, `INVALID_PARAMS`, `REQUEST_BLOCKED`.");
    }
}

# Parity gap and follow-up registry

Registry of the `PARITY-GAP-NNN` and `PARITY-FU-NNN` ids used by the nightly parity suite (`tests/Autheris.Tests.Parity`).
It is read by `ParityIsolationArchitectureTests` (every gap id used in parity sources needs a `### PARITY-GAP-NNN` heading here),
by `PendingReasons` (a matrix `Pending` reason must name a `### PARITY-FU-NNN` heading here) and by
`.github/scripts/parity-report.py` (links in the known-gaps report). It moved here from the retired implementation plan
`docs/plans/2026-10-23-plan-nightly-parity-tests.md` (see git history for the original plan).

## Gap drafts (PARITY-GAP-NNN)

Candidates from code reading; each is confirmed (or deleted) by the first run of the WP that covers it. Only confirmed ids may be used in `KnownGap`.

### PARITY-GAP-001
Capability: request validation. Channel: WebSQL. Input: `POST /api/v1/sql` with an empty body, `{`, `[]`, `{"sql":123}`, `{"sql":null}`, `{"sql":""}`, `{"sql":"   "}`, `null`, `{"sql":"SELECT 1","parameters":5}`. Observed: HTTP 400 with `{"error":"Invalid JSON payload."}` or `{"error":"Missing 'sql' query parameter in request body."}`; no `code`, and the `error` field holds the human message instead of a token (the governed-SQL errors, by contrast, carry `error` token plus stable `SQL_*` code). Expected: every 4xx carries a stable `code` (for example `INVALID_JSON`, `MISSING_REQUIRED_FIELD` from `ApiErrorCodes`). Issue draft: "WebSQL request-validation 400s have no stable error code". Found by: WP2 boundary sweep (`raw.*` cases). Earlier candidate wording (generic `BadRequest` for all WebSQL errors) is refuted: governed-SQL failures already return `SQL_SYNTAX_ERROR`, `SQL_POLICY_DENIED`, `SQL_CONSTRUCT_NOT_SUPPORTED`, `SQL_PROVIDER_ERROR`.
- Robin-100 (2026-10-23), hard failures kept red, never `KnownGap`: `Robin_30_FederatedUnknownSourceSameCode` (existence oracle: an unknown federated source answers `SQL_POLICY_VIOLATION` while a known but unreachable one answers `SQL_POLICY_DENIED`; draft issue: "Federated unknown source must answer the same 403 `SQL_POLICY_DENIED` as a denied one (no source-existence oracle)") and `Robin_Proactive_SetOperations|WebSql|mismatch` (502 `SQL_PROVIDER_ERROR` for a column-count mismatch in UNION; draft issue: "UNION/INTERSECT/EXCEPT with mismatching column counts must be a 4xx stable code, not a provider 502").
- Robin-100 (2026-10-23), hard failure kept red: `Robin_Proactive_RowNumberOverPartition|WebSql|masked` (`SELECT id, ROW_NUMBER() OVER (ORDER BY amount) FROM parity_masked`). Denied with 403, but the code is `SQL_POLICY_VIOLATION` where the designed code is `AGGREGATION_ON_MASKED_COLUMN` (window wrap, `AstSecurityVisitor.MaskGuards.cs` :436/:462). Guard order is ambiguous: the ORDER BY masked-reference guard (:75) can fire before the window aggregation scope. Draft issue: "A masked column in a window ORDER BY must answer one documented stable code (decide between `AGGREGATION_ON_MASKED_COLUMN` and `SQL_POLICY_VIOLATION`) and the guard order must be pinned by a test."

Fixed 2026-10-23 on fix/parity-gaps (#293): WebSQL request-validation 4xx bodies carry a stable code with a fixed message.


### PARITY-GAP-002
Observed (WP3). Capability: unsupported function for a dialect. Channel: WebSQL on a SQLite source. Input: `SELECT CAST(convert_timezone('UTC','Europe/Berlin', CAST(sold_at AS timestamp)) AS date) ... GROUP BY ...`. Observed: HTTP 501 `NotImplemented` with code `SQL_FUNCTION_UNSUPPORTED_DIALECT`, a 5xx. D-9 tolerates it as Unsupported and records it as an observation (JSONL `observation`, listed by `parity-report.py` under "Tolerated 501"). Expected (the ask): a 4xx (for example 422 with the same code), because a 5xx should mean a server fault and monitoring cannot tell the two apart. The capability itself is tracked by PARITY-GAP-019. This id is not used by any KnownGap; the observation stays visible until production answers with a 4xx.

Fixed 2026-10-23 on fix/parity-gaps (#308): `SQL_FUNCTION_UNSUPPORTED_DIALECT` answers 422 instead of 501; the parity harness keeps its tolerance for a catalogue-coded 501 (Unsupported, D-9) unchanged.


### PARITY-GAP-003
Capability: error contract. Channel: GraphQL. Input: unknown field/argument (`{ nope }`, `orderBy: [{ North: ASC }]`), unknown operation name, `mutation { nope }`, wrong literal type (`amount: { eq: "NaN" }`, `qty: { eq: "x" }`), variable coercion (`$v: Int` with `"abc"`), `in: [..., null]`. Observed: HTTP 400 `errors[]` with `message`, `locations`, no `extensions.code`. Expected: every error carries an `extensions.code` from a documented set (the sanitizer already emits codes for resolver errors). Issue draft: "GraphQL validation and variable-coercion errors have no extensions.code". 207 sweep cells.

Fixed 2026-10-23 on fix/parity-gaps (#294): every GraphQL validation, coercion and variable error carries `extensions.code` (`GRAPHQL_VALIDATION_FAILED`, `GRAPHQL_VARIABLE_INVALID`, `GRAPHQL_PARSE_FAILED`) with a fixed message in every environment.


### PARITY-GAP-004
Capability: error contract. Channel: REST `GET /api/v1/data/{domain}/{schema}/{table}`. Input: unknown column in `filter`/`orderBy`/`select`, malformed `orderBy`, `offset` above 100000, SQL text above 64000 characters, unknown table or domain (404), unterminated quote in `filter`. Observed: 400/404 with `{"error":"<message>"}`, no `code`; messages expose internal parameter names (`(Parameter 'intent')`, `'rawSql'`, `'request'`) and echo the submitted token. Expected: RFC 7807 problem bodies with a stable `code` from `ApiErrorCodes` and no internal parameter names. Issue draft: "REST data endpoint 4xx bodies lack a stable code and name internal parameters". 37 sweep cells.

Fixed 2026-10-23 on fix/parity-gaps (#295): REST data endpoint 4xx bodies carry a stable `code` (`INVALID_QUERY` and catalogue codes) with fixed messages.


### PARITY-GAP-005
Capability: string equality/LIKE with a literal operand. Channels: WebSQL and REST `filter` (parameters and GraphQL variables work). Input: literal strings `North'; DROP TABLE parity_sales; --`, `' UNION SELECT 1 --`, `/* c */ North` and `back\slash`, in `region = '...'`, `note = '...'`, `note LIKE '...'` (quotes doubled correctly). Observed: HTTP 400 `SQL_SYNTAX_ERROR` "Invalid SQL syntax." although the literal is well-formed. Strings with a quote but without `--`, `/*` or a backslash (`O'Brien`, `' OR '1'='1`) work. Expected: a quoted literal is data whatever it contains (or the rejection is a documented hardening with its own code). Issue draft: "Literals containing comment markers or backslash rejected as SQL syntax errors". 20 sweep cells.

Fixed 2026-10-23 on fix/parity-gaps (#296): a string literal with a comment marker or backslash is a documented rejection: 400 `SQL_LITERAL_NOT_PERMITTED` on WebSQL and REST; parameters and GraphQL variables remain the supported path.


### PARITY-GAP-006
Capability: typed date literal. Channel: WebSQL. Input: `SELECT id FROM parity_sales WHERE sale_date = DATE '2024-02-29'` (same for `TIMESTAMP '...'`). Observed: HTTP 422 `SQL_CONSTRUCT_NOT_SUPPORTED`. Expected: the ANSI typed literal is accepted and matches row 5, or the limitation is documented. Issue draft: "WebSQL does not support DATE/TIMESTAMP typed literals".

Fixed 2026-10-23 on fix/parity-gaps (#297): DATE and TIMESTAMP typed literals are accepted; on SQLite the value is bound and compared as ISO text.

### PARITY-GAP-007
Capability: date comparison via cast. Channel: WebSQL on SQLite. Input: `SELECT id FROM parity_sales WHERE sale_date = CAST('2024-02-29' AS DATE) ORDER BY id` (column holds ISO text). Observed: HTTP 200 with zero rows; `sale_date = '2024-02-29'` returns row 5. Expected: row 5 (the cast yields a date comparable to the column). Issue draft: "WebSQL CAST(... AS DATE) comparison on a SQLite text date column returns no rows".

Fixed 2026-10-23 on fix/parity-gaps (#298): CAST(text AS DATE) compares as a calendar date on a text date column.

### PARITY-GAP-008
Capability: filter equality on a DATE column. Channel: GraphQL (`default_main_parity_sales(where: { sale_date: { eq: "2024-02-29" } })`, variable and literal). Input: `2024-02-29`, `2024-03-31`, `2024-12-31`. Observed: HTTP 200 with an empty list; the same filter via WebSQL and REST returns rows 5, 6 and 10 (the column type maps to `AutherisDateTimeFilter`). Expected: the same rows on every channel. Issue draft: "GraphQL date equality on a DATE column returns no rows". 6 sweep cells.

Fixed 2026-10-23 on fix/parity-gaps (#299): a GraphQL date column compares as a calendar date on every channel.

### PARITY-GAP-009
Capability: equality with null. Channel: GraphQL. Input: `{ eq: null }` and variable `null` on any column. Observed: HTTP 200 with `errors[0].extensions.code = INVALID_QUERY` ("cannot be null"), `data: null`; WebSQL (`= NULL`) and REST accept it and return zero rows. Expected: one documented behaviour on all channels (zero rows per SQL three-valued logic, or a stable 4xx everywhere). Issue draft: "GraphQL rejects eq: null while WebSQL/REST accept it". 16 sweep cells.

Fixed 2026-10-23 on fix/parity-gaps (#300): eq: null is a three-valued-logic comparison (zero rows) on every channel.

### PARITY-GAP-010
Capability: paging parameters. Channel: REST. Input: `limit=-1`, `offset=-1`, `limit=0`. Observed: HTTP 200; negative values are ignored (default page of 50 rows from offset 0) and `limit=0` returns the default page instead of zero rows. Expected: negative values rejected with a stable 4xx, `limit=0` returns zero rows. Issue draft: "REST silently ignores negative limit/offset and treats limit=0 as default". 3 sweep cells.

Fixed 2026-10-23 on fix/parity-gaps (#301): limit=0 returns zero rows; a negative limit or offset is 400 `INVALID_QUERY`.

### PARITY-GAP-011
Capability: paging. Channel: GraphQL. Input: `first: 0`. Observed: HTTP 400 `QUERY_TOO_COMPLEX` (cost 110000: the list is costed as unbounded). Expected: zero rows, as `LIMIT 0` on WebSQL. Issue draft: "GraphQL first: 0 is costed as an unbounded list". 1 sweep cell.

Fixed 2026-10-23 on fix/parity-gaps (#302): first: 0 returns zero rows.

### PARITY-GAP-012
Capability: range filter on a DATE column. Channel: GraphQL (`default_main_parity_sales(where: { sale_date: { gte, lt, lte } })`). Input: `gte: "2024-02-29", lt: "2024-03-31"` and `gte: "2024-02-29", lte: "2024-03-31"`. Observed: HTTP 200 with only row 6 (2024-03-31) for both; row 5 (2024-02-29) is missing. The literal behaves like `2024-02-29 00:00:00` compared as text with the stored `2024-02-29` (same root cause as PARITY-GAP-008). Expected: rows 5 (half-open) and 5, 6 (inclusive), as WebSQL returns. Issue draft: "GraphQL gte/lt/lte on a DATE column is off at the boundary day". Found by: Robin `Robin_Proactive_DateRangeBoundsAndLeapDay`, 2 cells.

Fixed 2026-10-23 on fix/parity-gaps (#303): GraphQL date range filters compare as calendar dates.

### PARITY-GAP-013
Capability: group by a date part in WebSQL (Robin user report). Channel: WebSQL on a SQLite source. Input: `SELECT EXTRACT(YEAR FROM sale_date) ... GROUP BY EXTRACT(YEAR FROM sale_date)`, `year(sale_date)`, `date_trunc('year', sale_date)`, `EXTRACT(MONTH ...)`. Observed: `EXTRACT` HTTP 422 `SQL_CONSTRUCT_NOT_SUPPORTED`; `year()`, `date_part()`, `date_trunc()` HTTP 403 `SQL_POLICY_VIOLATION` ("rejected by the gateway security policy", no hint that the function is not allowlisted for the dialect). Only `strftime('%Y', sale_date)` works. Expected: the standard `EXTRACT`/`year()` or a documented portable date-part function groups by year on every dialect, and a rejection names the reason with a specific code. GraphQL `timeBuckets` already works. Issue draft: "WebSQL has no portable date-part grouping on SQLite (EXTRACT 422, year/date_trunc 403)". 5 cells (`Robin_Proactive_GroupByYearWebSql` x3, `Robin_Proactive_GroupByYearAndMonthWebSql`, `Robin_112_DashboardRevenuePerRegionAndMonth`).

Fixed 2026-10-23 on fix/parity-gaps (#304): EXTRACT, year/month/day..., date_part and date_trunc work on SQLite in bound mode.

### PARITY-GAP-014
Capability: required filter column (#163), bulk export. Channel: `POST /api/v1/export/arrow?table=default.main.parity_scoped` without the required filter. Observed: HTTP 400 ProblemDetails (`title` "A required filter column was not constrained ...") without a `code` member. Expected: stable `code` `REQUIRED_FILTER_COLUMN_MISSING` as on WebSQL, GraphQL list and REST. Issue draft: "Arrow export required-filter 400 has no stable code". 1 cell.

Fixed 2026-10-23 on fix/parity-gaps (#305): the Arrow export answers a missing required filter column with HTTP 400 `REQUIRED_FILTER_COLUMN_MISSING`, the same status and code as the JSON path.


### PARITY-GAP-015
Capability: required filter column (#163), aggregation. Channel: GraphQL `default_main_parity_scoped_aggregate` without a `where`. Observed: `errors[0].extensions.code = REQUIRED_FILTER_MISSING`; the list field and the other channels use `REQUIRED_FILTER_COLUMN_MISSING`. Expected: one code for the same condition on every channel. Issue draft: "GraphQL aggregate uses REQUIRED_FILTER_MISSING, every other path REQUIRED_FILTER_COLUMN_MISSING". 1 cell.

Fixed 2026-10-23 on fix/parity-gaps (#306): GraphQL aggregation answers `REQUIRED_FILTER_COLUMN_MISSING`, like the other channels.


### PARITY-GAP-016
Capability: required filter column (#163, #236), federated read. Channel: WebSQL `SELECT s.id FROM default.main.parity_scoped s JOIN second.main.parity_sales b ON s.id = b.id` (no filter). Observed: HTTP 403 `{"error":"Forbidden","message":"The SQL statement was rejected by the gateway security policy."}` with no `code`. Expected: HTTP 400 `REQUIRED_FILTER_COLUMN_MISSING`, as the single-source read answers. Issue draft: "Federated required-filter violation is a generic 403 without code". 1 cell.

Fixed 2026-10-23 on fix/parity-gaps (#307): a federated read without the required filter answers 400 `REQUIRED_FILTER_COLUMN_MISSING`.


### PARITY-GAP-017
Capability: federated join with a column predicate (#131 bound parameters, #236). Channel: WebSQL, sources `default` and `second`, `AllowedDataSources` listing both, cross-source enabled. Input: `... FROM default.main.parity_sales a JOIN second.main.parity_sales b ON a.id = b.id WHERE a.region = @region` (also literal `a.region = 'North'`, `a.id = 1`, `b.qty > 1`, `IN (@ids)`). Observed: HTTP 403 `SQL_POLICY_VIOLATION` for every column predicate (a join without a `WHERE`, or with `WHERE 1 = 1`, succeeds). Expected: the predicate is applied (4 rows for `region = 'North'`). UNVERIFIED: reproduce in `FederatedVirtualFilterWebApiFixture` before filing. Evidence: the parity catalog registration was aligned with that fixture (TableId on the columns, `IsActive`, `AllowedDataSources`, cross-source enabled) and the 403 persists. Issue draft: "Cross-source join with a column predicate is rejected as SQL_POLICY_VIOLATION". 2 cells (`Robin_131_FederatedQueryWithBoundParameter`, `Robin_163_RequiredFilterSatisfied` federated).

Fixed 2026-10-23 on fix/parity-gaps (no issue): federated predicate parameters (#131/#236) were rejected by the reserved-name check; planned reads now accept only planner pushdown names `^p_pd_[0-9]{1,4}(_[0-9]{1,4})?$`, and the federated required filter is judged by constraint semantics.


### PARITY-GAP-018
Capability: federated join projection. Channel: WebSQL, same setup as PARITY-GAP-017, no predicate. Input: `SELECT a.product, COUNT(*) n, SUM(b.amount) total FROM default.main.parity_sales a JOIN second.main.parity_sales b ON a.id = b.id GROUP BY a.product`; also `SELECT b.amount, a.qty, a.region ... ORDER BY a.id`. Observed: HTTP 200, the join keys are correct but every other selected column of both sides is NULL (`SUM(b.amount)` null, `COUNT(b.amount)` 0); the same columns read single-source (`SELECT amount FROM second.main.parity_sales`) return values. A silent wrong result; Expected: `Gadget` 2 / 400.00, `Widget` 2 / 150.50. UNVERIFIED: reproduce in `FederatedVirtualFilterWebApiFixture` before filing. Evidence: after aligning the catalog registration with that fixture (TableId on the columns, `IsActive`) `SELECT a.product, b.amount FROM default.main.parity_sales a JOIN second.main.parity_sales b ON a.id = b.id` still returns NULL for both columns. Issue draft: "Federated WebSQL join returns NULL for all non-key columns". 1 cell.

Fixed 2026-10-23 on fix/parity-gaps (no issue): the staged projection of a federated join is now derived from the AST.


### PARITY-GAP-019
Capability: time zone conversion before grouping by local day (#130). Channel: WebSQL on a SQLite source. Input: `SELECT CAST(convert_timezone('UTC','Europe/Berlin', CAST(sold_at AS timestamp)) AS date) d, COUNT(*) ... GROUP BY ...`. Observed: HTTP 501 `SQL_FUNCTION_UNSUPPORTED_DIALECT` (a 5xx, tolerated by D-9 as Unsupported). GraphQL `timeBuckets` with `timeZone` returns the right local days. Expected: same days as GraphQL, or a documented 4xx; verify on PostgreSQL/SQL Server in the dialect job (WP4). Issue draft: "convert_timezone unsupported on SQLite sources (501)". 1 cell.

Fixed 2026-10-23 on fix/parity-gaps (#308): convert_timezone is no longer advertised on SQLite: documented 403 SQL_POLICY_VIOLATION.

### PARITY-GAP-020
Capability: empty `IN` list. Channel: WebSQL. Input: `SELECT id FROM parity_sales WHERE region IN () ORDER BY id`. Observed: HTTP 400 `SQL_SYNTAX_ERROR` "Invalid SQL syntax." (stable code, but the message does not name the construct); GraphQL `region: { in: [] }` answers HTTP 200 with zero rows. Expected: either the same zero rows on both channels (an empty list matches nothing) or a rejection whose message names the empty `IN` list. Issue draft: "WebSQL empty IN () is a generic syntax error while GraphQL returns zero rows". 1 cell (`filter_in_empty`, WebSQL; the cell asserts the documented rejection with a message naming `IN`, so the gap closes when either side is aligned and the matrix is updated).

Fixed 2026-10-23 on fix/parity-gaps (#309): empty IN () yields zero rows (NOT IN () all rows) on every channel.

### PARITY-GAP-021
Capability: aggregate function invalid for the column type. Channel: WebSQL on a SQLite source. Input: `SELECT SUM(product) AS v FROM parity_sales` (0), `AVG(sale_date)` (2024.33), `SUM(is_return)` (3), `MIN(is_return)`, `SUM(sold_at)`, `AVG(sold_at)`, `AVG`/`SUM` over text, date, timestamp and boolean columns, also grouped and filtered. Observed: HTTP 200 with a value made by SQLite type coercion. GraphQL answers every one of these with a stable HTTP 200 `errors[0].extensions.code = AGGREGATION_INVALID_FUNCTION_FOR_TYPE` ("The aggregate function is not valid for the column type."). Expected: the same stable 4xx on both channels (and not a provider error on the other dialects, which is checked by the dialect job). Issue draft: "WebSQL accepts SUM/AVG over non-numeric columns on SQLite while GraphQL rejects them". 17 cells (3 matrix cells `agg_sum_text`, `agg_avg_date`, `agg_sum_bool`; 14 pairwise cells of the default seed).

Fixed 2026-10-23 on fix/parity-gaps (#310): an aggregate invalid for the column type is the documented rejection on WebSQL and GraphQL: 400/`AGGREGATION_INVALID_FUNCTION_FOR_TYPE`.


### PARITY-GAP-022
Observed (WP6). Capability: advertised SQL functions that WebSQL rejects. Channel: WebSQL on a SQLite source. Input: `SELECT LEFT(product, 3) AS v FROM parity_sales WHERE id = 1`, `SELECT RIGHT(product, 3) ...`, `SELECT EXTRACT(YEAR FROM sold_at) AS v ...`; all three names are in `SqlFunctionAllowlists.Sqlite`. Observed: `left`/`right` HTTP 400 `SQL_SYNTAX_ERROR` ("Invalid SQL syntax."), `extract` HTTP 422 `SQL_CONSTRUCT_NOT_SUPPORTED`. Expected: an advertised function is callable once (`Widget` -> `Wid`/`get`, `2023`), or it is removed from the allowlist. `extract` likely shares the root cause of PARITY-GAP-013 (EXTRACT is not supported on SQLite). Issue draft: "SQLite allowlist advertises left, right and extract but WebSQL rejects them".

Fixed 2026-10-23 on fix/parity-gaps (#311): left and right are removed from the allowlists (documented 400 SQL_SYNTAX_ERROR, LEFT/RIGHT are join keywords); extract works.

<!-- WP-R1 begin -->
### PARITY-GAP-030
Observed (Robin WP-R1, R61 `Robin_Proactive_LikePrefix`). Capability: REST filter translator, OData `startswith` function syntax (the translator accepts `like`, which passes). Channel: REST on a SQLite source. Input: `GET /api/v1/data/default/main/parity_sales?select=id&filter=startswith(note,'emoji')&orderBy=id&limit=100`. Expected: 200 with the single row whose note starts with `emoji`, as on WebSQL and GraphQL. Actual: 400 `INVALID_QUERY`.

Fixed 2026-10-23 on fix/robin-gaps (#323): REST `startswith`, `endswith` and `contains` are rewritten to an escaped `LIKE ... ESCAPE '!'` (a backslash cannot be the escape character: the SQL token policy rejects it in every literal).

### PARITY-GAP-033
Observed (Robin WP-R1, R49 `Robin_Proactive_IsNullAmount`, R50 `Robin_Proactive_IsNotNullRegion`, R55 `Robin_Proactive_NullBoolIsReturn`). Capability: REST filter translator, `eq null` / `ne null` syntax (the translator accepts `is null` / `is not null`, which pass). Channel: REST on a SQLite source. Input: `filter=amount eq null`, `filter=region ne null`, `filter=is_return eq null`. Expected: 200 with the rows where the column is NULL (or NOT NULL), as on WebSQL (`IS NULL`) and GraphQL (`isNull`). Actual: 200 with zero rows in all three cases.

Fixed 2026-10-23 on fix/robin-gaps (#324): REST `eq null` / `ne null` are `IS NULL` / `IS NOT NULL`; the Boundary oracle expects that for the Rest channel (WebSQL and GraphQL keep the three-valued `eq: null`, #300).

### PARITY-GAP-034
Observed (Robin WP-R1, R41 `Robin_Proactive_GroupByQuarter`). Capability: GraphQL `QUARTER` time bucket. Channel: GraphQL on a SQLite source. Input: `timeBuckets: [{ column: sale_date, bucket: QUARTER }]` with a COUNT aggregate. Expected: 8 groups keyed by the first day of the quarter. Actual: HTTP 200 with GraphQL error `AGGREGATION_RESULT_TYPE_MISMATCH`, no data.

Fixed 2026-10-23 on fix/robin-gaps (#325): the SQLite QUARTER bucket is the first day of the quarter (same key shape as MONTH).

### PARITY-GAP-035
Observed (Robin WP-R1, R44 `Robin_130_HourBucketBerlinWinterSummer`). Capability: GraphQL `HOUR` time bucket with `timeZone`. Channel: GraphQL on a SQLite source. Input: `where: { id: { in: [1, 8] } }, timeBuckets: [{ column: sold_at, bucket: HOUR, timeZone: "Europe/Berlin" }]`. Expected: local hours 11 (winter, CET) and 17 (summer, CEST). Actual: 11 and 16: the summer-time offset is not applied to the hour bucket.

Fixed 2026-10-23 on fix/robin-gaps (#326): the SQLite HOUR bucket with a time zone uses DST-aware UTC offset arms generated from the allowlisted zone.
<!-- WP-R1 end -->
<!-- WP-R2 -->
### PARITY-GAP-050
Observed (Robin-100 WP-R2, R78 and R79). Capability: federated join chain. Channel: WebSQL. Input: a join of a default-source table to a default-source dimension table followed by a join to the `second` source (`a JOIN default.main.parity_regions r ON ... JOIN second.main.parity_sales b ON ...`). Expected: 200 with the four overlapping rows. Actual: 400 `SQL_SYNTAX_ERROR`. The same chain with the `second` join first and the default-source dimension join last returns 200 with the four rows.

Fixed 2026-10-23 on fix/robin-gaps (#327): same-source subtrees are matched on the qualified table identity and alias, and a subtree read no longer passes its SELECT as a connector predicate filter.

<!-- WP-V2a begin -->
### PARITY-GAP-051
Observed (Robin-100 v2-11, `Robin_Proactive_NotInWithNullIsEmpty`). Capability: GraphQL `nin` filter with a null list member. Channel: GraphQL on a SQLite source. Input: `where: { region: { nin: ["North", null] } }`. Expected: 200 with zero rows (three-valued logic, as WebSQL `NOT IN ('North', NULL)`). Actual: 200 with rows.

Fixed 2026-10-23 on fix/robin-gaps (#328): a `nin` list with a null member renders `1 = 0` (three-valued logic, never wider).

### PARITY-GAP-052
Observed (Robin-100 v2-14, `Robin_318_IntVariablesFirstOffset`, issue #318). Capability: GraphQL `first` / `offset` supplied as `Int` variables. Channel: GraphQL on a SQLite source. Input: `query($f: Int, $o: Int)` with (5, 10), (null, null) and (0, null). Expected: 200 with ids 11-15, ids 1-18 and zero rows. Actual: HTTP 400 `GRAPHQL_VALIDATION_FAILED` in all three cases.

Fixed 2026-10-23 on fix/robin-gaps (#318): `first` / `offset` as `Int` variables (null, zero, values) are priced from the coerced runtime value and reach the tree builder; the validation-phase cost rule no longer answers them with QUERY_TOO_COMPLEX.

### PARITY-GAP-053
Observed (Robin-100 v2-15, `Robin_319_EmptyLogicalMembers`, issue #319). Capability: GraphQL `or` with an empty object member. Channel: GraphQL on a SQLite source. Input: `where: { or: [{}, { region: { eq: "North" } }] }`. Expected: 200 with all 18 rows (`{}` is true). Actual: 200 with the North rows only.

Fixed 2026-10-23 on fix/robin-gaps (#319): an empty `or` member makes the whole `or` neutral; null members are rejected.

### PARITY-GAP-054
Observed (Robin-100 v2-17, `Robin_302_OffsetBoundaryAndFirstZero`, issue #302). Capability: row offset above the cap. Channel: REST on a SQLite source. Input: `offset=10001&limit=10` on `parity_big`. Expected: 400 `INVALID_QUERY`, as on GraphQL. Actual: HTTP 200 with zero rows.

Fixed 2026-10-23 on fix/robin-gaps (#302, REST part): the REST offset cap defaults to 10000 (equal to the GraphQL cap) and the setting must be 1-10000000. The GraphQL part is WP-G.

### PARITY-GAP-056
Observed (Robin-100 v2-10 `Robin_Proactive_TypeMismatchStableCode` and v2-18 `Robin_Proactive_MalformedFilterStableCode`). Capability: stable code for a malformed REST filter (same root cause, cf. #313). Channel: REST on a SQLite source. Input: `filter=region eq` (dangling operator) and `filter=(region eq 'North'` (unbalanced parenthesis). Expected: 400 `INVALID_QUERY` (as for `nope(region)` and for REST paging). Actual: 400 `SQL_SYNTAX_ERROR`.

Fixed 2026-10-23 on fix/robin-gaps (#329): a REST filter that fails the parser answers 400 `INVALID_QUERY` with the fixed message (REST never answers `SQL_SYNTAX_ERROR`).

### PARITY-GAP-057
Observed (Robin-100 B3, `Robin_39_PageAboveCapIsRejectedOrSignalled`). Capability: GraphQL page size above the allowed limit. Channel: GraphQL on a SQLite source. Input: `first: 100000` on `parity_big` (v2 B3) and `first: -1` on the sales list (R90, `Robin_Proactive_NegativeLimitRejected`). Expected: `INVALID_QUERY` (`GraphQlTreeBuilder`: "The page size must be between 0 and MaxAllowedLimit"; REST answers `INVALID_QUERY`). Actual: HTTP 400 `GRAPHQL_VALIDATION_FAILED` (the sanitizer maps both to the generic validation code, so GRAPHQL_VALIDATION_FAILED is not the designed code for page-size violations; it is only the designed code for type/schema errors such as `first: "10"`).

Fixed 2026-10-23 on fix/robin-gaps (#330): an out-of-range `first` / `offset` is INVALID_QUERY with the fixed page-range message, not a cost error; the production shield passes only that exact constant.
<!-- WP-V2a end -->

<!-- products start -->

### PARITY-GAP-071
Observed (data products, `DataProductParityTests` P1, P2, P6, P13). Capability: read of a data product. Channel: GraphQL. Input: `{ products_t_<hash>_parity__<name>(first: 1000) { id region amount } }` for a loaded, granted product. Observed (code reading): the GraphQL schema is built from the catalog tables of the configured data sources and has no routing of the reserved `products` source (`ProductSource`), so the product is no root field and the document is rejected. Expected: the product is readable like on WebSQL, REST, Trino and MCP, with the same columns, masking state and rows. The deny and security cells of the same rows (P3, P4, P5, P7, P12) hold today because nothing is readable; they carry no gap. Issue: #1656. Status: confirmed in parity run 47669163677 (P13 answers `GRAPHQL_VALIDATION_FAILED`).

### PARITY-GAP-072
Observed (data products, `DataProductParityTests` P1, P2, P6, P13). Capability: read of a data product. Channel: OData. Input: `GET /odata/products/t_<hash>/parity__<name>?$select=id,region,amount&$orderby=id` for a loaded, granted product. Observed (code reading): the OData entity set route has no routing of the reserved `products` source and falls back to the default SQL source, so the product is not found. Expected: the product is readable like on WebSQL, REST, Trino and MCP. The security cells of the same rows hold today because nothing is readable; they carry no gap. Issue: #1656. Status: confirmed in parity run 47669163677 (P13 answers 403 `SQL_POLICY_VIOLATION`).

### PARITY-GAP-073
Observed (CI run 47648012769, all product cells failed in fixture init with "No service for type ProductLoadService has been registered"). Capability: the host wires the governed table cache and the data product loading (`P0_host_wires_product_loading`). Channel: Host. Input: a host started with `Gateway:TableCache:Enabled=true`. Expected: `ProductLoadService`, `IProductResultRouter` and the table cache are registered. Actual: `GatewayServiceCollectionExtensions.AddGatewayInfrastructure` reads the configuration through `ImplementationInstance` of the `IConfiguration` descriptor, which `WebApplicationBuilder` registers with a factory, so `AddGovernedTableCache` and `AddProductLoading` never run in a real host. The fixture registers them itself until the issue is fixed. Issue: #1645. Remove the workaround in `ParityProductHostFixture` and this gap together with the fix.

### PARITY-GAP-074
Observed (CI run 47649372910, every product load in fixture init failed with `PRODUCT_LOAD_FAILED`, host log `SqlCostExceededException`). Capability: load of a data product without explicit limits (`P0_default_limits_product_loads`). Channel: Host. Input: a view product with `Limits` unset (`MaxRows` 0), `SELECT id FROM default.public.parity_sales`, load mode schedule. Expected: the product loads. Actual: `FederationProductQueryRunner` runs the definition with `RowLimit = HardMaxRows` (1,000,000) when `MaxRows` is 0 and `SqlTransports.ProductLoad` is cost-metered, so the estimate (0.5 per row) exceeds `Gateway:WebSql:Cost:MaxStatementCost` (10000 on the parity host). Issue: #1646. The fixture sets `MaxRows` 100 on every product until the issue is fixed; remove that workaround and this gap together with the fix.

### PARITY-GAP-075
Observed (code reading, confirmed by the CI sync rejection `PROCEDURE_POLICY_REJECTED` of the P11 declaration). Capability: a write procedure exposed as a data product (`P11_procedure_declared_write_with_a_write_execute_grant`). Channels: REST and MCP. Input: a `mode: write`, `kind: procedure` declaration over a PostgreSQL stored procedure. Expected: REST `POST /api/v1/procedures/{name}` and MCP `call_procedure` run it with an execute-write grant. Actual: `ProcedureConnectionProvider.CheckAdmission` admits only table-valued functions on PostgreSQL ("PostgreSQL procedure endpoints support table-valued functions only") while `ProcedureInvoker.ExecuteWriteAsync` runs `ProcedureKind.Procedure` only, so a write procedure product cannot be declared on PostgreSQL; the product host of this suite has no SQL Server. Issue: #1654 ("Write procedure products cannot be declared on PostgreSQL"). Remove the gap once a PostgreSQL write path exists or the cell moves to a SQL Server host.

### PARITY-GAP-076
Observed (CI runs 47654 and 47666716856; stage-1 frames `GovernedSqlRewriter.RewriteCoreAsync` line 636 via `GovernedSqlExecutor` line 421; the load fails with `WebSqlTableDeniedException`, host log `identity.groups_unresolved: Group resolution unavailable (fail-closed)`). Capability: load of a view product over a SQL source (`P0_definer_loads_without_base_grant`, and every non-Security row that needs a loaded view: P1, P2, P6, P8, P13 on WebSQL, REST, Trino and MCP). Channel: Host. Input: a view product over `default.public.parity_sales`, row limit set, table cache registered. Expected: the load succeeds (the definer decision of `FederatedDuckDbExecutionService.AuthorizeDefinerTables` skips the base consent). Actual: `GovernedSqlRewriter` (lines 619-636) reuses a planned decision only when `EvaluatedByPdp` is true and `EvaluatedAsProductDefiner` is false, so the definer decision is never reused and `DecideTableAsync` asks the decision point for the principal `product:<id>`; that principal has no group-resolution state, so the decision point fails closed (GROUPS_DEGRADED, `AccessDecisionPoint.cs` lines 180-190) and the read is denied. A consent of the definer principal does not help. Issue: #1653. The Security rows P4, P5 and P7 need loaded data, cannot carry a gap (SEC-PAR-05a) and stay red until the issue is fixed; P3 and P12 deny without a load and stay meaningful.

### PARITY-GAP-077
Observed (CI run 47666716856). Capability: read procedure product with an execute grant (`P10_procedure_declared_read_with_an_execute_grant`). Channels: REST and MCP. Input: `POST /api/v1/procedures/p10_sales_by_region` / MCP `call_procedure` with `p_region` North, a grant with Clear rules on all outputs, outputs declared in `cleared_columns`. Expected: 7 rows with clear `id`, `region` and `qty`. Actual: 7 rows, every column masked (`{"id":null,"region":"***","qty":null}`) on both channels. Issue: #1655.

<!-- products end -->

### Observed server errors and leaks (SEC-PAR-05, not gaps)

These cases are a 5xx or leak internals. They are never a `KnownGap`: they live in the data row list `BoundaryKnownGapData` (kind `ObservedServerError`), are excluded from `Boundary_Case`/`Invariant_NoServerError`, and run in `Invariant_ObservedServerErrors`, where they fail hard until production is fixed. Owner decision needed (fix, or accept and document). Ids are `<slot>.<column>.<value id>`; `none` = no column.

- Data products, HTTP 500 on WebSQL (`INTERNAL_ERROR`) and Trino (`GENERIC_INTERNAL_ERROR`) when a product read fails its read-time load (`ProductLoadException` is unmapped). `DataProductParityTests.P13_onDemand_expiry_and_reload` on WebSql/Trino fails hard until #1651 is fixed.

- WebSQL, HTTP 502 `SQL_PROVIDER_ERROR` (18 cases): unknown identifier reaching the provider. `ORDER BY "<key>"` for every key that is not a column (`North`, `north`, ` North`, `O'Brien`, `'`, `"`, `back\slash`, `50%`, `under_score`, emoji, unicode, bidi, `SELECT * FROM x`, `' OR '1'='1`, empty string, 1 KiB of `a`, a single `N`) and `SELECT id FROM parity_sales WHERE nope = 1` (`raw.none.unknown_column`). Expected: 4xx with a stable code (unknown column), as WebSQL already does for an unknown table (403 `SQL_POLICY_DENIED`).
- REST, HTTP 500 ProblemDetails "The request could not be processed." without code (12 cases): non-integer or out-of-range `limit`/`offset` (`abc`, empty, `1.5`, `1e3`, `0x10`, `2147483648`, `9223372036854775808`, duplicate `limit=1&limit=2`). Expected: 400 with a stable code (binding failure).
- GraphQL, leak of exception type names in error messages (18 cases, SEC-PAR-07): `InvalidGraphQLRequestException: Invalid JSON document.` (empty body, `{`), `...: Request must contain either a query...` (`query: null`, empty query), `...: Invalid 'variables' value`; `FormatException: One of the identified items was in an invalid format.` (variable `2147483648`/`9223372036854775807` for `Int`); `InvalidFormatException: The value ... is not ...` (`2147483648` or `9223372036854775808` as `offset`, `eq` literals above Int64 on `id`/`qty`/`amount`, decimal above Decimal range); `SqliteException: SQLite Error 1: 'LIKE or GLOB pattern too complex'` (`contains` with a 64 KiB pattern, `like.note.str.len64k`): an engine message through the GraphQL error. Expected: fixed messages with a code and no type or engine names.

Fixed 2026-10-23 on fix/parity-gaps (#312 WebSQL, #313 REST, #314 GraphQL): WebSQL unknown identifiers are 403 `SQL_POLICY_DENIED` (18), REST non-integer or out-of-range paging is 400 `INVALID_QUERY` (12), GraphQL answers a stable code with a fixed message and no type names (18; an `Int` variable beyond Int32 is `GRAPHQL_VARIABLE_INVALID`). The cases run in the normal sweep; `BoundaryKnownGapData` is empty.


### Follow-ups (PARITY-FU-NNN, deferred work, not gaps)

A matrix `Pending` reason is either `inexpressible: <reason>` (the channel cannot state the capability) or names one of these ids. `Matrix_PendingReasonsAreInexpressibleOrFollowUp` fails closed on any other text or an unknown id.

### PARITY-FU-001

*Status: Completed 2026-11-01 in PR #436.*


MCP channel driver. Implemented via Streamable HTTP (`/mcp` endpoint) in `McpChannel` and `RobinClient.McpAsync`. The matrix delegates SQL or GraphQL requests to the respective MCP tools (`query_sql` and `query_graphql`). The 36 MCP cells are now verified: 34 cells are `Supported`/`Unsupported` and execute against the parity host (smoke count/sum and matrix suites pass); the 2 inexpressible cells (`group_date_part_standard_sql`, `group_expression`) remain marked `Pending(inexpressible)`. Fixed MCP target table resolution for `_aggregate` root fields in `CatalogGraphQlMap`, registered keyset connection error codes in `ErrorSanitizingFilter`, and ensured key definitions in `ParityHostFixture`.

### PARITY-FU-002

*Status: Completed 2026-11-02.* Implemented via isolated ephemeral hosts (`IsolatedParityHost`) with dedicated temporary SQLite databases and test seeds. Swept 9 mutation root fields (`SpecGraphQlMutationTests`) and verified subscription introspection, minimal valid generation, HTTP transport rejection, and WebSocket `graphql-transport-ws` connection/ack lifecycle (`SpecGraphQlSubscriptionTests`).

Mutations and subscriptions of the GraphQL schema are not swept by block F (WP6): a mutation changes the shared seed and a subscription needs a transport. The sweep reports their count (9 mutations, 1 subscription on the parity host). Work: call each mutation against an isolated copy of the seed (own host fixture per mutation class) with generated minimal values and assert success or a stable 4xx; drive the subscription over the websocket transport.


### PARITY-FU-003

Provider message variants of the set-operation column-count error (reduced from "wildcard operands"). #321 rejects a set operation with unequal column counts in the AST and classifies the provider error by code (SQL Server 205, Oracle ORA-01789, PostgreSQL SQLSTATE 42601, SQLite, DuckDB and Databricks message tokens), so a `*` operand answers 400 `SQL_SYNTAX_ERROR` instead of 502. Work: a container-dialect cell (`wildcard_mismatch` on PostgreSQL, SQL Server, Oracle) confirming each provider code; a code the classifier does not know stays the sanitized 502.

## Adding a Robin case (new issue from rgruebel)

1. Reproduce the report as an end-user request (WebSQL text with `@name` parameters, GraphQL document with variables, or a REST query string) and compute the expected rows by hand from the seed literals; add the literal to `ParityExpected` (and a LINQ check to `ParitySeed_ExpectedValuesMatchRows`) when the seed has no value for it. Extend `ParitySeed`/`ParityHostFixture` only when the scenario needs data or catalog metadata the host lacks.
2. Add one `[ParityFact]`/`[ParityTheory]` method `Robin_<issue>_<slug>` to `tests/Autheris.Tests.Parity/Robin/RobinScenarios.cs` (`Robin_Proactive_<slug>` when there is no issue), with the issue number in the name, run through `Run(channel, capability, body, variant)` on the issue's channel plus the sibling channels, and assert the exact rows (`RowsShouldBe`, `IdsShouldBe`) or a stable rejection (`Rejected(code)`). Not only "no 5xx": every response already passes `NoServerError`/`NoLeak`.
3. Run `AUTHERIS_PARITY_RUN=1 dotnet test tests/Autheris.Tests.Parity -c Release -p:AutherisIncludeTestAuth=true --filter "FullyQualifiedName~Robin"`. A functional deviation gets a `PARITY-GAP-NNN` draft in section 5 and an entry in `RobinKnownGaps` (key `Method|Channel|Variant`); the cell then reports `gap` and turns red with "is fixed" once production is fixed. A 5xx, a leaked internal or a succeeded denied request is never a gap (SEC-PAR-05): report it and keep it failing.
4. Update the baseline (`parity-report.py ... --update-baseline`) so the new passing cells are guarded against regression.

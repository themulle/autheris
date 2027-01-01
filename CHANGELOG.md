# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> **Releases before 1.8.0 were reconstructed.** The entries for 1.0.0 through 1.7.0 were written after the fact; their headings carry reconstructed dates, not release dates, and the work they list may have landed later than stated. The repository history starts on 2026-10-04. The tag (commit) dates are authoritative:
>
> | Version | Tag date |
> |---|---|
> | 1.0.0 | 2026-10-05 |
> | 1.1.0 | 2026-10-08 |
> | 1.2.0 | 2026-10-19 |
> | 1.3.0 | 2026-10-23 |
> | 1.4.0 | 2026-10-26 |
> | 1.5.0 | 2026-10-26 |
> | 1.6.0 | 2026-10-30 |
> | 1.7.0 | 2026-11-02 |
>
> From 1.8.0 (2026-11-16) on, entries and dates are written at release time.

## [Unreleased]

## [3.6.0] - 2027-01-02

### Upgrade notes
- **Work through the [upgrade checklist from 3.5.0](docs/operations/upgrade-3.5-to-3.6.md).** It lists what to check before and after.
- Row writes over REST and GraphQL: a token that carries scopes (`scp` or `scope` claim, also an empty one) needs the scope `Sql.Write`, otherwise
  it gets `403 READ_ONLY_TOKEN`. Give the scope to clients that write rows with such a token before the upgrade. Callers without a scope claim
  (Kerberos, ForwardAuth, Basic, Entra application tokens with `AppOnlyTokens=ReadWrite`, agent identities with `AccessMode=ReadWrite`, realm
  tokens without scopes) write as before, with their grants. The refusal is audited as `WEBSQL_DML_REJECTED`.
  A token without a scope claim writes with its grants alone; whether a realm or AD FS leaves the claim out of a token is decided there.
- HTTP API sync with a repository compares a commit with the tables of that repository in every domain. Two cases act on more tables than before:
  a repository that syncs the same source name for two domains in separate requests deactivates the tables of the other domain each time (send
  both domains in one request, or use two source names), and `retire` reaches the tables of that repository in every domain, whatever `domain`
  says. Both appear in the plan, and applying them needs its hash; a pipeline that applies its own plan should check the
  deactivations. The tables of a moved source start in the new domain without the grants of the former ones.
- Results of asynchronous jobs over data products that were written before the upgrade cannot be downloaded any more; run the job again.
- Change events that were queued for a webhook before the upgrade do not say which values are masked. An event is delivered when every value of a
  column that is masked now is known to be masked or can be replaced by a constant; a pseudonym is recognized by its form and stays as it is.
  Any other event becomes a dead letter with the error code `mask_unknown`, and one whose current row rule reads a masked column ends with
  `access_revoked`. Let the queue run empty before the upgrade to avoid both.
- Webhook workers of 3.5.0 and of this version must not work on one queue at the same time. An old worker sends the internal attribute
  `autherispolicy` of new rows to the receiver and does not check the access again. Stop the old replicas before the first new one starts, or switch
  change webhooks off until all replicas are replaced.
- Window functions in SQL on a Databricks metric view with a minimum group size above 1 (the default is 5) are refused. Compute them on the result.
- MCP table tools return `count` (the returned rows) and `hasMore`. `totalCount` is present only when all rows were returned; before, it was the
  number of returned rows in every answer.
- The first dbt sync after the upgrade adds the columns that the manifest declares and that existing tables did not have yet, and opens a
  connection to their sources for it, also in a dry run (#2082). They are masked until somebody decides about them, and a table with such a column
  is refused by Envoy `ext_authz`, which cannot mask, until all its new columns are decided. `SELECT *`, exports and the GraphQL
  schema get the new columns. Run the sync with `?dryRun=true` first and check `addedColumns`, or with `?addColumns=false` to add none. In a
  rolling upgrade, run the sync only after every replica runs this version: an older one treats the mask as an ordinary one. Before a rollback to
  3.5.0, decide about all new columns: that version shows a column that is still undecided to everybody with an unmask grant on the table.
- Semantic models that an import hides (no `product_owner`, `visibility: hidden`, an unresolved base table) disappear from the catalog of users with
  the next import. An import that finds the reason gone shows the model again.
- HTTP, plugin and lakehouse tables return at most the requested number of rows, 50 when the request names none (MCP table tools, `tableRecords`).
  A client that relied on getting all rows passes the limit it needs, up to `Gateway:GraphQL:MaxResponseRows`.

### Added
- Reads that only the protection class of a table allows are named and counted (#2064). The audit entry lists a reference such as
  `CLASS:INTERNAL:EMPLOYEE_GROUP` in `grants`, the effective access report shows it as `allowedByClass`, and the metric
  `autheris.access.class_reads` counts by class, kind of caller and channel. Paths without a usage record of the table (related tables in
  GraphQL, procedures, sample rows, change events and others) are counted too, without a change of quotas or usage figures. Access and the
  answer of `POST /api/v1/authz/explain` do not change.
- Audit details: `METADATA_SYNTHETIC_SAMPLE` has the field `grants` in the form of table reads, and `PROCEDURE_EXECUTE` the new field `tableGrants`
  with such a list per table (#2064).
- `GET /api/v1/admin/authz/migration-report?section=class-reads` lists per table and container who reads by the class and what a grant to the
  employee groups would not cover, for administrators and security auditors. The answer says since when counts exist and what is not counted
  ([runbook 4.ak9](docs/operations-runbook.md#4ak9-reads-that-only-the-protection-class-allows)).
- The dbt sync adds columns that the manifest declares for an existing table, when the source has them (#2082). The result lists them in
  `addedColumns` and all others, with a reason, in `skippedColumns`, also in a dry run. An added column is masked in the same write until a
  governance import or a steward decides about it, whatever grants exist on the table. Tables of delegated sources get no columns, and
  `?addColumns=false` turns it off. A table that Autheris has granted in Unity Catalog gets only columns that the manifest or the governance file
  declares protected, which withdraws the grants. The governance import lists the columns whose mask it removed in `releasedColumns`
  ([dbt integration](docs/extensions/dbt-integration-guide.md#new-columns-of-existing-tables)).
- The dbt governance import says in `unknownColumns` why it does not find a protected column: `COLUMN_AWAITS_SYNC`, `COLUMN_UNKNOWN`,
  `COLUMN_UNVERIFIED`, `COLUMN_NOT_SYNCED` or `COLUMN_REGISTERED`. Its dry run accepts a column that the next sync adds (#2082).

### Changed
- A request whose row policy cannot be evaluated without the database of the source is refused with 403 instead of returning nothing (#2066): a
  relation to another source whose target has a grant scope with a key source, and an aggregate over an HTTP or plugin table with a mandatory row
  policy that reads its keys from another table. A mandatory row policy without a key source (for example `region = 'EU'`) is applied on HTTP and
  plugin tables, data products and relations instead of being refused.
- `requireResolvableApprover` of a workflow route is gone from the answers of the admin API. It had no effect, because Data Governance can decide
  every request without another approver. The field is still accepted in requests and ignored.
- An import of a semantic manifest that is not authorized to change the product of a model keeps the stored definition of that model and the
  metrics over its measures. Before, only the product stayed as it was. This covers models that are part of the import. A model that the import
  leaves out is still removed with its metrics, and a metric whose model was left out can be defined over another model.
- HTTP API sync with a repository also finds the tables of that repository in domains the commit does not name. When a source moves to another
  domain, its tables in the former domain are deactivated and count for the commit order. Like every deactivation this needs the hash of the plan.
- When memory for finished statement results is needed, results that nobody fetches any longer are released before those of a large account that is in use.
- `autheris_usage_allow_without_grant_total` no longer counts reads of tables that the protection class allows (a procedure without a grant still
  counts), and `GET /api/v1/usage/grants/invalid` no longer contains them.
- Query analysis of a GraphQL query, a table set or a procedure for an administrator or an approver without read access to a table asks for the
  missing grant (`READ`) instead of answering `ALLOWED` (#2080). The columns are still checked by name and listed with the level `DENY`.

### Fixed
- SQL on a Databricks metric view with a minimum group size leaves out the smallest of the remaining groups when a group is below the minimum, as the
  semantic layer does; among groups of the same size the group key decides, in the same order in both. Before, the small group followed from the total. The rule is part of the
  statement in Databricks and applies before `HAVING`, `ORDER BY` and `LIMIT` of the client.
- The number of rows and the offset of a request take effect on HTTP tables, plugin tables and lakehouse tables: `sample_rows`, OData
  `$top` and `$skip`, and `tableRecords` in GraphQL. The gateway cuts the page after the row policy. Before, every page had all rows, and the
  next link of OData led to the same page again; for a table with a primary key it was refused with 501. The pages follow the order of the source
  ([F-GOV-21](docs/features/f-gov-21-declared-table-keys-and-read-ordering.md#54-http-plugin-and-lakehouse-tables)).
- OData adds the next link also when `$top` reaches `Gateway:GraphQL:MaxResponseRows`.
- GraphQL over a database shows the configured mask (the last characters, the year, a rounded number, the mail domain) like the other channels,
  instead of a constant or `null`.
- Golden queries that were imported for a table are shown for that table only, not for a table with the same name in another schema.
- Change events in the webhook queue are checked with the current decision before every attempt, also before a retry. An event whose subscriber lost
  access is not sent and becomes a dead letter with the error code `access_revoked`; a narrower mask or a hidden column applies to the stored
  values: a value keeps its mask while the mask of the column is the same, and is redacted when the column has another one. A check that cannot be answered now (`access_undecided`) is repeated within the normal number of attempts.
- Conditional requests whose `If-Match` or `If-None-Match` value holds bytes above ASCII are answered by the endpoint instead of an empty 400 (#2083).
- One value that does not fit its column (a text in a number column, NaN) no longer empties the answer of an HTTP or plugin table, a data product or a
  relation for callers with a row policy on that column. The row is left out, as for dates, and the log names table, column and number of rows.
  A number that the source sends as text (`"12.5"`) is compared as a number.
- A finished statement or a materialization is not lost when a store fails for a moment: the access is checked once more before the result is
  refused, and the log names the reason. The order in which the database returns the grants no longer matters.
- Semantic models that an import keeps hidden are stored as hidden. Before, users with a grant or with visibility of the container saw them (#2066).
  The import and the dataset setting hide a model independently: an import never shows a model that an administrator hid, and an administrator
  cannot show a model that the import hides; the answer of the dataset settings names such a model with `hiddenByImport`.
- A grant with a scope per cell whose key source table is inactive is refused like a grant with one scope.
- A finished Trino statement over a data product (`products.<schema>.<name>`) or the semantic layer (`semantic.<model>`, `semantic.metrics`) keeps its
  result when grants of others are written before it is fetched. It ends when a new query would be decided differently: after a change of the
  definition, the column classes or the source masks of the product, also one of a base column that the product takes over only with its next
  read, after a Deny on the semantic model, a metric or an input metric, and after a change of the minimum group size of the table. A caller whose
  only grant is one on a metric keeps the result too.
- The result of an asynchronous job over a data product can no longer be downloaded once a base column got another class or mask or a base table
  became inactive, also before the product takes the change over.
- Semantic SQL applies `NULLS FIRST` and `NULLS LAST`, also in window functions, and accepts the entity prefix of a grouped dimension in `ORDER BY`.
- Ratio and derived metrics are rounded to six decimals only at the end. A derived metric over a very small ratio no longer returns 0.
- Cached access decisions are kept per exact subject. Only Windows SIDs and GUIDs are compared without case.
- Golden query examples of `examples://` follow the rules of `get_golden_queries` for withheld column texts and for tables without a decision.
- The external catalog withholds the column texts from applications that the classification policy hides.
- Federated result masking uses the column policy of the decision point, which includes local classifications and mask overrides.
- Catalog search with an embedding model returns tables found by meaning next to those found by a word, and embeds a table again when its text changed
  without a change of the table.
- The effective filter and effective access reports name key set policies of another source, and policies next to a profile that denies.
- SQL Server change tracking: a table without changes follows the current version, so its stream no longer reports an expired watermark.
- A data source secret is always stored with the id of the key it was encrypted with, also when the key changes at that moment.
- One audit entry that the database refuses no longer keeps the rest of its dead letter out of the audit chain.
- The log names the tables of a statement that failed with `SQL_TYPE_MISMATCH`, and the start warns about two more settings without effect
  (`PreAuthIpRateLimit:QueueLimit`, `Webhooks:Subscriptions:*:PropagateTraceContext`).
- The runbook query for row filters that do not fit their column finds column types in capital letters on SQL Server with a case-sensitive collation.
- Query analysis, the SQL dry run (`"dryRun": true`) and MCP `analyze_query` report the access level that the execution applies (#2080). Unmask
  grants, pattern grants, owner grants, protection classes and access profiles count, also with `targetScope`, so a statement that returns clear
  values gets `ALLOWED`. So does a statement that returns masked columns; the dry run and `analyze_query` name them in `maskedColumns`.
  In the full analysis `isFullyAuthorized` can therefore be true while `maskedColumnExceptions` has entries; those have `isRequired: false`.
- The MCP dataset list and a brief `describe_dataset` show the result columns of a procedure as a call returns them (#2091). Unmask grants, pattern
  grants, protection classes, access profiles and `cleared_columns` count. An administrator without read access no longer sees every column
  called clear. Tables already had the right labels.
- The dbt governance import refuses a file that names a table twice; before, only the last entry was applied. An entry without a declared
  protection for a column the catalog does not have is ignored with a warning instead of refusing the file (#2082).
- The external catalog change feed keeps one version per table regardless of the case of its name (#2081). A table whose stored name changed only
  in case no longer gets a change entry every minute, and rows that exist twice are merged at the next sweep without an entry in the feed.

## [3.5.0] - 2026-12-26

### Upgrade notes
- **Work through the [upgrade checklist from 3.4.0](docs/operations/upgrade-3.4-to-3.5.md).** It lists what to check before and after.
- Governance schema: steps 0008-0012. All are additive, but 0008 (origin of clear columns) brings a rule that an older build does not
  enforce. Version 3.4.0 does not become ready next to the newer schema, so the upgrade from 3.4.0 needs a short maintenance window ([runbook 4.ac](docs/operations-runbook.md#4ac-governance-schema-upgrades-wp-arc-b-12-issue-388)).
- With a runtime login of its own, run `deploy/sql/governance-app-role.postgresql.sql` or `governance-app-role.sqlserver.sql` again after the
  migration: the steps create twelve tables, and the script grants rights per existing table.
- An HTTP table that has more pages than `pagination.maxPages` reads no longer returns the first pages but fails with
  `HTTP_PAGE_LIMIT_EXCEEDED`. Raise `maxPages` of such tables before the upgrade.
- Product sync refuses a commit with `PROCEDURE_NAME_TAKEN` when one of its procedures has the name of a procedure of another product, also
  when both were published before the upgrade. Every further commit of that repository is refused then, so rename one of them first.
- A realm of kind `GenericOidc` with a `metadataAddress` had no scheme of its own, so its tokens were refused. From this version on they are
  accepted. Check the audiences, `allowedClientIds` and gateway roles of such realms.
- About 30 seconds after the start, the gateway appends the entries that earlier versions left in `AUDIT_DEAD_LETTER` to the audit chain. They
  keep their original time.
- Metrics whose measure is a minimum, maximum or distinct count are refused while the minimum group size is above 1 (the default is 5) and
  the column is not a group column. Queries of the same kind over single tables were refused before. Review the metrics before the upgrade;
  `Analytics:Privacy:SuppressionMode: MergeIntoOther` merges small groups instead of refusing the query.
- The gateway does not start with an unknown key below `Authentication:Realms`, `Analytics`, `Docs`, `Semantic` or `Governance`, as before
  with one below `Gateway`, nor with a value inside a list or map that cannot be converted to its type. The message names the keys.
- Change events of Debezium for MySQL name the table by its database instead of `public`. Adapt catalog entries, subscriptions and
  filters that use `<server>.public.<table>` to `<server>.<database>.<table>`.
- While replicas of 3.4.0 and of this version run side by side, both count the hourly write budget of a caller on their own, so a caller
  can use it twice for up to one hour.
- Persistent table cache: the storage names of tables changed. Every table is loaded again once, and the start removes the folders of the
  former names (`tbl_` and 16 hexadecimal digits) from the cache directory. Give every replica a cache directory of its own.

### Added
- Governance schema steps state the oldest build that may keep serving next to them (`min_compatible_version` and
  `compatibility_reason` in `autheris_schema_migrations`). A replica stays ready next to a newer schema when every newer step allows it.
- Helm chart: every option of an identity realm has a key below `gateway.authentication.realms`, and settings for all realms are in
  `gateway.authentication.realmSettings`.
- Trino clients work against `/v1/statement`: the Trino CLI, the Python client with SQLAlchemy (Apache Superset) and the `trino-jdbc` driver (DBeaver)
  run in the integration tests (#2065). New are prepared statements (`PREPARE`, `EXECUTE`, `EXECUTE IMMEDIATE`, `DEALLOCATE PREPARE`,
  `DESCRIBE INPUT`, `DESCRIBE OUTPUT`) with typed bind parameters, `USE`, `SHOW COLUMNS`, `DESCRIBE`, `SHOW CREATE TABLE`, `SHOW SESSION`,
  constant queries such as `SELECT 1` and `SELECT version()`, and quoted names and aliases in metadata queries. The
  documentation lists the tested versions and the known differences from Trino.
- `X-Trino-Schema` sets the default schema, and `X-Trino-Source` is recorded as `clientSource` in the audit entries of a Trino statement (#2065).
- Data contract import (#1971): the id of a quality rule comes from its column and its id or name, never from its position. Every change of a
  critical rule is a proposal that carries both definitions. `autheris_nonPersonal` requires a reason. The proposals of the last import
  replace pending ones of the same field. A contract that somebody else creates during an import is a conflict and is not replaced.
- Review of metadata proposals (#1971): one bulk approval covers any number of tables and takes the latest proposal of a text. A record of
  approvals counts only when the review wrote it. In a rolling upgrade, approve proposals only after every replica runs this version.
- Data contract export (#1971): the texts and rules of a column whose catalog text is withheld from the caller are left out.
- Answers with rows of a data product that could not be refreshed say so: the header `X-Autheris-Stale-As-Of`, `staleAsOf` in WebSQL, REST
  data, job and MCP results, `extensions.staleAsOf` in GraphQL and the Trino warning `AUTHERIS_STALE_DATA` carry the load time.
- The access explanation names the reason `SNAPSHOT_CLEAR_MASKED`, and `GET /api/v1/grants` shows owners, reviewers, auditors and
  administrators the clear columns of a grant with their origin (#2042).
- A periodic job (`governance:owner-grant-reconcile`) finds owner grants that differ from the stored owner with one query per container
  kind and repairs them.
- Databricks data sources with `ResultDisposition = ExternalLinks` download result chunks ahead in parallel while rows are still
  delivered in order (#2024). `ExternalLinkPrefetchChunks` (0 to 8, default 3) sets the number of chunks ahead; `0` restores one chunk
  at a time. Downloading ahead uses at most half of the process-wide in-flight byte budget.
- Option `maskedAggregates: "null"` on `POST /api/v1/sql`, MCP `query_sql` and `analyze_query`, and the query analysis: a select item that
  aggregates a masked column returns a typed `NULL` with `masked: true` instead of refusing the statement (#2022). The default is
  unchanged; filters, joins, grouping and ordering on masked columns stay refused.
- Helm chart values `gateway.authentication.entraId.allowedClientIds` and `gateway.authentication.adfs.allowedClientIds` (the gateway does
  not start without them when the provider is enabled; the chart prints a warning) and `gateway.reverseProxy.knownNetworks`.

### Changed
- Change events are delivered by the same access decision as queries, and by nothing else. A table of a delegated data source delivers no
  change events, because the row rules of its source cannot be applied to an event. Events of a table with a mandatory row policy, or whose
  row policy reads keys from another table, stay undelivered, and so do events with a filter of an authorization hook that queries refuse.
  A subscription on one such table ends with `CHANGE_EVENTS_NOT_ENFORCEABLE` instead of staying silent.
- An access plan with a `rowFilter`, or with a grant that names no column, is refused (`ACCESS_PLAN_ROW_FILTER_UNSUPPORTED`,
  `ACCESS_PLAN_COLUMNS_REQUIRED`), when it is made and when a stored plan is applied. Earlier versions accepted the filter without applying
  it: list the grants that access plans created and review them (runbook, section 4.ak6).
- `POST /api/v1/governance/plans` answers a refused grant with the code of the violated rule and a refused self-grant with 403 instead
  of 500.
- Trino protocol (#2065): with `X-Trino-Catalog`, `SHOW SCHEMAS`, `SHOW TABLES` and `information_schema` list only that catalog. A statement
  may name another catalog than the session. Metadata reports Trino type names instead of the type names of the source and typed numbers
  instead of text, and `information_schema.columns` has the column `column_default`. The error codes of `QUERY_QUEUE_FULL` and
  `EXCEEDED_TIME_LIMIT` are the numbers of Trino (131074 and 131075).
- The "GDPR Art. 15" report is called what it is in all texts: a table access report that lists who queried a table through the gateway
  (#2065). The PDF title and file name (`Table_Access_Report_...`), the text in `legalBasisNotice` and two error messages change. The
  route, the GraphQL fields and the options keep their names.
- A mask override or classification that is added after a grant was approved also masks columns that the grant only recorded as clear
  because they were unprotected (#2042). Filters, sorting, grouping and aggregates on such a column are then refused as on any masked
  column. A column released on purpose stays in clear. Existing grants count as recorded unless the stored data proves a release: run the
  query in section 4.ak4 of the runbook before the upgrade and confirm intended releases with an unmask grant.
- `convert_timezone(from, to, CAST(<value with zone> AS timestamp))` is refused with a hint where the result depends on the zone of the
  server or session (SQL Server, PostgreSQL). Write `convert_timezone(to, <value with zone>)` instead (#2054).
- Queries across data sources, cached tables and OLAP run in UTC, independent of the time zone of the host. On hosts with another zone,
  casts, `date_trunc` and `EXTRACT` of values with a zone change to UTC.
- `metric_time` buckets every measure by its own aggregation time dimension, also when it is queried alone. Cached metric results of older
  versions are not reused.
- A dbt semantic manifest with a cumulative metric over an average, minimum, maximum or distinct count is rejected
  (`CUMULATIVE_NON_ADDITIVE`).
- Metric queries accept only declared names in group by, order by and filters (filters also catalog columns). Semantic WebSQL refuses
  expressions that it cannot compute exactly. Time conditions with cumulative or offset metrics must use the grouped time dimension.
- Step-up approvals are bound to the complete operation: GraphQL document, operation name and variables, or SQL text, parameters, data
  source and output form. Approvals issued before this version are not accepted; request them again.
- Usage accounting counts rows, queries and cost of every SQL channel (WebSQL, Trino, REST data, Arrow, Parquet, async jobs, saved
  queries, metrics, MCP). Configured usage quotas therefore apply to these channels too; review the limits before the upgrade.
- Governed SQL reads write one `TABLE_QUERY` audit entry per accessed table next to the statement entry, so filters by table and the
  GDPR disclosure report include them. The report is marked incomplete when its window contains older statement entries without tables,
  and unknown and hidden tables give the same answer.
- Row policies on Databricks reads and on all governed writes refuse expressions whose evaluation can fail for single rows, for example
  text that is not an ISO date compared with a date column. Bounded REST and GraphQL writes check the value the database stores.
- The owner group of a data product must not be a group of the `DataProductAdmin` or sync identity that names it.
- A virtual filter change is refused when it would widen the access of its author through consents or access profiles.
- Approving a request for reading and writing needs the column metadata of the table (otherwise 422).
- A step-up approval covers exactly one operation: every HTTP request is bound to its method, path, query and body, an async job also to
  its row limit. Repeat the request unchanged with the approved ticket.
- Values with a time zone offset are refused for date columns and for timestamp columns without a zone that a row policy checks on write.
- A realm with `AllowedClientIds` answers 401 for a token of another client or without a client id; until now such a caller was
  authenticated without groups.
- The access audit (`actor_sid`) names the caller by the canonical user SID instead of the identity provider's session id.
- `PUT .../definition` answers 409 when it would remove a column that carries a classification or a mask override, unless
  `acknowledgeProtectionRemoval` is `true`. The audit entry lists the removed protections.
- An access profile request whose profile has the masking mode `Strict` or `Unmasked` is refused with 422 at approval. The runbook
  (4.ak1) lists the check for grants approved before this version.
- Free-text filters of the aggregate and metric endpoints and of `query_metrics` are exactly one predicate without comments or
  subqueries; stored metric filters follow the same rule.
- Cross-source queries, their analysis and data product loads read every table on its own. Joins between tables of one source run in the
  gateway and are no longer pushed down to the source, so the staging limits (rows and bytes per table and in total) apply to each table.
  A query or product that joins a large table can now exceed them, also when all its tables are in one source: follow section 4.ak5 of the
  runbook before the upgrade. `MaxTablesPerSubtree` has no effect. Filters on single tables are still pushed down, and an inner join to a
  filtered or much smaller table reduces the other table to the matching keys, now inside one source too and in any table order. This
  needs a join on two number columns, two variable-length text columns or, on SQL Server, two `uniqueidentifier` columns. A table joined on
  any other or undeclared type, or on more text keys than one batch holds (500), is read whole; the latter not for a column with the
  `exact_compare` hint.
- `NATURAL JOIN` over several data sources is refused with a hint (`ON` or `USING`) instead of returning wrong rows. So is a column
  qualifier that names two tables of one `FROM` clause.
- Metadata statements (`information_schema`, `system.jdbc`, `system.metadata`) over the Trino protocol are limited to 65,536 characters, 32
  nested levels of parentheses and `NOT`, 64 select items and as many sort keys as the view has columns. A longer statement is refused with
  a message that names the limit.
- `simulate_query` counts against the concurrency and duration limits of the caller. It refuses a query whose fragments expand to more than
  10,000 selections, nest deeper than 32, repeat a name, form a cycle or do not exist.
- A request that is refused before its caller is known counts against the IP rate limit, also with a bearer token: a rejected tenant
  selector, a revoked token, a token without a SID, an authentication error. Refused requests (4xx) of anonymous callers are audited as
  denials, one row per route, status and minute plus a summary with the count and the number of client addresses. A refused tenant
  selector is a denial for known callers too, counted per caller, route and minute.
- A column that the caller sees masked is refused in filters, joins, sorting and windows also when its table is named by schema and table,
  or with quoted parts. The same holds for a denied column.
- SCIM: `PATCH` applies the supported operations of a request and skips valid attributes that are not stored; an unknown path or an
  invalid value answers 400 with its `scimType`. `POST` on an existing id answers 409. Lists report the real `totalResults` and return
  at most 1000 entries. Ids must not contain the realm separator, and a user `objectSid` is accepted only in workforce realms.
- The removal guard for privileged SCIM groups starts at 5 removals within the mass-change window, counted per group across requests and
  replicas, and covers group deletion.
- A configured list replaces the built-in default instead of extending it. Lists that protect something (for example blocked headers)
  still add to the default. Review such lists before the upgrade.
- Outside Development, a configured plugin hash list requires its plugins to be present: a listed assembly must be found as a plugin, any
  other listed file must exist. A plugin whose types cannot be loaded completely stops the start.
- The Helm chart fails to render with an unknown key in a realm instead of ignoring it.
- `POST` of change events answers 503 when the event reached only the replica that received it, so that the sender repeats it.
- Product sync refuses a procedure whose name belongs to another product (`PROCEDURE_NAME_TAKEN`); the answer names both products.
- `NATURAL JOIN` is refused on data sources without `USING` (SQL Server). Write the join condition with `ON`.
- The dbt governance import reads required filter column groups like the manifest and refuses a declaration that it cannot read.
- A Git sync commit is refused when a `tables:` key declares governance but matches no table, and when it declares tables under a source
  that another repository owns. A plan (dry run) shows both.
- A Git sync that fails after partial writes answers `HTTP_API_SYNC_PARTIAL_APPLY`, lists what was applied, takes back consents and
  assignments, and leaves new tables inactive.
- The dbt governance import refuses unknown filter operators and protected columns that match no table column, and fails when a filter or
  profile was not saved.
- Any `x-sensitive` value other than an explicit negative classifies the column.
- Tables with required filter columns and required filter groups need both, on every read path including HTTP tables and relations across
  data sources.
- Relations across data sources refuse `where`, `orderBy` and nested relations on their target.
- Text ranges and negative filters are pushed down to a data source only when the column has `exact_compare`.
- A common table expression named like a table is refused in queries across data sources.
- Scalar parameters of SQL endpoints use the strict number and date grammar of list parameters: no thousands separators, and an instant
  without offset is UTC.
- A paged HTTP table that has more pages than `maxPages` fails on every read path with `HTTP_PAGE_LIMIT_EXCEEDED`, which names the table and
  its paging settings, instead of returning a partial result. After a full last page one more page is requested to see whether the table is
  complete. More rows or bytes than `maxStagedRows` or `maxStagedBytes` fail with `HTTP_STAGING_LIMIT_EXCEEDED`. A later page without the
  declared rows element fails too, unless it holds nothing but paging figures around the missing rows, and so does an empty list or `null`
  beside an error (`success: false`, `error`, a `status` from 400 on). With page numbers and offsets, 404 after a full page ends the table.
  A timeout declared for the table applies to each page; a page that does not answer in time is reported as `HTTP_UPSTREAM_ERROR` with status 504.
- The query analysis endpoint accepts at most 50 queries per request.
- Approving a profile assignment needs the profile content that was submitted; after an edit the approval answers `PROFILE_CHANGED`.
- The maximum duration of a workflow route applies at submission, decision and renewal. A route to a disabled external system acts as an
  internal route.
- Write procedures are refused when a deny rule or a plugin restricts rows, and they honour schema contracts and authorization hooks.
- Finished WebSQL and Trino statements are served only while the caller's privileges and the policy of every table they read are
  unchanged; otherwise repeat the query.
- The agent output guard also covers the catalog routes. Agent identities of a restricted blueprint count as agent callers.
- The external catalog change feed also announces changes of container, protection class, role and masking. After the upgrade it announces
  every object once.
- CDC activation answers `CDC_UNSUPPORTED_TYPE` for geography, geometry and hierarchyid columns.
- Outside Development, the access plan signing key needs at least 32 bytes; otherwise the gateway does not start. A shorter integrity key
  of the consent cache is replaced by a key per process with a warning, and a shorter shared marker key of Basic authentication is not
  used.
- Stored token revocations of older versions are read as soon as Redis answers. The gateway also starts while Redis is unreachable.
- Envoy `ext_authz` denies tables that need step-up approval.
- Required filter columns are satisfied only by conditions that restrict the table: an `ON` condition counts for inner joins and for the
  optional side of an outer join.
- Grants can be renewed only after they have started, and applications can neither renew grants nor create self-grants.
- A dbt sync without administrator rights keeps stored categories that it no longer names. Git sync rejects `enforceSameHost: false`.
- TOTP enrollment returns no recovery codes, because no sign-in accepts them.
- Dates without an offset are read as UTC in SQL and OData parameters.
- Arrow exports write decimals beyond the Arrow precision of the gateway as exact text.
- OData `$skip` is limited to 10,000, the limit of the executor. Follow `@odata.nextLink` for larger results.
- `invoke_api` reads rows only with `GET` on the documented paths.
- A second, different time bucket on the same column of an aggregation is refused.
- The metadata of the Iceberg REST catalog has the names and the structure of the specification.
- Startup warnings appear in the log, also for settings without effect.
- An unmask grant applies only to the grantee type it names: a group grant to members, a user or service principal grant to that identity.
  Grants whose reference and type do not fit together stop having an effect; list them with section 4.ak7 of the runbook before the upgrade.
  A request for a user or service principal with a group reference is refused, and a request for a group of the decider counts as the
  decider's own, whatever its grantee type.
- An unmask grant without columns shows every column of the table that only a mask override protects, also when the data grant names no
  columns or has row conditions, when there is no data grant, and when the override was added after the grant. Review these grants with
  section 4.ak7 of the runbook.
- Approving a classification proposal keeps the stored mask category of a column that the proposal names no mask for. Replacing
  a stored category by another one, except by `CREDENTIALS`, needs the step-up of a downgrade.
- Metric queries over REST and MCP return the requested metrics only. The measures behind a metric and the values per physical column
  (`sum`, `avg`, `min`, `max`) are no longer part of the answer. Semantic WebSQL refuses a name in an expression, a filter or an order that
  is neither a metric of the statement nor a grouped dimension (`SEMANTIC_EXPRESSION_NOT_SUPPORTED`), for example a measure behind a metric.
- An aggregation refuses `MIN`, `MAX` and `COUNT(DISTINCT)` of a column, and negated filters on it, also when the column is grouped by a time
  bucket that shows less than its value. For metrics the bucket can come from the name of the dimension, the request or the model.
- Metric views withhold one more group together with groups below the minimum size, as the other metric backends do, and apply the limit
  afterwards.
- `tableConsumers` tells callers who are neither owner nor administrator the day of the last access, and below three readers no number of
  readers or queries: `activeReadersCount` is 0 with `suppressedSmallGroups: true`.
- Finished statement results have their own memory budget: 256 MiB per replica, 192 MiB per user. Results that were fetched to the end give
  way first and results in use last; an account that holds more than an equal part gives way when others need room. Fetching a released
  result answers with the error `WEBSQL_RESULT_RELEASED`,
  and `autheris_websql_results_released_total` counts them. The configuration guide (2.19) explains the limits.
- SQL Server: `NULLS FIRST` and `NULLS LAST` are refused with a hint for `SELECT DISTINCT` and set operations, which the source cannot execute.
- A row filter value that does not fit the type of its column (for example `yesterday` for a date) is refused with status 400 when the grant
  or the consent manifest is saved, also in a dry run. A stored value of that kind denies the table (#2066). **Before the upgrade, run the
  query in section 4.ak8 of the runbook.** Afterwards `GET /api/v1/admin/authz/migration-report` lists such grants, write rules and row
  policies.
- A number in a row filter on a text column is compared as text, on every database (#2066). SQL Server, DuckDB and Databricks converted the
  column before. A number is therefore valid only with `EQ` and `IN` in an allow grant, where it selects the rows with exactly its text;
  `LT`, `LTE`, `GT`, `GTE`, `NEQ` and every deny grant need a text value.
- A statement that compares values of different types gets status 400 with the code `SQL_TYPE_MISMATCH` instead of 502 (#2066). A filter
  text with a zero character is refused with status 400.

### Removed
- The signature policy for Podman in the `deploy` directory. The policy format of Podman cannot name a workflow as signer; `SECURITY.md` shows
  the check with `cosign verify`.
- Documentation: statements about compliance with SEC Rule 17a-4, HIPAA, BaFin and GDPR, and about an export to S3 Object Lock, which the
  product does not have (#2065). The documents describe the hash chain, the signed anchors and the optional WORM directory instead.
- **Breaking:** the EU AI Act Article 10 certificate: the route `GET /api/v1/governance/eu-ai-act/article-10-certificate`, its response
  headers and the policy `ComplianceCertificateRead` (#2065). Its seal was a plain hash without a key and did not prove anything. The audit
  chain, its signed anchors, the audit listing and the other exports are unchanged; use them as evidence.
- Sizing and latency figures in the documentation that no measurement backs (#2065).

### Fixed
- The Kyverno policy in `deploy/policy/kubernetes` accepts the published images: it reads Sigstore bundles and matches the workflow as a
  regular expression. Before, it refused every image.
- The compose test stack in `deploy/` starts as shipped: it builds from this checkout, opts in to the Development environment and loads its
  own settings. An existing `.env` needs the new key `ACCESS_PLAN_SIGNING_KEY`, which `deploy/scripts/generate-env.sh` adds.
- Usage quotas no longer read and add up every stored usage row per request; usage retention deletes in small batches on one replica.
- Audit entries that wait in the table `AUDIT_DEAD_LETTER` are appended to the audit chain as soon as the governance store accepts them, without
  a restart.
- Taking back a failed declarative commit grants the consents again that the commit had replaced.
- A realm of kind `GenericOidc` with a `metadataAddress` validates tokens with its own scheme.
- MCP requests above the size limit are refused before the body is read. Large bodies of step-up requests are passed on, not buffered.
- Change cursors of the data API are valid on every replica.
- Paging by decimal values that may be rounded no longer fails; such a page has no keyset token.
- SQL Server and PostgreSQL: `substr` with a negative or zero start returns NULL for NULL. SQL Server and Oracle: a predicate in
  `GROUP BY` compiles.
- A consent change and a catalog change at the same time no longer lock each other out in the governance store.
- MCP access plans check self-grants with the groups of the session, like REST; with unknown groups a group grant is refused.
- Row scopes of grants, access profiles, write rules and hard policies apply together to one table, and to joined tables, also when they
  use different values. Row policies that cannot be combined deny their own table only.
- A grant whose row scope does not cover a table no longer removes the access that other grants give there.
- Catalog and profile requests can be decided and time out when a workflow route for a domain exists. A request that cannot be handled, or
  whose own call times out, no longer stops the timeout sweep.
- `live` and `onDemand` data products recover from a failed load: a later read loads them again. The pause between two attempts starts at 10
  seconds and grows with every failure up to 5 minutes; it is 1 to 15 minutes when waiting does not repair the cause (a definition the source
  refuses, missing rights, a load limit). A changed definition, limit or load setting ends the pause. A product whose base object was inactive for a while is readable again within about a minute after
  the base object is active.
- The last result of a `live` or `onDemand` product stays available as the fallback of a failed reload until `maxStaleness`; without one for
  1 minute (`live`) or 15 minutes after its ttl (`onDemand`). A data product whose new result is empty no longer keeps serving the previous rows.
- A read of a data product returns only rows of the definition and the column classes it was authorized with. When a base column was
  classified or the definition changed in the meantime, the request answers 409 `PRODUCT_DEFINITION_CHANGED` and the next one is decided anew.
- Writes follow the coverage rule of reads: a grant whose row scope does not cover the table neither removes nor adds writable columns.
- Joined tables with columns of the same name and different masks can be queried together; every column keeps its own mask.
- The rows of a finished statement and of an async job are handed out only while the values of row scopes, column rules per row and masks are
  the ones the result was produced with. Job results from before this version have to be requested again.
- A finished statement and a materialized copy are checked again after every change of a grant, a row policy or the rules of their tables,
  and at the latest every 5 seconds, so a grant that ended by its date ends them too. When the access changed, run the statement again.
- A row policy, caller attribute, trusted document or data contract that was saved applies to the first request after the save, also while the gateway
  still loads the new state.
- With `GovernanceDb:Migrations:AllowNewerSchema=true` a replica stays ready next to a newer governance schema and reports it as degraded.
  It is needed only for steps that do not state that the older build may keep serving, and for a replica that starts (runbook 4.ac).
- Continuation tokens, cursors, materialization handles, change tokens and step-up tickets arrive unchanged in MCP answers and in answers to
  agent tokens. Rarely, the output filter took a part of such a token for an IBAN and replaced it, and the next page failed with
  `SQL_PAGING_TOKEN_INVALID`. A cursor behind a result above the inspection budget is kept as well. Values from data are filtered as before.
- WebSQL paging tokens and materialization handles use the audit key that was read first, like every other digest: they stay valid while the
  key source is unavailable. A rotated audit key applies to them after a restart.
- PostgreSQL: a timestamp value with an offset other than UTC no longer fails when it is bound (SQL parameters, GraphQL filters, row writes,
  relations across data sources), and a UUID parameter can be compared with a `uuid` column (#2065).
- An effective `Unmasked` profile releases a recorded clear column for the conditions of a write as it does for reads.
- A user whom SCIM reactivates with `PATCH` is recognised again, including users who were reactivated by earlier versions.
- A notification that cannot be delivered or audited never turns a stored approval, request bundle or manifest proposal into an error.
- The access explanation and the effective access report accept users of realms without Windows SIDs (`realm|key`).
- `queryMetrics.count` is the sum of the returned group sizes for every query, not 0 for time grains, joins and metric views. It stays 0 for
  a metric view without a count measure.
- Semantic WebSQL: `ORDER BY MEASURE(metric)` and an expression over a selected metric sort by the value also when the metric is selected
  under an alias. An order that cannot be computed is refused; until now such rows kept their order and `LIMIT` could return the wrong ones.
- The dry run of a semantic statement refuses `MIN`, `MAX` and `COUNT(DISTINCT)` like the execution.
- A finished Trino metadata statement is asked again at the latest every 5 seconds, so a grant that ended by its date ends it too.
- Answers to agent tokens keep the trace id and the correlation id of an error. Rarely, the output filter took one for an IBAN. New ids of
  data sources (`ds-...`) and stored data contracts (`odcs-...`) contain hyphens for the same reason; existing ids are unchanged.
- The audit entry of a cross-source statement names the Trino client and `DESCRIBE OUTPUT` like the entry of a statement on one source.
- Trino: a column that repeats the schema of its table is accepted when another query of the statement uses the same name, for example inside
  of a common table expression with the name of the table.
- PostgreSQL procedures and functions accept a timestamp with an offset other than UTC.
- Among groups of the same size, the group that is withheld together with groups below the minimum no longer depends on the order of a request.
- Metric queries with an unknown dimension or grain answer like an unknown metric when the caller may not read the metric, and
  the denial is audited.
- The GraphQL cost of an HTTP table counts `first` as the page size, not an upstream parameter named `limit`, `last` or `take`.
- Catalog search finds a table through its source description also when a column the caller may not see matches the search too.
- SQL Server: `NULLS FIRST` and `NULLS LAST` in a window, an ordered aggregate and a lateral subquery test the source column instead of a
  select alias of the surrounding statement. Averages of `decimal(p,0)` stay exact.
- REST row writes and SQL parameters keep very small numbers instead of rounding them to 28 decimal places or 0. A number that no type can
  hold is refused in row writes.
- Finished Trino metadata statements are still served after an unrelated governance change.
- `convert_timezone(to, value)` accepts every value known to have a zone: `CURRENT_TIMESTAMP`, `MIN` and `MAX`, and columns of a common table
  expression or derived table that come from one (#2054). A refused call names its position and the permitted form.
- Oracle results with more than 28 digits (`AVG`, `STDDEV`, divisions, wide `NUMBER` columns) arrive rounded to 28 digits instead of failing
  (#2051). A value outside the supported range, a PostgreSQL `numeric` with more than 28 digits, and a paging or join key that would lose
  digits answer 422 `SQL_NUMERIC_NOT_REPRESENTABLE`; cast such a value in the query.
- Semantic WebSQL filters keep their grouping and `LIKE ... ESCAPE`. Measures with different time dimensions are queried separately when
  `metric_time` is used.
- Column classifications and mask overrides of the global and local scope are resolved once per access decision and used by every stage
  and consumer, also on baseline tables, for metric views, step-up, in-memory channels, Envoy ext_authz and Iceberg REST. A decision
  whose classifications cannot be read is denied. A write to a column of an explicit deny is refused on every transport.
- Grantees can return grants that give them access; every other consent is ended by its owner, a deputy or Data Governance.
- An approved request for single columns opens exactly these columns, and an approved request for reading and writing grants both. Grants
  approved before this version keep their old, narrower rules; the runbook (4.ak2) lists how to find them.
- The expiry of access requests continues when one stored request cannot be read.
- Owner grants of domains and data products follow the stored owner for every table of the container, also after an interrupted change.
  Tables of a data product resolve their container through the product.
- Tables that row policies read cannot be opened for writes or written through REST and GraphQL.
- `autheris://api/openapi.json` gives the full API document to gateway administrators only, like the REST route. The checks of GraphQL
  request documents are bounded in work and time.
- CDC retention finishes streams with more than one batch of expired events and always deletes their keys; concurrent key reads no longer
  see a cleared key. A field access on a masked column of a write target counts as a read of that column.
- Usage flushes accept table and data source ids longer than 128 characters, and usage reports work on SQL Server for every grouping.
- `LIKE ... ESCAPE` works on Databricks: the escape character is sent as a literal.
- Lakehouse and Delta Lake reads apply the column masks of the access decision; import samples leave out locally classified columns for
  restricted scopes; a malformed date or number under a typed mask is redacted instead of failing the read.
- Usage counts the rows really delivered, also for aborted reads, pages of cached results, OLAP and statements that outlive their request.
  A usage flush stores row by row only for an error that a single row causes.
- The Helm chart enables Redis in the gateway (`Gateway__Caching__Redis__Enabled`) when `gateway.redis.enabled` is true, and fails to
  render when its Secret is missing. The container health check probes the port of `ASPNETCORE_URLS`.
- Databricks: results with several chunks are read with both documented link forms, query tags are sent in the documented form, a
  statement abandoned during the first wait is cancelled, a rejected token evicts only itself, and a result that ends before the
  announced row count fails.
- `Gateway:Governance:QueryAnalysis:AllowedTargetScopes` is read from configuration; before, every `targetScope` of query analysis was refused (#2034).
- Query analysis no longer reports `SQL_SYNTAX_ERROR` for valid statements whose text ends in `on`, `from`, `where` or `join` letters, such as `... GROUP BY region` (#2035).
- Explicit deny rules have one implementation for reads, per-cell reads, classification and writes: column rules of a DENY apply to all
  rows, its row filters apply to reads and writes, and pattern DENY consents apply to writes.
- Mandatory row policies are resolved by one component for enforcement, explanation and reports. A profile that binds an SQL filter whose
  referenced table left its recorded container denies until the filter is saved again.
- Row filters of write rules restrict a write on top of the read scope, also for `AllRows` rules, and never widen the columns of another rule.
- An access profile approved through a request grants the row scope and write rules of the profile; one component creates these grants.
- Catalog writes merge with the stored governance state inside the write transaction: activation and lifecycle state, required filters, mask
  overrides, classifications and column fields are not overwritten by a write built from an earlier read. Git sync and product freshness
  lift only deactivations they wrote themselves.
- The dbt sync owns the model identity, titles, descriptions and non-personal flag it computes. Re-adding a removed semantic model
  reactivates its catalog entry. An equally strict or stricter mask of an import replaces the stored one; a weaker one never does.
- Data product column classes, product loads and Git sync use the effective (global and local) classifications of the base columns. A
  cached product result is bound to the definition it was loaded under and is never served for another definition.
  A scheduled product without a result of its current definition is loaded again after at most five minutes.
- The audit retention purge completes, resumes after an interruption, and chain verification accepts rows below the signed checkpoint
  that are not deleted yet.
- The mask analysis of nested derived tables runs once per statement and scope, counts against the compile budget and refuses a wildcard
  expansion beyond 16384 columns.
- Federated same-source reads name their data source, respect the staging row limit, fail instead of truncating and keep column types.
- Explicit deny and mask rules apply the same way when a consent decision is served from the shared (Redis) decision cache: cached
  decisions keep their denial kind, reasons, grants and restrictions. Existing cache entries are evaluated again once after the upgrade.
- A denied decision without a denial kind, or with a deny rule that cannot be evaluated, stays denied on Public and Internal tables.
- Governed SQL compilation bounds the repetition of a JSON call's input (SQL Server, DuckDB) before emission, the same way as for
  `greatest`/`least`, and the emitter stops once the emitted text crosses the absolute length cap.
- The typed in-memory row evaluator treats text comparisons that a case- or trailing-space-insensitive source could decide differently
  (equality, `IN`, `LIKE`, ordering, `IS [NOT] DISTINCT FROM`) as unknown, like the text evaluator, so negative filters deny such rows.
- Federated statements that read one table more than once stage it once, whole: no pushdown filter, key-set plan or subtree pushdown is
  derived from a single reference, the staged projection covers every reference, and a table whose request arguments are involved is
  refused when referenced twice.
- Streaming federated results report truncation through `IRowLimitProbe`.
- Inner-join `ON` conjuncts are not pushed to a table that a nested left join null-extends.
- Key-set batches keep text keys that a case- or trailing-space-insensitive source could treat as equal together.
- The HTTP API sync masking ratchet compares a declared rule with the default redaction for a sensitive column without a stored rule.
- Federated staging audits the source reads that completed even when the caller cancelled or the query timed out.
- A Basic login request that signs the session scheme out (logout) no longer receives a new session cookie.
- An OAuth2 token request in flight while its secret is replaced is not cached, and leaves no refresh token or failure backoff behind.
- A tuple `IN` list whose arity differs from its column list denies every row in the in-memory row filter.
- The `RUNNING` record of a WebSQL statement is persisted before the execution starts and cannot replace a terminal record.
- The Databricks result stream applies the command timeout per read instead of across the whole download and consumer time.
- A product sync webhook whose required audit write fails releases its replay key so the provider's retry is processed.
- Startup next to rows of recently stopped replicas waits up to one liveness window before the cluster topology check aborts the start
  (a startup with a real second replica still aborts, about 31 seconds later).
- YamlDotNet is updated to 18.1.2 (GHSA-r5w3-c3gf-w53h).
- OData `ne` and `not (… eq …)` return rows with NULL, as OData v4 defines.
- Bulk streams and connection pages no longer end early without `hasMore`; Arrow exports report truncation with `X-Autheris-Truncated`.
- REST datasets, bulk and WebSQL results use one JSON value format (ISO dates, numeric unsigned integers, JSON arrays).
- Keyset paging seeks only on keys that cannot be NULL; Oracle `NUMBER` keys and timestamp keys without a zone page correctly.
- Generated SQL keeps the grouping of nested joins and of null tests over negated predicates. SQL Server and Oracle keep NULL for
  projected comparisons.
- `COUNT_BIG` is treated as an aggregate like `COUNT` (#2022).
- SQL Server averages of integer columns keep their fraction, and row caps work with `DISTINCT` and set operations.
- Oracle `DATE` values with a time of day are sent as timestamps. SQL Server time values pass the CDC payload.
- `information_schema` queries of BI tools evaluate aliases, filters, `ORDER BY` and `LIMIT`; aggregates, functions and joins are refused.
- Metric filters apply the time grain of a dbt time dimension, and metric views treat several grants as alternatives.
- The minimum group size applies before `ORDER BY` and `LIMIT`, and also to semantic queries over joins, time grains and metric views.
- Rows of HTTP relations across data sources stay with the parent key that requested them, in the order of the API, with exact integers
  beyond 64 bits.
- GraphQL aggregates work on data products. Configured field sunsetting rules are evaluated.
- Saved query endpoints read chunked request bodies.
- Pattern grants are listed, and an external system can revoke them. Such a revocation reaches all replicas at once.
- A request, its audit entry and its event are stored in one transaction, as are a decision and its audit entry.
- Deputies and grantees are matched on bound identifiers. Saving an attribute definition reports existing consents on its source table.
- Unity Catalog revocations are held back only for the table and schema that could not be planned.
- Catalog resources, semantic models, lineage consumers, OData metadata and procedure outputs name only what the caller may see.
- Catalog search and paging no longer fail on invalid Unicode characters or a single unreadable row.
- An explicitly configured base URL wins over the server named in an OpenAPI 3 document.
- Audit: failed sign-ins are written on a timer and at shutdown, queued query entries are kept when a read empties the queue, and a chain
  scan that overlaps a retention purge is repeated once before it is reported.
- Audited writes no longer slow down with the number of files in the external anchor directory.
- Usage entries that overflow the request buffer are booked to their own table.
- Expired Data Protection keys are resolved against the configured certificates. An app-only Entra token with an empty scope value has no
  scope.
- A shared OTLP HTTP endpoint gets the path of each signal. A draining server reports not ready before it stops listening.
- Migration steps use the configured statement timeout, and pooled SQL Server connections return to the default isolation level.
- Replaced generations of the table cache are removed from disk and memory.
- Embedding calls to Ollama time out after 10 seconds and stop after three failures in a row.
- Helm: a revocation lookup grace of 0 is rendered.
- Examples in `describe_dataset`, `get_golden_queries` and the examples resource never name a column that the caller does not see, with or
  without a GraphQL mapping, and are checked against every table they read (#2053). Join columns of a relation are left out when the
  target column is hidden.
- An upsert cannot move a row out of the update scope of the caller.
- Row-scoped grants next to the protection baseline no longer narrow the rows that the baseline allows.
- A decision on a step-up ticket reads the ticket again, so a ticket rejected on one replica cannot be approved on another.
- The revocation of a grant by an external system takes effect on all replicas at once.
- Erasing the usage data of a user covers raw and pseudonymized keys. The export of grant records states when its audit window may miss
  entries, and marks records before the legacy head as not verifiable.
- Failed notifications no longer fail a submitted request or decision, and a failed owner request for a new object of a pattern grant is
  repeated.
- A failed HTTP API sync keeps undoing the remaining tables when one of them cannot be read.
- Pattern grants get expiry reminders. A tariff version keeps the end date of its predecessor.
- `analyze_query` accepts sorting by the alias of an aggregate. Finished statements over semantic metrics are served again after an
  unrelated governance change.
- OData filters accept GUID literals. GraphQL Parquet output reports truncation. CSV usage exports announce the next page in
  `X-Autheris-Next-Cursor`.
- The outcome of a write procedure is recorded under its own time limit, and a refused write releases its idempotency key.
- Saved SQL endpoints reload from subdirectories and refuse duplicate names.
- Result files of asynchronous jobs are readable only by the user of the service.
- The change stream over all tables continues past a table the subscriber cannot read. The `accessStatus` filter includes tables that are
  readable without a grant.
- Catalog search repeats embeddings that failed while the index was built.
- WebSocket connections accept tokens of OIDC realms with their own scheme.
- REST row writes keep all digits of a decimal value. Extreme Trino wait times no longer fail.
- A failed signature of an audit anchor is repeated after one interval, not two.
- Cross-source queries that join several tables of one PostgreSQL source return the rows of the statement when they filter one of these
  tables, join a derived table, start with the table of another source, use a parameter, reuse an alias or select `alias.*`.
- Cross-source queries resolve names by the SQL scope rules: an alias that equals the name of another table selects its own table, and a
  table that is read twice under the same alias is read whole.
- Row scopes and row policies on date, timestamp and uuid columns work on PostgreSQL, on every channel and for writes, and on HTTP and
  plugin tables, relations and change events (#2066). The value takes the type of the catalog column.
- A mask that shows a number in steps, and a mask on a column of type `timestamp with time zone`, produce valid SQL on PostgreSQL, DuckDB
  and Oracle (#2066). A coordinate mask on a column of whole numbers redacts the value.
- PostgreSQL: null and text values of client parameters compare with date, time, number and uuid columns; OData filters on dates and uuids
  and GraphQL filters on uuids and on data products no longer end in a server error (#2066).
- A row scope of one grant may use a column that another grant masks or hides (#2066).
- Row writes work for callers whose row policy reads its keys from another table (#2066).
- A data product over a table with protected columns loads the masked values. The load of a data product applies the same column policy as a
  query, and a result belongs to the masks it was loaded with (#2066).
- Subgraph results and catalog samples use the masking rule of the access decision (#2066).
- An Arrow export with `?table=` reads the data source that the table name contains (#2066).

## [3.4.0] - 2026-12-20

### Added
- Databricks result streaming (#2006): opt-in `EXTERNAL_LINKS` + Arrow stream result disposition for the Databricks Statement Execution
  API with a host allowlist for result links and streamed byte/row budgets (`ResultDisposition`, `ExternalLinkAllowedHosts`,
  `MaxStreamedBytes`, `MaxStreamedRows`); the default stays `INLINE`.
- Parallel cross-source staging reads (#2005): federated staging honors `MaxParallelSourceReads` with a shared byte/row budget and
  deterministic audit ordering.
- Non-raising expressions under row policies (#2007): accept explicit `try_*` functions (Databricks), `TRY_CAST` to scalar types, and
  `NULLIF` with a safe constant under row policies, with a `HasTryArithmetic` dialect capability.
- Two-phase audit HMAC key rotation (#2011): `GovernanceDb:AuditHmacNextKeyId` / `AuditHmacNextKeyVaultRef` deploy the next key
  verify-only before replicas adopt it.

### Changed
- WebSQL cluster records hold statement metadata only (#2011); a finished result with rows polled on a non-owning replica answers
  `WEBSQL_RESULT_NODE_LOCAL` (use session affinity).
- Datasource secret KEK rotation uses the explicit `datasource-secret-kek-previous` slot (#2011); see the updated runbook.
- Write-procedure row caps are enforced on SQL Server in a gateway transaction; row-scoped ExecuteWrite rules no longer authorize
  procedure calls (#2011).
- External audit anchor signatures are coalesced and created outside the audit write lock (#2011). With an anchor signer configured,
  upgrade all replicas together.

### Fixed
- Code-review findings since v3.0.0 (#2011, #2012): CDC compat-feed events reach every webhook subscription in a cluster, approving
  owners are hydrated for profile-assignment consents, the Arrow table stream uses one schema, HTTP key binding compares typed keys
  canonically, malformed JSON yields NULL/FALSE on SQL Server and DuckDB, the dbt Cloud webhook retry is processed after a handler
  failure, WORM anchor load accepts multi-entry batches, and several hardening fixes (deployment profile, basic-auth lockout, async
  export and in-flight byte bounds, webhook replay keys, Git-sync classification baseline, audit monitor and key ranges).

## [3.3.0] - 2026-12-20

### Added
- Entra Agent ID blueprint admission (#1990, #2000): admit Microsoft Entra Agent ID identities by blueprint via `EntraId:AgentBlueprints`,
  enforcing fail-closed agent-identity fallback rules across table-roots-only access, WebSQL view resolution, and tier limits, and validating
  `EntraId:TenantId` when `AgentBlueprints` are configured.
- Governed SQL JSON support (#1966, #1859): governed `JSON_VALUE` and `JSON_EXISTS` subset in the `TrinoSqlEngine` AST, plus
  `JsonObjectExpression` and `JsonArrayAggExpression` AST nodes with dialect emitters, security guards, and `TrinoSqlEngine.Ast.Generators`
  routing for `TreeSqlCompiler`.
- Streaming async job exports & parity channels (#1860): stream async job exports above 64 MiB with in-flight byte budgets, enforce
  cross-source statement deadlines, and add OData and Trino parity channels.
- Cluster deployment profile & CDC partitioning (#1854): fenced cluster leases, coordination-mode ratchet, CDC stream partitioning,
  cluster-backed WebSQL state, and split storage DI registration.

### Changed
- Policy enforcement & PDP consolidation (#1859): consolidated bypass-flag reads exclusively into PDP decisions, adopted
  `GovernedReadAuthorizer` and `InMemoryDecisionApplier` across read channels, lifted hook and consent deny row filters to typed
  `PolicyPredicate`, pushed down cross-source row policies, and removed `LegacyTextRowFilterEvaluator`.
- Persistence & modular architecture refactoring (#1856, #1857, #1858): extracted standalone governance repositories and stores over
  `IGovernanceDbSession` (eliminating concrete `GovernanceRepository` DI resolutions in `Api` and `Infrastructure`), folded and retired
  `Autheris.Extensions`, split `HandleWebSqlRequest`, and added adapter-namespace and dialect-branch architecture ratchets.

### Fixed
- Security & repository-wide code-review hardening (#1941, #1859): resolved all 50 code-review findings (High, Medium, and Low), hardened
  query-pipeline masking, OLAP, coverage, and concurrency guards, and fixed `AuthPluginHost` assembly-load-context and disposal races.
- SQL compiler & MCP argument validation (#1968, #1987): fail closed on `BETWEEN SYMMETRIC` and partial simple-`CASE` predicates instead
  of dropping them; treat empty optional MCP arguments as omitted and report the argument name and rule in `invalid_arguments`.
- Migrations & Entra realm admission (#1945, #1946): fixed governance migration step 0004 partial-index `NULL` collisions and Entra realm
  admission claim mapping.

## [3.2.0] - 2026-12-18

### Added
- Replaceable secrets (#1936). `PUT /api/v1/catalog/secrets` (no new route) replaces the stored datasource secrets of registration,
  OpenAPI ingestion and access planning in place with `If-Match`; their reference does not change. Rules:
  - Owner path: `GovernanceAdmin`, `OpenApiPublish` for OpenAPI references, or the owner group of the governance domain of the same name.
  - Datasource secrets are never created through this route.
  - The replaced value is retained for 24 hours and `"rollback": true` restores it.
  - Every write is audited `SECRET_WRITTEN` with `action` and `authority`.
- Cross-replica invalidation (#1936). A replacement publishes the reference on `autheris:secrets:invalidate` (Redis when enabled).
  Each replica then drops the cached value and the OAuth2 tokens acquired with it. Stored secrets are cached for at most 30 seconds
  (was 5 minutes), and a restored Redis connection clears these caches.
- Key-encryption key rotation (#1936):
  - A secondary key `datasource-secret-kek-secondary` is accepted for reading.
  - Rows are decrypted only with the key whose id they record; no matching key fails closed.
  - Both keys are re-read every 60 seconds.
  - The background maintenance job (cluster lease `datasource-secrets:maintenance`) re-encrypts rows and retained previous values under
    the primary key and purges expired previous values.
  - Governance step 0007 adds the previous-version columns to `datasource_secrets`.
  - Runbook 10.1 describes the two-phase rotation and the `..data` reload of mounted secret files (no `subPath` mounts).
- Git sync of HTTP APIs and plugin tables (#1940): `tables.<t>` may declare `description`, `owner` (owner group of a governance
  container; the table is assigned to it), `classification`, per-column `classification` / `pii` / `maskingRule`, and `consent:` entries,
  planned and applied with the table in the same `sync/apply` plan (`governance[]` in the plan, covered by `planHash`; plan hashes of
  commits without these keys are unchanged). Everything except `description` needs the `GovernanceAdmin` role of the sync identity
  (`GOVERNANCE_ROLE_REQUIRED`). Git only tightens: a lowering rejects the whole commit (`GOVERNANCE_LOWERING_REJECTED`), as in the dbt
  governance import. Consent follows the consent manifest rules, including the four-eyes rule (no grant to the sync identity or its
  groups) and the refusal of an Allow on secret data (`CONSENT_REJECTED`). New audit event `HTTP_API_SYNC_GOVERNANCE_APPLIED`.
- Declarative HTTP tables (#1924): wire names for query parameters (`x-autheris-query-name`, `tables.<t>.queryNames`, automatic for
  `name[]` / `name[key]`), repeated values for array parameters (`WHERE devices IN (...)` sends `devices[]=a&devices[]=b`, at most 100),
  constant query parameters (single-value `enum`, `x-autheris-fixed-query`, `tables.<t>.fixedQuery`), `x-autheris-complete-response` /
  `tables.<t>.completeResponse`, `x-autheris-expected-rows` / `tables.<t>.expectedRows`, native HTTP Basic authentication
  (`auth.type: basic` with `username` + password secret, or a `user:password` secret), and a dry-run warning when an operation path
  repeats the `baseUrl` path.
- Cross-source joins on HTTP operation arguments (#1924): a WebSQL join on a declared path or query parameter of a declarative HTTP table
  (`JOIN dom.api.lookup s ON s.devices = c.serial_number`) binds the governed, `Clear` join keys of the other table as that argument
  (one request per key, or repeated-value batches for an `array` parameter that is also a response column), bounded by
  `DynamicKeySet:MaxKeySetKeys` / `MaxKeySetBatches` (`LIMIT_EXCEEDED` before any request for a required argument). Rows are attributed
  to their requested key; a parameter that is not a column is staged as a join column. The statement price adds
  `requests * QueryCost:CostPerSingleRowLookup` when the driving table has a row hint (dry run and admission alike).
- HTTP plugin tables (#1930): plugin tables are declared through Git sync (`kind: plugin` in `*.api.yaml`, no OpenAPI file: plugin
  name, columns with `sensitive` flags, `primaryKey`, `arguments` with `type` / `required` / `array`, `expectedRows`,
  `maxConcurrentCalls`, `timeoutSeconds`) and through the Catalog API (`PUT /api/v1/catalog/datasets/{id}/definition` with
  `kind: "plugin"` and `?dryRun=true`). The plugin must be loaded on plan, apply and dry run (`PLUGIN_NOT_LOADED`); Git-managed plugin
  tables follow the HTTP sync lifecycle (governance ratchet, deactivation, retire, drift `DATA_SOURCE_TYPE_DIFFERS`, plan hash over the
  plugin contract). A declared plugin table hands only its declared, typed and bounded arguments to the plugin. Sample plugin project
  `samples/Autheris.Samples.WeatherPlugin` (references, packaging, SHA-256 for `TrustedPluginHashes`, sync declaration) and reference
  doc F-EXT-02.
- HTTP plugin settings and scoped secrets (#1935): `kind: plugin` declarations take a non-secret `settings` map at source level and per
  table (table keys override), and a `secrets` map of names to references in the new operator-provisioned plugin namespace
  `datasource:{domain}:_plugin:{sourceName}:{key}` (file mount `autheris-datasource/{domain}/_plugin/{sourceName}/{key}`; never settable
  at runtime or through API registration). Plugins read them through `PluginExecutionContext.Settings` and
  `PluginExecutionContext.Secrets`, which resolves only the names declared for the table and fails closed. Settings are validated
  (key grammar, 32 entries, 1024 characters, secret-like keys and secret-shaped values refused with `PLAINTEXT_SECRET_FORBIDDEN`),
  covered by the plan hash and stored with the call contract. The Catalog API accepts `plugin.settings` and refuses `plugin.secrets`.
  Each plugin receives its own configuration section `Gateway:Plugins:Settings:<Name>`. The sample plugin serves two sources with
  different base URLs and API keys.
- Server-managed plugin secrets (#1935): plugin declarations may also reference `datasource:{domain}:_pluginstore:{sourceName}:{key}`,
  stored encrypted in `datasource_secrets` (same key-encryption key and format as datasource secrets). The new generic route
  `PUT /api/v1/catalog/secrets` creates a secret, or replaces it in place with `If-Match` (optimistic concurrency, `409` / `412`);
  `?dryRun=true` validates and answers existence and ETag. The write privilege is decided per reference kind; this release accepts only
  `_pluginstore` references (`GovernanceAdmin`). Values are write-only; every write is audited as `SECRET_WRITTEN` (with `refKind`, fail
  closed) before it happens. Replicas cache a resolved plugin secret for at most 30 seconds; mounted plugin secrets are re-read on every
  use (Kubernetes `..data` swaps apply without restart). Other datasource secrets stay write-once.
- Joinable HTTP plugin tables (#1930): declared plugin tables whose plugin is listed in the new
  `Gateway:WebSql:CrossSource:AllowedPlugins` (default empty, fail closed) take part in WebSQL cross-source joins and GraphQL cross-source
  relations: argument pushdown (`=`, `IN` for `array` arguments), key binding of the governed `Clear` join keys exactly like declarative
  HTTP tables (#1924; `MaxKeySetKeys` / `MaxKeySetBatches`, `LIMIT_EXCEEDED` before any call, audit without key values) and pricing by
  `expectedRows` and call count. Declared plugin tables appear in the GraphQL catalog schema with their arguments. Every plugin table
  call now runs in a per-plugin bulkhead (16 concurrent calls, circuit after abandoned calls) with a deadline (`timeoutSeconds`, default
  30 s); refused, timed-out or failed calls answer `HTTP_UPSTREAM_ERROR` (503 / 504 / 502) without the plugin's message.
- OLAP stages HTTP plugin tables (#1934): `POST /api/v1/olap/query` accepts declared plugin tables whose plugin is listed in
  `Gateway:WebSql:CrossSource:AllowedPlugins`. Such a request is cross-source (OLAP's own gate still needs `Olap` in
  `CrossSource:AllowedTransports`) and is staged through the shared WebSQL federation staging: `=` / `IN` argument pushdown, key binding
  of the governed `Clear` join keys (`MaxKeySetKeys` / `MaxKeySetBatches` fail with `400 SQL_LIMIT_EXCEEDED` before any call), plugin
  bulkhead and deadline (`HTTP_UPSTREAM_ERROR` 502 / 503 / 504), row policies and masks on both sides, OLAP budgets (the smaller of the
  `CrossSource` and `DuckDbOlap` values), the cross-source source-read audit without key values, and key-bound joins priced with their
  calls. Unlisted or undeclared plugin tables and lakehouse tables are still rejected. A declarative HTTP table in the same request as a
  federated plugin table is staged under the WebSQL federation rules (auth-mode allowlist, `CompleteResponse`, argument pushdown, key
  binding); OLAP requests without a plugin table are unchanged. Doc F-DATA-03, F-EXT-02.
- Runtime peer detection (#1854): every replica writes a heartbeat row into the governance database (new table `cluster_nodes`,
  governance schema step 0006 for both engines; database time only). Replicas without shared cluster state (`Caching:Redis:Enabled=false`)
  that overlap longer than `HighAvailability:TerminationGracePeriodSeconds` + 5 minutes + 30 s (a rolling update stays within it), or a
  start next to two or more live replicas, are a topology conflict: outside Development the start aborts, or every request except
  `/health/*` and `/metrics` answers `503 CLUSTER_TOPOLOGY_CONFLICT` (`Retry-After: 30`) until the extra replicas are gone. A failed
  heartbeat keeps the last verdict. New health component `ClusterTopology`, gauges `autheris_cluster_live_nodes` and
  `autheris_cluster_topology_conflict` (Prometheus: `autheris_metrics_autheris_cluster_...`). Re-run the app role grant script after the migration so the runtime role can write the table.
- Key custody and rotation (#1862): `IAsymmetricSigner` abstraction for the audit chain anchor signer and the grant-record signer,
  with the in-process PEM signer as default and an Azure Key Vault / Managed HSM signer (`Azure.Security.KeyVault.Keys`,
  `DefaultAzureCredential`). A versioned key identifier (`https://<vault>.vault.azure.net/keys/<name>/<version>`) in
  `Audit:ChainAnchorSignerKeyVaultRef` or `Gateway:Governance:GrantRecords:SigningKeyVaultRef` signs remotely (only the SHA-256 digest
  leaves the process, the private key never enters it); unversioned or non-Azure key references fail the startup. Audit entries record
  the id of their HMAC key (`GovernanceDb:AuditHmacKeyId`, new nullable column `AUDIT_LOG_ENTRIES.key_id`, governance schema step
  `0005`); verification selects the key by id, retired keys stay verifiable through `GovernanceDb:AuditHmacRetiredKeyVaultRefs`
  (`legacy` names the key of entries without id), and an unknown key id is a chain violation. Rotation runbook in
  `docs/operations-runbook.md` (4.ab1); the threat model now states that the anchor key is in a separate trust domain only with a
  Key Vault key.
- OAuth2 password grant for declarative HTTP/REST data sources (#1915): Git sync `auth.type: oauth2_password` with non-secret
  `tokenUrl`, `clientId`, `username`, `clientAuthMethod` (`client_secret_basic`, `client_secret_post`, or `none` for a public
  client) and optional `scope`. `secretRef` holds the user password, `<key>-client-secret` in the same namespace the client
  secret. Tokens use the existing cache, expiry skew, back-off, token URL egress checks and scrubbing; a returned refresh token is
  used first and a rejected refresh falls back to the password grant once. Plaintext `password`, `clientSecret` or `refreshToken`
  fields and a missing `secretRef` are rejected in plan and apply. The grant is deprecated in OAuth 2.1 and is opt-in per source;
  client credentials remain the recommended flow. The connectivity test (`POST /api/v1/catalog/datasources/{id}/test`) covers the
  new mode, and `CrossSource:AllowedHttpAuthModes` does not include it by default.
- Catalog search input (#1901): the `TagsAndOwner` field (weight 5) is filled from the domain, the dataset tags and the display names
  of the active owners (never e-mail addresses or SIDs; an owner lookup failure indexes without owners). The dbt import takes a title
  from `meta.display_name` (or `meta.autheris.display_name`) for sources, models and columns; a title set in Autheris is kept unless
  `updateDisplayNames=true` (#1707, #1717), and column titles rank like column names. `meta.search_terms` (or
  `meta.autheris.search_terms`) on tables and columns is indexed in a new search field weighted like the display name (column terms
  like column names, never for callers who cannot see the column text), bounded to 20 sanitized terms. New settings
  `Gateway:CatalogSearch:Synonyms` and `Gateway:CatalogSearch:StopWords` (default: the former built-in lists) and
  `Gateway:CatalogSearch:GermanWordForms` (default `false`: light stemming and compound parts at words of the caller-visible
  catalog, at index and query time). The #624 relevance set gains cases for tags/owner, titles, search terms and word forms.
### Changed
- Declarative HTTP tables (#1924): a non-success upstream status answers `HTTP_UPSTREAM_ERROR` (502, message with the numeric status
  only) instead of `INTERNAL_ERROR`. A WebSQL statement that reads exactly one HTTP table is priced at, and delivers at most, the
  table's row bound (`expectedRows`, else `maxPages * defaultPageSize` of a paginated table) instead of the installation row limit.
- Typed query channel (#1860, first slice): one channel table (`IngressChannels`) now derives the `SqlTransports` names, the
  decision-point transport, the ingress flag, the cost-metering class and the product-read exemption. `Parquet` is now a valid
  `WebSql:CrossSource:AllowedTransports` entry (it was missing from the validation list); `ProductLoad` stays unlistable. Governed SQL
  reads are now decided on the transport of their channel (Trino, MCP, REST, Arrow export, OLAP, ...) instead of always `WebSql`, and
  REST/OData/GraphQL/MCP table reads on the ingress they arrived on instead of always `Rest`; unknown transports are still judged as
  `WebSql`. Read decisions do not depend on the transport except for procedures, so no access changes today; a future
  channel-scoped rule can only deny on a channel where it previously allowed (fail closed). A gateway-planned single-table read
  passes its decision-point decision to the rewriter instead of being decided a second time. The `WEBSQL_QUERY` audit record carries
  the new `channel` field.
- No dialect defaults in the row-filter pipeline (#1860): `IRowFilterSqlBuilder`, `IRlsFilterGenerator` (`BuildCrossSourceSetFilter`
  now takes the dialect before `maxBatchSize`), `IConsentResolutionService.ResolveAccess` and
  `IParameterBudgetProvider.CalculateEffectiveChunkSize` require the dialect argument instead of silently defaulting to SQL Server. A new
  architecture ratchet (`dialect-default-parameters.txt`) keeps new `DatabaseDialect` parameter defaults out of production code.
- Query enforcement convergence, first slice (#1859):
  - GraphQL tree statements now run under the overall statement deadline of the data source profile (`QueryTimeoutSeconds`, as
    for WebSQL; a deadline hit is a timeout) and write a fail-closed `GRAPHQL_TREE_STATEMENT` audit record with the keyed compiled-statement
    digest (`sql.compiled_digest`, no bound values; `compiledSql` only with `Audit:StoreCompiledSql`) before they execute. Without a usable
    audit key the statement does not run.
  - The dialects that offer nested GraphQL relations come from the built-in dialect descriptor (`SupportsTreeCompile`) instead of a second
    hard-coded list in the tree compiler.
  - WebSQL single-source and cross-source federation share one read-authorization stage (`GovernedReadAuthorizer`). The rule "Virtual
    Filters are configured but the caller has no user SID under the consent bypass" now lives in the decision point and denies such reads
    with `VF_ENFORCEMENT_UNAVAILABLE` on every channel (it held only for federation before). The unused Virtual Filter fallback of
    federation was removed.
  - Subscription revalidation decides only through the decision point: without one it ends the stream (no fallback to the table-access
    resolver), and a wildcard subscription with no table to authorize against is ended too.
  - The in-memory backend of the row-policy predicate IR reports unsupported predicates explicitly and evaluates single rows without
    allocation (change detection, cross-source relation rows, streaming, per-cell policies). A differential test evaluates the SQL backend
    (rendered predicate on DuckDB) and the in-memory backend on the same rows for every policy shape; an architecture ratchet keeps the
    reads of `IsConsentBypassed` / `IsColumnMaskingDisabled` outside the decision point from growing.
- One topology policy (`ClusterTopology`) replaces the four duplicated `Replicas > 1 || MultiNodeClusterMode` checks (#1854).
- The catalog change indexer sweeps under the cluster lease `catalog:change-indexer` (one replica per trigger; without the lease when
  Redis is unreachable), and one replica per interval verifies the audit hash chain and shares the verdict with the others; the shared verdict is authenticated
  with an HKDF sub-key of the audit HMAC key, and a forged, altered or stale verdict is never adopted (the replica verifies itself) (#1854).
- Concurrency limits (`DataSources:MaxConcurrentReadsPerUserAndTable`, tier `MaxConcurrentQueries`, `DuckDbOlap:MaxConcurrentQueries`)
  are documented as per-replica limits; runbook section 12 lists the state that stays per replica (#1854).
- Control-plane authorization (#1861, continued): the remaining inline role checks of the REST endpoints (`EndpointSecurity.IsGatewayAdmin`
  and its callers, caller-attribute administration, dbt, CDC streaming and stream administration), the GraphQL catalog mutations and the
  configured required-role gates of catalog discovery and governed procedures are named privileges (`ControlPlanePrivileges`,
  `GatewayPolicies`, `GraphQlCallerPrincipal`) with unchanged semantics; the inline-role-check ratchet is lowered. The identity
  pipeline now derives the typed identity facts once per request and stamps them on the principal (pipeline-issued claim
  `autheris:identity_facts`, inbound copies stripped); `IdentityFactsReader` reads only the stamp, without a raw-claim fallback (a
  principal without a stamp is never internal through Entra tenant binding), and MCP sessions carry the stamped facts. Scope-claim
  type checks outside the identity pipeline use `TokenAccessScope`; the raw-claim ratchet is lowered. The OpenMetadata webhook rejects
  a payload `timestamp` outside the verifier window (5 minutes) with the same 401 as a bad signature.
- Module contract and extension cleanup (#1857): modules are in-tree and versioned in lockstep with the host (ADR-021). The loader keeps
  the exact `hostVersion` match and no longer compares the manifest's `abstractionsVersion`, which stays in the signed manifest as an
  informational field; signature, keyring, revocation and file-hash checks are unchanged. The OpenMetadata permission sync scheduler
  moved from core (`Autheris.Application`/`Autheris.Extensions`) into the `openmetadata` module, which registers it while
  `Gateway:OpenMetadata:Enabled` is true (same lease, schedule and keys). `PluginManager` and `AuthPluginHost` share one trust gate
  (`TrustedPluginDirectory`): both sort candidates, skip signed module directories and reject an unparsable `manifest.json` with a
  `SecurityException`. The unused `Autheris.Extensions.Governance.IGovernanceWorkflowHook` alias and `ICatalogLookup` were removed.
  The vendor-namespace ratchet matches any namespace segment, and the project-edge ratchet scans `modules/` and rejects stale lines.
- Release modules are built and signed once per tag (#1865): `release.yml` (job `module-package`) is the only job that builds the
  modules and holds the module signing key. The `autheris-full` image build no longer rebuilds or re-signs them; it downloads
  `Autheris-modules-<version>.tar.gz` from the release of the tag, checks its checksum and entries, verifies every module against the
  release public key embedded in the host and the signed version against the tag, and ships the modules unchanged, so the release
  archive and the full image carry byte-identical modules. The full image job no longer uses the `module-release` environment.
- Container image (#1865): the image no longer sets the SQLite default
  `Gateway__GovernanceDb__ConnectionString="Data Source=/app/data/governance.db"` (no supported provider accepted it). The governance connection string must be supplied at runtime as before; an image without it
  still fails startup. `IGatewayStatePaths` drops the unused SQLite file and in-memory connection string builder.
- Audited governance writes serialize for a shorter time (#1855). Concurrent synchronous (Tier-A) audit appends of one replica are
  group-committed: the caller that holds the append lock writes every queued entry as one chained batch, with one chain-lock
  acquisition and one commit, and completes all callers of the batch. Every governance-store transaction with audit entries (consent and
  request decisions, revocations, expiry, workflow administration, profile assignments, UC provisioning, virtual filters) now
  takes the cluster-wide audit-chain lock right before its commit instead of at its first audit write. The lock no longer covers
  the rest of the transaction and is always the last lock taken. The tail read under the lock is asynchronous. The chain stays strictly ordered, gap-free and verifiable on PostgreSQL
  and SQL Server. The audit-failure policy is unchanged: a failed append fails every caller of its batch or refuses the commit. A
  transaction that commits without appending its deferred entries gets them appended separately and is reported as not acknowledged.
  New benchmark `benchmarks/load/run_audit_append.sh` (`Autheris.Benchmarks audit-append`). On the reference run, PostgreSQL
  synchronous appends rose from about 120 to about 2,200 ops/s with 24 writers on one replica.
- Control-plane authorization (#1861): named control-plane privileges (`ControlPlanePrivileges`) replace inline role checks in the
  governance explanation, effective-filter, virtual-filter, data-product, schema-publishing, metric-definition, grant-list, column
  classification, query-analysis and wildcard CDC subscription paths. The remaining `"GovernanceAdmin"` string comparisons (GDPR
  disclosure report, lineage impact analysis, GraphQL compliance report, wildcard CDC subscriptions) are gone: a raw role value that the
  realm role allowlist or the strict role parser rejects no longer grants these views. New architecture ratchets: inline role reads
  outside `Security/` and raw identity claim reads (`tid`, `iss`, `scp`, `scope`, `azp`) outside the identity pipeline may only fall, and
  role-name literals in comparisons are banned. `InternalAudienceResolver` reads typed `IdentityFacts` (tenant-bound Entra issuer,
  realm, audiences, guest marker, subject kind, client id) from one reader instead of parsing token claims itself.
- Inbound webhooks (#1861): OpenMetadata, dbt Cloud, product sync and virtual-filter config sync use one `InboundWebhookVerifier`
  (size cap, timestamp window where the wire format signs one, constant-time HMAC-SHA256, replay store; fail closed when the replay
  store is unavailable). Wire formats are unchanged. Every signature, delivery-header or timestamp failure answers the same 401 problem
  body (`WEBHOOK_SIGNATURE_OR_FORMAT_INVALID`); the virtual-filter webhook answers 401 instead of 400 for a missing `X-GitHub-Delivery`
  header. OpenMetadata and dbt Cloud deliveries with a byte-identical body are now also refused by the core replay store within
  15 minutes (OpenMetadata 400, dbt Cloud 200 "duplicate", as for a replayed event id).
- Health probes (operators: probe semantics, #1853): `/health/ready` reflects only conditions under which this replica cannot serve
  while others could: draining, warm-up, GraphQL executor gate, MCP schema discovery, governance store initialization, a governance
  schema newer than the binary or not verified since start, DANGER switches outside Development, and a readiness probe that does
  not finish within 5 s. An outage of a dependency shared by all replicas no longer makes every replica unready. This covers the
  governance database, Redis, the audit pipeline and chain verification, and the default data source. Such an outage is reported
  as a degraded component in `/api/v1/governance/system/health`, in the new gauge `autheris.health.component.healthy{component}`
  (evaluated every 15 s), in one log line per state change, and by the Helm alert `AutherisDependencyDegraded`. The affected
  requests fail closed per request. A governance connection failure now answers `503 GOVERNANCE_STORE_UNAVAILABLE` with
  `Retry-After: 5`; before, it answered `503 SERVICE_UNAVAILABLE`, `500` or `504`, depending on the driver error. Redis keeps its
  in-memory rate-limit fallback, and token revocation stays fail-closed (`503 TOKEN_REVOCATION_UNAVAILABLE`). The governance
  schema version is re-read with a 2 s limit. A failed re-read keeps the last verdict.
- `Gateway:Audit:FailReadinessOnChainViolation` now defaults to `false`. A detected audit chain violation is reported as an unhealthy
  `AuditChain` component and enforced per request by `Gateway:Audit:OnChainViolation`. Set it to `true` to restore the
  fleet-wide readiness failure. A chain verification run that cannot complete never fails readiness.
- Helm: the readiness probe sets `timeoutSeconds: 6` (the gateway limits its own check to 5 s) and the liveness probe
  `timeoutSeconds: 3`.
### Fixed
- Declarative HTTP tables (#1924): a query parameter with an array-style name (`devices[]`) is no longer dropped silently when the
  request URL is built (the upstream then answered 400 and the caller saw `INTERNAL_ERROR`); it is sent under its wire name, and a
  required parameter that can never be sent fails before any request (`HTTP_REQUIRED_ARGUMENT_MISSING`) or rejects the Git-sync commit
  (`FIELD_INVALID`). The connection test now targets `baseUrl` + path like the runtime (the `baseUrl` path was dropped).
- Shipped alerts and dashboard query metrics that `/metrics` exports (#1852). The four PrometheusRule alerts selected series that
  never existed on the Prometheus path (`http_requests_total`, `http_request_duration_seconds_bucket`, `autheris_cluster_state_connected`,
  and `autheris_audit_dead_letter_total` without the meter prefix the exporter adds), so none of them could fire. `/metrics` now exports
  the ASP.NET Core hosting meter (`microsoft_aspnetcore_hosting_http_server_request_duration` histogram with route template, method
  and status code; `..._http_server_active_requests`) and the Kestrel meter, and a new gauge
  `autheris_core_autheris_cluster_state_connected` (1 while the Redis cluster state store is connected, 0 when it is not; no series
  without Redis). The alerts use these series; the latency alert ignores WebSocket sessions (status 101).
- OTLP now exports every `Autheris.*` meter, as `/metrics` already did (`Autheris.Governance` and `Autheris.Plugins.Auth` were missing).
  `System.Net.Http` stays OTLP-only.

### Changed (breaking)
- **Breaking for plugins:** data source plugins, plugin event listeners and action handlers are no longer created through the host service
  provider (#1935). A plugin receives only its own configuration section `Gateway:Plugins:Settings:<Name>` as `IConfiguration` (a
  detached copy), logging, the SSRF-protected `IHttpClientFactory` and `TimeProvider`; the host configuration, `IKeyVaultSecretProvider`,
  options and other host services are no longer injectable. A plugin whose constructor needs them falls back to its parameterless
  constructor or is not loaded (warning names the type). Move plugin configuration to `Gateway:Plugins:Settings:<Name>` and credentials
  to declared plugin secrets. The deprecated compatibility switch `Gateway:Plugins:AllowHostServices=true` restores the previous
  behaviour and logs a warning on every plugin load.
- **Breaking for configuration:** the PostgreSQL logical replication CDC service was a registered stub (it logged "not implemented"
  and stopped) and is removed with `Gateway:PostgreSqlCdc`; any key of that section now fails the start and names
  `Gateway:CustomQueryPoller` for PostgreSQL change capture (#1854).
- **Breaking for configuration:** the global inbound-webhook bypass `Gateway:Insecure:danger_bypass_webhook_signature_validation` and
  `Gateway:Insecure:danger_allow_anonymous_webhooks` are replaced by per-webhook flags `Gateway:Insecure:danger_bypass_openmetadata_webhook_signature`
  and `Gateway:Insecure:danger_bypass_dbt_cloud_webhook_signature` (#1861). They are DANGER switches (startup fails outside Development)
  and the webhook endpoints honour them only in the Development host environment. The removed keys fail startup when present, whatever
  their value; `Gateway:OpenMetadata:` / `Gateway:Dbt:danger_bypass_webhook_signature_validation` now name the per-webhook flag.
- **Breaking for dashboards and alerts:** the Grafana dashboard `gqlgateway-dashboard.json` in `deploy/containers/monitoring/dashboards`
  ("GqlGateway Benchmark Dashboard", uid `gqlgateway-bench`) is replaced by `autheris-dashboard.json` ("Autheris Gateway", uid
  `autheris-gateway`), which queries only exported series (the old one queried `gqlgateway_*`, `http_requests_received_total` and the
  suppressed prometheus-net default process metrics).
- **Breaking for dashboards and alerts:** three instruments without the `autheris` prefix are renamed: `authz_dependency_failure_total`
  to `autheris_authz_dependency_failure_total`, `discovery_failures_total` to `autheris_discovery_failures_total` and
  `discovery_access_view_cache_total` to `autheris_discovery_access_view_cache_total` (Prometheus:
  `autheris_metrics_autheris_...`). Instrument names now follow one convention enforced by an architecture test, and a second test
  fails when a shipped alert or dashboard selects a series that is not exported (docs/operations-runbook.md, section 14).

### Removed
- **Breaking:** the OpenMetadata module (`Autheris.Modules.OpenMetadata`) and the generic data catalog provider abstraction it was the
  last implementation of (`IDataCatalogClient`, `IDataCatalogSyncService`, the periodic catalog sync background service) are removed
  (#1921, contributed by PhilSchick; ADR-010 amended). Metadata ingestion through dbt, OpenAPI and the Catalog API / GraphQL
  administration is unchanged.
  - **API:** the GraphQL mutations `syncOpenMetadata` and `syncDataCatalog` (with their payload types) and the route
    `POST /api/v1/webhooks/openmetadata` are gone; the dbt Cloud webhook is unchanged.
  - **Configuration:** `Gateway:OpenMetadata` (every key), the catalog sync members `Gateway:Catalog:Enabled`, `Provider`,
    `SyncIntervalMinutes`, `ActivateNewTables`, `TagToMaskingRuleMap`, `GdprArticle9Tags` and `PiiTags`, and the DANGER switch
    `Gateway:Insecure:danger_bypass_openmetadata_webhook_signature` fail startup when present, whatever their value, with a message naming
    the removed key. `Gateway:OpenMetadata:warn_ignore_webhook_timestamp_tolerance` and
    `Gateway:OpenMetadata:danger_allow_untrusted_certificates` no longer point at a `Gateway:Insecure` replacement. `openmetadata` is no
    longer a known module id, and listing the removed egress integration `OpenMetadata` in `Gateway:Egress:TrustedIntegrations` fails
    validation.
  - **Data:** consent and grant rows with the grant source `OPENMETADATA_SYNC` stay readable; nothing writes it any more.
  - **Audit:** the event type `DATA_CATALOG_SYNC` is no longer written.

### Added
- Stored procedure table resolution through data source mappings (#1900): `referenced_tables` and `result_table` of a declaration also
  resolve under a `Gateway:Dbt:DatabaseMappings` or `Gateway:WebSql:DataSourceMappings` name that maps to the procedure's own
  `data_source`, so dbt-registered tables need no duplicate catalog entry. All declared tables resolve under one name (the data source
  first); a mapping to another data source never counts.
- Pending stored procedures are visible (#1900): every transition to `Pending` is logged once per declaration and reason at Warning
  with the reason code and detail, and `GET /api/v1/procedures` lists non-active declarations with `state`, `reasonCode` and
  `reasonDetail` for `GovernanceAdmin`/`GatewayAdmin` callers (unchanged for everyone else).

### Changed
- `mode: write` procedure declarations no longer need `result_table` and `outputs` (#1900); they return no rows. `referenced_tables`
  stays required, read procedures keep the full contract. `DECLARED_CONTRACT_INCOMPLETE` now names the missing keys.

### Documentation
- `f-sql-02-governed-stored-procedures.md`: valid Databricks write example, required keys per mode (`mode: write` needs `schema` and
  `product_owner`), table resolution including mappings, pending reasons.
- Docs match the system (#1863): the threat model is rebuilt per trust boundary and channel (identity realms, the decision point and
  its enforcement points, MCP, SCIM, Arrow, webhooks in and out, modules and plugins, key custody, outbound credentials, Databricks
  on-behalf-of and Unity Catalog provisioning) and names the security architecture tests per boundary. The channel coverage matrix
  names the query paths outside the AST engine and shows that procedures, OLAP and change detection apply the scope limits; a new
  architecture test keeps it consistent with the code. arc42 gets a query pipeline view, building blocks from the project graph and
  corrected layering statements; ADR-002, ADR-006, ADR-017 and ADR-020 get alignment addenda (node-local statement and job state).
  `DuckDbOlap:MaxConcurrentQueries` defaults to 2 in the configuration guide, as in code.
- Removed the stale static GraphQL schema (docs/schema) and OData OpenAPI file (docs/openapi): the GraphQL SDL
  (`/graphql?sdl`) and the OData `$metadata`/`$openapi` documents are generated per catalog and caller by the running gateway. An
  architecture test keeps static contract files out of `docs/` and retired plan documents out of code comments.
### Fixed
- Declared table relations no longer depend on the GraphQL catalog schema (#1902): with `Gateway:GraphQL:SchemaPartitioning`
  (`NoCatalogTables`, `ByConsentScope`, `ByPermissionTier`) the MCP tools `search_catalog` (`includeJoins`, `join_relations`) and
  `describe_dataset` (compact `relations`, and `graphql.relations` of the full format), as well as the join relations of the REST
  catalog search, returned no relations for tables outside the schema. The relations now come from the stored relations and are the
  same as in the default mode; a GraphQL relation field is named only where the live schema has it. Visibility rules are unchanged:
  a relation towards a table the caller cannot see stays hidden.
### Security
- HitL step-up single use across replicas: `Gateway:HitLStepUp:FailClosedOnClusterPartition` now defaults to `true`. While the shared
  cluster state (Redis) is unreachable, a step-up ticket is neither issued nor redeemed: HTTP surfaces answer `503` with the code
  `STEP_UP_UNAVAILABLE` and `Retry-After: 5`, MCP tools the error `STEP_UP_UNAVAILABLE` with `retryAfterSeconds`, and the refusal is
  audited (`StepUpApprovalAttempted`, stage `unavailable`). An approved ticket is not consumed by the refusal and can be redeemed once
  the cluster state is reachable again. Single-node deployments with the in-memory cluster state are unaffected.

### Changed
- `Gateway:HitLStepUp:FailClosedOnClusterPartition = false` must now be set explicitly to keep the former per-replica fallback during a
  cluster-state outage; with it an approved ticket can be redeemed once on each replica while the outage lasts.

### Internal
- Architecture (#1858): `Program` and every host-shaped test compose the gateway through one entry point,
  `AddAutherisGateway` (configuration guards, options, infrastructure, authentication, GraphQL, jobs and modules), so the DI snapshot
  and scope validation certify the production graph. Security-relevant constructor dependencies (`IAccessDecisionPoint`, `IAuditWriter`,
  `IConsent*`) are required in 18 more services (a missing registration now fails start-up instead of skipping the check or the
  audit); an architecture test bans new optional ones and ratchets all other optional interface constructor parameters. New
  shrink-only ratchets for type size summed across partial files and for method size. The Redis services read
  `IOptions<CachingOptions>` instead of the whole `GatewayOptions` (ceiling 210 to 192).
- Governance persistence decomposition, first slice (#1856), no behaviour change: the aggregated governance repository interfaces lost
  their 21 default members that threw `NotSupportedException` at run time (discovery artifact members removed in favour of
  `IDiscoveryArtifactStore`, the dataset settings members moved to the new `IDatasetSettingsRepository`, the remaining ones are
  required members; `GetTablesChangedSinceAsync` returns null for "no change feed", which callers treat as a full reload). Documents
  and doc links, usage accounting, trusted documents and discovery artifacts are standalone stores over the new
  `IGovernanceDbSession` seam, registered directly on their interfaces; table write policies, procedure definitions, the lineage graph
  and on-demand products no longer depend on the concrete repository. The table write policy and procedure definition upserts are
  generated by the new `IGovernanceSqlDialect.UpsertBound` (same SQL text as before), which replaces the unused `Upsert` member. New shrink-only architecture ratchets for throwing
  interface defaults, engine type checks outside the dialect classes, repository partials and interfaces, and concrete repository
  dependencies; the governance repository line budget went down.

## [3.1.0] - 2026-12-15

### Added
- Stored procedure endpoints on Databricks (#1886): Databricks data sources are admitted for read and write procedures (`kind: procedure`).
  The call is one `CALL` statement over the quoted three-part name (configured catalog plus the declared `schema.procedure`) with bound
  named arguments, without session state or a transaction; consent, the `ExecuteWrite` grant and the intent/outcome audit are unchanged.
  A `rls: session-context` definition must bind `user_sid` to a procedure parameter, parameter types without a Databricks mapping
  (`smallint`, `tinyint`, `real`, `uniqueidentifier`) and `kind: tvf` are refused at admission, and an `ExecuteWrite` grant with a row cap
  (`MaxRowsPerStatement`) is refused for a Databricks procedure (403, audit reason `write-row-cap-unenforceable`) because Autheris cannot
  roll the call back. Raw DML against Databricks stays refused (`DML_NOT_SUPPORTED_FOR_SOURCE`).

### Fixed
- WebSQL result cache (#1884): a paged request whose statement cannot take a page (`statement_has_limit`, `order_by_required`) at
  offset 0 is now cached like the same request without `page`. It runs exactly like the unpaged statement, so it uses the same cache
  entry (same key, caller and policy binding unchanged) instead of being reported `ineligible` with `paging_unavailable`. The response is
  unchanged on hit and miss: the whole result, no `next`, the `pagingUnavailable` reason. Any page offset above 0 on such a statement
  stays refused with `SQL_PAGING_UNSUPPORTED`.
- Data products (#1885): a procedure product created by `products/sync` (`*.proc.yaml`) now stores the tables its declaration reads
  as base objects: the procedure first, then `result_table` and `referenced_tables`, resolved in the procedure's own data source.
  The owner of such a product therefore shows the contact of the governance domain of these tables when that domain is owned by
  the same group as the product (#1761); a domain owned by another group still never lends its contact. The tables also appear in
  the product's `base_objects`, and their owners are notified on creation and change, as for view products. Sync validation is
  unchanged: an unregistered table still refuses the commit with `PROCEDURE_TABLE_NOT_REGISTERED`. A procedure product created
  over the REST API keeps the procedure as its only base object. Existing synced procedure products get their tables on the next
  sync, which plans them as `Change`; no migration is needed.

## [3.0.0] - 2026-12-14

### Changed (breaking)
- Single governance domain (#1851): Autheris no longer has tenants. One deployment is one governance domain; the tenant dimension is gone
  from the code, the governance schema, the API, tokens and cursors, configuration and the module abstractions.
  - Requests carrying an `X-Tenant-ID` header are rejected before authentication with 400 `TENANT_HEADER_NOT_SUPPORTED` (the value is
    never echoed). The Envoy ext_authz check route is exempt because it forwards the headers of the checked upstream request. The query
    selectors `?tenant=` and `?tenantId=` still answer 400 `INVALID_QUERY`. Subgraph requests no longer carry a tenant header.
  - Roles: `GatewayAdmin` replaces `ClusterAdmin` and `TenantAdmin`; the names `TenantAdmin`, `PlatformAdmin` and `ClusterAdmin` stay
    accepted as aliases. `GatewayAdmin` does not imply `GovernanceAdmin`, the filter, caller-attribute, data-product, deputy-sync or
    consent-reviewer roles. Prefixed role values (`x:Role`) grant nothing. `DataProductAdmin`, `DataProductSync` and `DeputySync` are
    granted unprefixed. The former ClusterAdmin-only routes require `GatewayAdmin` (`ItAdmin` policy). A token revocation by a
    non-GatewayAdmin administrator never matches a GatewayAdmin token.
  - The automatic tenant-column row filter of customer tables (read predicate, DML forcing, session context value, `{{tenant}}` in
    virtual filters) is removed without replacement; per-table row filters, access-profile row scopes, virtual filters and caller
    attribute predicates are unchanged. A virtual filter that still uses `{{tenant}}` is rejected at validation and compile.
  - Removed routes: `POST /api/v1/admin/tenant-registry/{tenantId}/resolve-collision`, `DELETE /api/v1/docs/tenants/{tenantId}`.
  - Removed error codes: `TENANT_*` (except `TENANT_HEADER_NOT_SUPPORTED`), `CROSS_TENANT_ACCESS_FORBIDDEN`, `INVALID_TENANT_ID`,
    `CONSENT_TENANT_INVALID`, `CDC_TENANT_COLUMN_MISSING`. Added: `TENANT_HEADER_NOT_SUPPORTED`, `GOVERNANCE_MULTI_TENANT_DATA`.
  - Payloads lose their `tenantId` / `tenant` members (REST, WebSQL, GraphQL, OData, MCP, Trino and Arrow error bodies, audit export,
    webhooks and CloudEvents: the `tenantid` extension attribute is gone). The GraphQL enum value `TENANT_COLUMN` is removed.
  - Page tokens, list and change cursors and cache keys changed format: cursors issued before the upgrade are rejected as expired.
    Old and new replicas must not share one Redis.
  - Audit entries and grant records use a new canonical layout without the tenant field; entries written before the upgrade are
    no longer re-verifiable after the migration (they are verified by the migration step before it runs).
  - Webhook subscriptions: `IncludePlatformEvents` replaces `IsClusterWide`; a subscription without a tenant now receives every
    matching event.
  - Module abstractions 2.0.0: `IModuleRequestContext.GetRequestTenant` and the module tenant scope conventions are removed.
- Configuration (#1851): every former tenancy key fails startup and the message names its replacement: `Gateway:Tenancy:*`,
  `Gateway:TenantIsolation:*`, `Gateway:Authentication:ForwardAuth:{TenantHeader,TrustUpstreamTenant,AllowedTenantIds}`,
  `Gateway:Authentication:BasicAuth:Users:*:TenantId`, `Authentication:Realms:Realms:*:{FixedTenantId,TenantClaimName,TenantClaimMapping}`
  (use `Authentication:Realms:Realms:*:Admission:{ClaimName,AllowedValues}`), `Gateway:Federation:TenantHeaderName`,
  `Gateway:DataSources:{RequireTenantColumn,TenantColumnExemptTables}`, `Gateway:WebSql:{TenantDataSourceAllowlist,TenantDataSourceAllowlistMode}`
  (use `Gateway:DataSources:Allowlist`), `Gateway:Webhooks:Subscriptions:*:{TenantId,IsClusterWide}`, `Gateway:Catalog:SharedTables`, `Gateway:Catalog:Discovery:TenantOverrides`,
  the OpenMetadata tenant mapping, the usage quota `Tenant` and tariff `TenantId`, the custom query poller tenant keys,
  `Gateway:Telemetry:IncludeTenant` and every `*PerTenant*` limit (`Gateway:AsyncJobs:MaxQueuedJobs`, `Gateway:ResourceGroups:MaxPersistentConnections`,
  `Gateway:GraphQL:MaxSubscriptions`, `Gateway:Events:CdcWebhooks:MaxSubscriptions`, `Docs:Quota:MaxDocuments` and `Docs:Quota:MaxBytes` replace them).
  A workforce realm and a customer realm configured together need `Authentication:Realms:AllowMixedAudiences=true`.

### Upgrade notes
- Governance schema step 0004 drops the tenant dimension. It refuses to run (`GOVERNANCE_MULTI_TENANT_DATA`, nothing executed) when the
  database holds governance data of more than one tenant or when a rebuilt key would collide; split or export the extra tenants first.
  The former tenant id is kept in `governance_domain` only to keep derived identities stable (semantic virtual table schema, webhook
  secrets encrypted before the upgrade).
- Before any statement, step 0004 verifies the existing audit chain and every grant-record chain with the configured audit HMAC key
  and refuses to run when one does not verify (`AUDIT_LEGACY_CHAIN_INVALID`, nothing executed). Keep the key that wrote the existing
  entries configured for the upgrade. A fresh database has no such rows and migrates without a configured key; a Development database
  whose entries were written with the process-ephemeral key (no key configured) cannot be verified and has to be recreated.
- Replace realm tenant bindings with an admission filter where a realm must only admit some directories or customers.
- Redis token revocations written with a tenant scope are converted at startup; do not run old and new versions against one Redis.
- Webhook subscriptions that had neither a tenant nor `IsClusterWide` were dormant and become live after the upgrade: they receive every
  matching governance event (each active subscription is listed in the startup log). Review or delete them before upgrading; platform
  events need `IncludePlatformEvents=true`. Webhook secrets encrypted before the upgrade keep working and are re-encrypted on first use.

## [2.9.4] - 2026-12-14

### Fixed
- SQL Server login breaker: errors that say nothing about the credentials no longer block a data source. A server restart answered logins with 6005 ("SHUTDOWN is in progress") plus "Login failed for user", which Windows authentication classified as a rejected login and blocked the source for the whole `LoginFailureCooldownSeconds`. Shutdown and startup (6005, 6006, 18451), database unavailable and failover (4060, 40613, 40197, 40501, ...), broken connections and timeouts (233, 10053, 10054, 10060, -2, 53, 121) and every error of severity 20 or higher are now passed on as unavailable (503) and never open the breaker. 18456, 18452 and managed NTLM credential failures still do. 18451 ("Only administrators may connect at this time") no longer opens the breaker. See F-AUTH-04 3.7 and the operations runbook (login breaker).
- GraphQL catalog schema: at most one schema build runs at a time. A change found while a build runs (refresh timer, change event, restrictive or transport change) no longer raises a second build behind it; one follow-up check runs right after the build and rebuilds only if the change is still pending. Before, a catalog sync on a large catalog could queue a second full build (about 100 s and several GB each) and the pod lost its liveness probe (#1872).
- GraphQL catalog schema: catalog change events are debounced on the trailing edge only. A burst of writes (a dbt sync) is checked and rebuilt once after it has been quiet for 5 s (at the latest five minutes after it started), instead of once at its start and again at its end (#1872).

### Added
- `Gateway:GraphQL:SchemaPartitioning=NoCatalogTables`: switches the catalog-driven GraphQL schema off for deployments that do not use GraphQL; no catalog read and no catalog schema build at startup, on changes or by the timer. `/graphql` keeps its static root fields only (#1872).

## [2.9.3] - 2026-12-13

### Fixed
- Typed aggregation (GraphQL `_aggregate`, MCP, REST): `SUM` and `AVG` on PostgreSQL and Oracle sources cast each value to a decimal with explicit precision and scale (as on SQL Server, DuckDB and Databricks). The bare `decimal` cast they used is read as `decimal(38,0)` since the cross-dialect decimal alignment, which rounded every value to an integer before it was aggregated.

### Removed
- `Gateway:Insecure:danger_bypass_websql_governance` (and its legacy alias `Gateway:WebSql:danger_bypass_sql_governance`): the switch had no effect since the AST compiler cutover. A configured key now fails the start in every environment (before: outside Development only); delete it.

### Security
- GraphQL federation: leaves of governed subgraph types (new `Gateway:Federation:TypeMappings`, GraphQL type to catalog table, with optional field-to-column names) are authorized by the access decision point on the `Federation` transport for every caller. A denied table, a row-level restriction (not enforceable on subgraph rows), a failed decision or an unknown table returns no value (`FEDERATED_ACCESS_DENIED`); a denied column is null, a masked column uses the table's masking rule, a field without a column is redacted. Masking of other subgraph fields no longer has a role exemption: `ClusterAdmin` and `GovernanceAdmin` get the same masked values as every other caller. `ISubgraphResultMasker.IsAdmin` is removed.
- Privileges are typed: `MetricsScraper`, `CdcIngestionService` and `DbtAdmin` are now gateway roles bounded by the realm's `AllowedGatewayRoles` (same claim values; list them in the realm to keep access). Query analysis simulation for another subject requires `GovernanceAdmin`, the canonical `ClusterAdmin` or the new functional right `Governance.Simulate` (approved mapping); role claim values and OAuth scope values `governance:simulate` / `governance:admin` no longer grant it. An architecture test bans role and scope literal checks (`IsInRole("...")`, `HasClaim(<role or scope>, "...")`, `HasScope("...")`) outside the security layer. Mapping table: operations runbook 4.ad.1.
- Audit chain anchor: outside Development/Test the gateway now requires a persistent anchor store (`Audit:ChainAnchorPath` on durable storage or `Audit:ChainAnchorWormDirectory`) whether or not an anchor signer is configured. A signer (`Audit:ChainAnchorSignerKeyVaultRef` or a registered `IAuditAnchorSigner`) only signs the anchors of that store; a signer without a store, or mirrors alone, now fail the start, and the governance repository rejects a signed or composite anchor store that only lives in process memory. Helm: the anchor file always lives on a persistent volume claim; with a signer key and no `gateway.audit.anchor.persistentVolumeClaim.existingClaim` the chart now creates the ReadWriteMany claim `<fullname>-audit-anchor` (`persistentVolumeClaim.create`, kept on uninstall), and the migration job gets a job-local store next to the signer. **Upgrade note:** a production deployment that configured only a signer must add an anchor path or WORM directory.
- Policy epochs: with Redis, every replica reads the committed policy epochs from the governance database every `Caching:EpochValidation:DatabaseReconcileSeconds` (default 10, 1-60) and invalidates the tables whose epoch moved; the first replica to see a new epoch also bumps the Redis epoch once. Access profile writes now also bump the tenant governance epoch inside their transaction, and the same read drops the cached access profiles of every tenant whose epoch moved. A revocation (table policy, consent or access profile) therefore reaches every replica within about one interval even when the writing replica stops between its commit and its Redis epoch bump. A replica whose last successful read is older than three intervals confirms no cached decision and drops its cached access profiles until the next read succeeds.

## [2.9.2] - 2026-12-12

Patch release with security fixes from the third full-project review, the follow-up to the managed NTLM outage (#1825, #1837) and a smaller runtime image. v2.9.1 was tagged but not published: its core image exceeded the footprint budget, so its changes ship here. No schema or configuration changes; upgrade from 2.9.0 in place. Behaviour changes for clients: `SQL_POLICY_DENIED` and the fixed WebSQL hints from 2.9.1 apply; a WebSocket `connection_init` with an agent token is refused; `GET /api/v1/data/.../{id}` uses the declared primary key.

### Fixed
- Container image: the runtime stage's apt step now also removes the apt/dpkg logs, the debconf/dpkg backup files, the apt caches and the Debian changelogs it adds, which keeps the core image within its footprint limit (473.9 MB to 472.6 MB uncompressed). Installed packages, security upgrades and the Trivy result are unchanged.
- SQL Server managed NTLM: logins of one source no longer share SqlClient's per-login provider state concurrently. Connection resiliency is turned off for managed NTLM sources (`ConnectRetryCount=0`), a source with `Pooling=false` gets its own provider per open, and a login whose connection state another login overwrote fails closed instead of crossing connections (#1837).
- WebSQL dialect parity (#1839): federated (DuckDB) queries divide catalog-typed integers as integers (`//`, truncating toward zero) and fail on a zero divisor instead of answering NULL; `CAST(x AS decimal)` without precision means `decimal(38,0)` on every engine; SQL Server `||` converts non-text operands to text instead of adding numbers. WebSQL JSON and Parquet responses read each text and binary cell through the provider stream against the 64 MiB per-value limit and fail with 422 `SQL_LIMIT_EXCEEDED` (`ResultBytes`) above it.
- Subject lock checks derive the lock key with the same resolver the identity pipeline uses for the realm's user key, so a lock applies whatever claim mapping the authentication handler performed. GraphQL WebSocket `connection_init` checks the subject lock as well (fail closed when the lock store is unavailable).
- Deprovisioning (`POST /api/v1/lifecycle/deprovision`, SCIM deactivate and delete) revokes the subject's tokens with tenant-scoped revocation keys for the bare and the realm-qualified user key and the correlated object identifiers. Only a canonical ClusterAdmin revokes globally, the rule `POST /api/v1/admin/tokens/revoke` already applies.
- GraphQL table subscriptions (`onTableChanged`) deliver only the events of the table they were authorized for, compared by source, schema and name; events of same-name tables in other sources or schemas are no longer streamed to them.
- Governance expiry sweep: staged grant reminders and request timeouts are no longer starved by rows that are not due yet. Both sweeps page through all candidates (keyset, at most 20 pages of 500 per run, resumed on the next run), a request past its route timeout can no longer be approved or rejected before the sweep expires it (`409 CONSENT_REQUEST_NOT_DECIDABLE`), and an expiry is not recorded for a grant revoked or renewed after the sweep listed it (#1838).
- `GET /api/v1/data/{domain}/{schema}/{table}/{id}` addresses the record by the declared single-column primary key (typed like `PATCH`/`DELETE`), not by a column named `id`; a table without one answers `400 PRIMARY_KEY_REQUIRED` after the read was authorized (#1840).
- `POST /api/v1/queries/{name}` answers a malformed JSON body with `400 INVALID_JSON` instead of `500` (#1840).
- `/api/v1/queries/openapi.json` shows result column names only to a canonical cluster admin (like the listing) and documents `get` only for endpoints the GET route serves, `post` with a JSON body for all (#1840).
- A WebSocket `connection_init` with an agent token is refused like an agent-token upgrade, whatever credential authenticated the upgrade (#1840).
- A data source connection or WebSQL mapping named `governance` (reserved for the `governance.system.*` catalog entries) fails the start (#1840).
- Production module loading checks that module directories are owned by root (the ownership check was never wired) (#1841).
- `docker-publish.yml` manual dispatch refuses every release tag (`latest`, `getting-started`, `v*`, bare versions) and defaults to `dev`; `docker-compose.yml` pins `2.9.1` (#1841).

## [2.9.1] - 2026-12-12

Patch release: WebSQL and MCP query fixes (#1827-#1832) and a container base image package update. No schema or configuration changes; upgrade from 2.9.0 in place.

### Security
- Container image: `gcc-16-base`, `libgcc-s1` and `libstdc++6` are upgraded to 16-20260322-1ubuntu1.1 in the image (CVE-2026-102010, the 2.9.0 image carried the unpatched base packages).

### Fixed
- WebSQL: a CTE read under an alias (`JOIN devices AS d ON r.k > d.k`, recursive or not) is no longer refused with `403 SQL_POLICY_DENIED` when a row policy applies; an alias that is not a CTE of the statement, or that shadows another one, still never borrows a CTE's column families (#1832).
- **WebSQL agent guide (`sql.md`) matches the compiler per dialect** (#1828): the row-policy rule no longer tells every caller to use `TRY_CAST`. It is generated from the dialect capability table: on SQL Server, PostgreSQL and Oracle the row policy is applied first, so `CAST` and `a / NULLIF(b, 0)` over columns are accepted (`TRY_CAST` on SQL Server); on PostgreSQL and Oracle `TRY_CAST` is refused and `CAST` is the alternative; on Databricks a raising expression is refused, so write `TRY_CAST` and divide only by a non-zero constant. The guide also states that Databricks refuses `LATERAL`, that Oracle and Databricks refuse `TIME` literals and `convert_timezone`. Every SQL example in `sql.md` is now compiled per dialect in a unit test.
- **`TRY_CAST` refusal names the construct** (#1828): a caller's `TRY_CAST` on PostgreSQL or Oracle is refused with 422 `SQL_CONSTRUCT_NOT_SUPPORTED`, `construct: TRY_CAST` and a `hint` naming `CAST(x AS ...)` as the alternative (previously no construct and no hint). A `TRY_CAST` inside a row policy or mask stays unnamed.
- WebSQL: a large page for an agent (on-behalf-of) token no longer loses its `next` token. The output guard inspects at most 262,144 characters of text values per answer and used to replace everything after that, the trailing `next` included, so the follow-up request failed with `SQL_PAGING_TOKEN_INVALID` (seen at `page.size` 9,999 and 10,000). Such a page is now cut after the last whole row that fits, with `truncated: true` and a `next` that continues at the first row not delivered; the token stays bound to the same caller. The paging rules in `sql.md`, the HTTP validation and the OpenAPI document take the page size limit from one place (`WebSql:MaxAllowedRows`, never above the largest size a page token carries) (#1831).
- WebSQL, GraphQL aggregates and the analytics endpoints: the `hint` of 422 `ROW_POLICY_EXPRESSION_NOT_ALLOWED` follows the data source and whether the row policy was applied first. It no longer recommends `NULLIF` as divisor where an expression over a hidden row is refused (Databricks, and every source in `INSERT`/`UPDATE`/`DELETE`), nor `TRY_CAST` on PostgreSQL and Oracle sources; where the policy is applied first it names what is still refused (mixed-type comparisons, failing constant expressions). The fixed message no longer names `TRY_CAST` or `NULLIF` (#1828).
- MCP `query_sql`: a page whose text values exceed the output inspection budget (262,144 characters) is cut after the last whole row that fits before it is inspected, as on HTTP, so it keeps a `next` that continues at the first row not delivered and stays bound to the caller, instead of losing the tail rows and `next` (#1831).
- `sql.md` recursion section: the gateway recursion depth applies to SQL Server sources only (Oracle answers a cycle with the same 422 `SQL_LIMIT_EXCEEDED`); on PostgreSQL and Databricks sources the statement must stop its own recursion (#1832).
- Parity nightly: the data product host waits until the GraphQL schema holds every product a GraphQL cell reads, so P8 no longer races the schema rebuild (#1827).

### Changed
- WebSQL errors carry fixed `hint` texts: a parameter in `LIMIT`/`OFFSET`/`FETCH` (`400 SQL_SYNTAX_ERROR`, #1829), a keyword used as an unquoted name (`400 SQL_SYNTAX_ERROR`) and every `403 SQL_POLICY_DENIED` (case-sensitive names, quote upper-case and keyword names also in the table part; the same text for a missing and a denied object, #1830), and a parenthesized query such as a recursive anchor with `ORDER BY ... LIMIT` (`422 SQL_CONSTRUCT_NOT_SUPPORTED`, `construct: "parenthesized query"`, naming the derived-table form, #1832).
- `sql.md` of the `autheris-query` skill: the "Quoted names" rule states case sensitivity, the Parameters rule and the "Quoted names" rule quote the error hints verbatim, and a new "Recursion (`WITH RECURSIVE`)" section states whether recursion is enabled on the instance, the depth limit and the derived-table anchor form (#1829, #1830, #1832).

## [2.9.0] - 2026-12-11

Governance store release: the governance schema of PostgreSQL and SQL Server is re-baselined to a single base, `governance_base_v3`, with catalog identity and referential integrity, typed timestamps, append-only ledgers and new indexes, followed by the forward steps `0002_persisted_vocabulary` (explicit persisted enum vocabulary with CHECK constraints) and `0003_decision_history_and_sync_grant_source` (OpenMetadata sync grant source, append-only decision history) (#1784). Governance writes now require `If-Match`, the audit purge runs through a definer-rights routine, and new retention purges trim the catalog change feed, manifest proposals and terminal consents. **Breaking for operators:** a governance database created by 2.8.x or earlier is not upgraded; read *Migration* below before upgrading. **Breaking for API clients:** `If-Match` is required on governance writes, a ClusterAdmin selects the tenant with `X-Tenant-ID` on more routes, and the remaining PascalCase response values are UPPER_SNAKE.

### Migration
Everything an operator or API client has to change when upgrading from 2.8.x. Details are in the **Breaking** entries below.

- **New governance database** (#1785): migration `0001` is `governance_base_v3`. Startup, `--migrate-governance` and `--verify-governance` refuse a governance database created by 2.8.x or earlier with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` before any statement runs; `GovernanceDb:Migrations:AllowNewerSchema` and editing `autheris_schema_migrations` do not help. The supported path (`docs/operations/migration-simplification.md`, section 4a): provision a new, empty governance database, create the schema with this build (`--migrate-governance` or the first start in `Migrations:Mode=Apply`), and re-create the governance state through the Admin API or through seeding. There is no in-place conversion.
- **SQL Server prerequisites** (#1787): the governance database needs a `_CI_AS` collation and the runtime login the default schema `dbo`; otherwise the start fails with `GOVERNANCE_UNSUPPORTED_COLLATION` or `GOVERNANCE_UNSUPPORTED_DEFAULT_SCHEMA`.
- **Grants for the runtime login** (#1793): the audit retention purge calls `autheris_audit_purge_batch` (PostgreSQL `SECURITY DEFINER`, SQL Server `EXECUTE AS OWNER`). Grant `EXECUTE` on it and no `DELETE` on `AUDIT_LOG_ENTRIES`; re-apply the updated `deploy/sql/governance-app-role.*.sql` scripts.
- **Typed timestamps** (#1792): governance instants are `TIMESTAMPTZ` (PostgreSQL) and `DATETIMEOFFSET` (SQL Server) instead of ISO-8601 text. Reporting queries and break-glass SQL that compare these columns as strings must compare instants (`now()`, `TODATETIMEOFFSET(SYSUTCDATETIME(), 0)`).
- **Persisted vocabulary, governance step `0002_persisted_vocabulary`** (#1791): the step runs on startup (or with `--migrate-governance`) on PostgreSQL and SQL Server and rewrites the stored values in place: enum columns that held C# member names get their UPPER_SNAKE value (for example `CONSENTS.effect` `Allow` becomes `ALLOW`, `ServicePrincipal` becomes `SERVICE_PRINCIPAL`, the request kind `CONSENT` becomes `DATA`), the column defaults follow, and CHECK constraints `ck_<table>_<column>` are added on both engines. A `governance_base_v3` database created by an earlier build of main is upgraded in place; the signed grant ledger is not rewritten. A stored value the step cannot map fails the CHECK, the step rolls back and startup fails closed; correct the row and restart. Direct SQL that writes or filters these columns must use the new values; a stored value outside the vocabulary fails the read with `STORED_VALUE_INVALID`.
- **Governance step `0003_decision_history_and_sync_grant_source`** (#1814, #1818): the step runs on startup (or with `--migrate-governance`) on PostgreSQL and SQL Server after `0002`. OpenMetadata marker consents move in place to the grant source `OPENMETADATA_SYNC` without a consent request id (the signed grant ledger is not rewritten); direct SQL that found sync consents by the marker request id `0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19` must filter on the grant source instead. The access profile assignment decision history becomes append-only and survives the deletion of its profile; `UPDATE` and `DELETE` of its rows are rejected. Stored vocabularies are read case-sensitively: a stored value that differs only in case, or an unknown container kind, approver capacity or route scope kind, fails the read with `STORED_VALUE_INVALID`.
- **`If-Match` required on governance writes** (#1771): the governance `PUT`/`POST`/`PATCH` routes listed below answer `428 PRECONDITION_REQUIRED` without `If-Match` (`If-None-Match: *` to create); the MCP tool `admin_set_dataset_catalog` requires `ifMatch`. Read the `ETag` first and send it back.
- **Retention purges** (#1789, #1814): the catalog change feed and expired manifest proposals are purged after 90 days, terminal consents and decided consent requests after 400 days (PostgreSQL and SQL Server governance stores). A `GET /api/v1/catalog/changes` cursor (`sinceSeq`) whose following changes were purged answers `410 CURSOR_EXPIRED`; the client reads the catalog again and restarts the feed with `sinceSeq=0`.
- **`X-Tenant-ID` on handler-gated and global-scope routes** (#1816): a canonical ClusterAdmin must send `X-Tenant-ID` on routes that decide administrative authority in the handler (GDPR export, tenant audit listing, classification proposal decisions, governance domain writes, HITL decisions, product sync apply, the tenant form of column classification and mask overrides, dbt imports); without it they answer `400 INVALID_TENANT_ID`. `?scope=global` on classification and mask rule routes now refuses the header (`400 BAD_REQUEST`). CDC stream administration and the dbt exposure, proposal and health routes no longer need it.
- **UPPER_SNAKE response values** (#1817, #1822): the remaining PascalCase response values (data product `kind`/`status`/`authority`, column `class`, lineage `type`, caller attribute `value_type`/`cardinality`/import `outcome`, write-privileges and effective-filter `dialect`, sunsetting `phase`, bulk consent `maskingMode`, virtual-filter profile grantee `type`, MCP `read_document` `category`) are UPPER_SNAKE on the wire. Clients that compare these values case-sensitively must use the new spelling; inputs stay case-insensitive. This is independent of the persisted vocabulary of step `0002` (#1791): wire and storage values are mapped separately.
- **Data Protection key ring start check** (#1819): with `Gateway:DataProtection:Certificate` configured, the start fails when a non-expired key cannot be decrypted by any configured certificate (the error names the key ids and missing thumbprints). Before upgrading after a certificate rotation, list every earlier certificate whose keys have not expired under `Gateway:DataProtection:DecryptionCertificates` (Helm `gateway.dataProtection.previousCertificates`), and renew in place with the same private key (cert-manager `rotationPolicy: Never`; operations runbook, section 4.ai).

### Added
- **`WindowsAuth:DisableChannelBinding`** (#1825): a diagnosis-only switch per SQL Server source (default `false`). When on, the managed NTLM path sends no TLS channel binding. This weakens Extended Protection, and a warning is logged when it is on. See the operations runbook, section 9.6.
- **Lineage graph persistence** (#1774, #1785): with a PostgreSQL or SQL Server governance store the dbt lineage graph is persisted per tenant group (`lineage_nodes`, `lineage_graph_state`) and restored at startup, so lineage survives a restart. A write replaces one tenant group in one transaction and is rejected as a whole when a node exceeds a column bound.
- **Lineage reload on every replica** (#1814): each replica polls the persisted lineage graph version (`lineage_graph_state`) every 30 seconds and reloads the graph when another replica ingested, so all replicas converge; a failed reload keeps the current graph and is retried.
- **Terminal consent and consent request purge** (#1814): `GovernanceRetentionHostedService` also deletes consents revoked or expired more than 400 days ago (expired table grants only once the expiry is in the grant ledger; never while Unity Catalog provisioning is not `REVOKED`) and decided consent requests (`APPROVED`, `REJECTED`, `WITHDRAWN`, `EXPIRED`) last updated more than 400 days ago that no consent, catalog visibility grant or open bundle request references. Child rows go with them; `GRANT_RECORDS` and `CONSENT_EVENTS` keep every row.
- **Schema shape verification of constraints** (#1785): `--verify-governance` and the startup check now also compare foreign keys (columns, referenced table, delete action), CHECK constraints and filtered-index predicates; a dropped or changed constraint is `GOVERNANCE_SCHEMA_DRIFT`.
- **Migration step exceptions** (#1785): online index steps (`-- online-index:`, PostgreSQL `CREATE INDEX CONCURRENTLY IF NOT EXISTS` outside a transaction) and, behind a `-- phase3:` marker, index DDL on `AUDIT_LOG_ENTRIES` and the audit routine definitions; routine bodies stay linted.
- **Governance retention purge** (#1789): `GovernanceRetentionHostedService` purges the catalog change feed (keeping the newest change per tenant and the tombstones still in the feed) and manifest proposals whose lifetime ended (fixed 90 days each, every 6 hours, only with a PostgreSQL or SQL Server governance store). `GET /api/v1/catalog/changes` answers `410 CURSOR_EXPIRED` for a `sinceSeq` whose following changes were purged.
- **Append-only ledgers** (#1793): `GRANT_RECORDS` and `AUDIT_PURGE_CHECKPOINTS` reject `UPDATE`/`DELETE`, `CONSENT_EVENTS` rejects `UPDATE` (triggers on both engines, verified by the migration runner).
- **Module `Idempotency-Key` convention** (#1771): module routes opt into the host's optional `Idempotency-Key` replay with `ModuleEndpointConventions.WithModuleIdempotencyKey()` (`Autheris.Modules.Abstractions`); the dbt proposal decision (`POST /api/v1/integrations/dbt/proposals/{id}/decision`) uses it.
- **Governance schema conventions** (#1794): `--verify-governance` also reports a `POLICY_EPOCHS` natural key that differs from its `TABLES` row (`GOVERNANCE_DATA_INTEGRITY`). The naming standard and table tenancy of the governance schema are documented in `docs/operations/migration-simplification.md` (section 4a) and enforced for new objects by architecture tests; the column-level PII register is `docs/reference/governance-pii-register.md`. `GovernanceGlobalTables` now classifies every table without a tenant column (global, `scope`-keyed or parent-scoped).
- **Access profile assignment decision history** (#1790): every approve, reject and renew of a profile assignment is recorded in `access_profile_assignment_decisions` in the decision transaction, so a decision survives a re-request that replaces the assignment.
- **Module tenant scope conventions** (#1816): module routes declare their tenant scope with `ModuleEndpointConventions.WithModuleClusterWideScope(reason)` or `WithModuleSingleTenantScope(reason)` (`Autheris.Modules.Abstractions`); the host carries the declaration into the `X-Tenant-ID` selection rule. Host routes that decide administrative authority in the handler declare `WithSingleTenantScope(reason)`. The architecture ratchet flags routes that check an administrator role in endpoint code without a declaration, and module routes with an administration policy or such a check without a module declaration.

### Changed
- **Breaking: governance schema re-baseline `governance_base_v3`** (#1785): migration `0001` is now `governance_base_v3` (the former base `governance_base_v2` with steps `0002` and `0003` folded in, plus `consent_event_heads`, `lineage_nodes` and `lineage_graph_state`). A governance database created by 2.8.0 or earlier fails at startup with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` before any statement runs and must be recreated (see `docs/operations/migration-simplification.md`, section 4a).
- **Breaking: audit retention purge through a definer-rights routine** (#1793): the purge calls `autheris_audit_purge_batch` (PostgreSQL `SECURITY DEFINER`, SQL Server `EXECUTE AS OWNER`), which deletes only below the latest purge checkpoint and fails closed when the checkpoint does not match the chain. The runtime login needs `EXECUTE` on it and no `DELETE` on `AUDIT_LOG_ENTRIES` (`deploy/sql/governance-app-role.*.sql` grant it); the purge flag set by a session alone no longer authorises a delete, and SQL Server rejects a flagged `UPDATE`.
- **Governance indexes** (#1789): indexes for the grant expiry sweeps, the consent event delivery claim and purge, the audit access paths (tenant, case-insensitive target, `occurred_at`; SQL Server persisted `target_table_lc`), consent paging, request status, CDC crypto-shred and outbox purge; redundant indexes dropped; three SQL Server primary keys over 900 bytes are nonclustered. Audit listings order by `seq`.
- **Breaking: catalog identity and referential integrity in `governance_base_v3`** (#1787, #1788): the catalog natural keys of `TABLES`, `TABLE_COLUMNS` and `POLICY_EPOCHS` are unique case-insensitively on both engines; catalog children reference `TABLES` by foreign key (cascade), while grants, permission requests, protections and write policies restrict the delete of their table (the catalog delete then keeps the table and returns false). `CONSENT_REQUESTS.table_id` is `NULL` for requests without a table (CHECK by request kind). SQL Server requires a `_CI_AS` database collation and the default schema `dbo` (`GOVERNANCE_UNSUPPORTED_COLLATION`, `GOVERNANCE_UNSUPPORTED_DEFAULT_SCHEMA`); `--verify-governance` reports duplicate natural keys and orphan rows (`GOVERNANCE_DATA_INTEGRITY`). Removed the unused tables `ACCESS_PROFILE_WRITE_RULES`, `TABLE_PHYSICAL_INDEXES`, `TABLE_PHYSICAL_INDEX_COLUMNS`, `TABLE_ROW_FILTER_STRATEGIES`, the legacy `migration_purge_report` seed rows and the `'default'` tenant defaults of `IDENTITY_GROUP_NESTING` and `SCIM_REALM_SYNC_STATE`.
- **Breaking: `If-Match` is required on governance writes** (#1771): `PUT` of virtual filters, access profiles, caller attributes, service sets, data products (`/{productId}`, `/owner-group`, `/settings`), classifications and mask rules, consent workflow routes and external systems, deputy relations and the domain owner group, `POST` of tariff versions and `PATCH` of dataset catalog settings answer `428 PRECONDITION_REQUIRED` without `If-Match` (after authorization). `If-None-Match: *` creates a resource that does not exist yet (412 when it exists); a product `PUT` that creates a new product still works without a precondition. The MCP tool `admin_set_dataset_catalog` requires `ifMatch` (`PRECONDITION_REQUIRED`). Clients read the `ETag` first and send it back.
- **Compare-and-set in the store** (#1771, #1790): classifications and mask rules (`version`), consent workflow routes and external systems (new `row_version` column) and tariff versions (latest version under the lock) are written only while the row the precondition was judged on is unchanged; a writer in between makes the write answer `412` and change nothing. Entity tags are unchanged.
- **Governance schema** (#1790): `CONSENT_REQUESTS` has a unique `(tenant_id, external_system_id, external_reference)` for set external references, `CONSENTS` an index on `(tenant_id, consent_request_id)`; the assignment upsert keeps the `assignment_id` of a pending or approved assignment in the database.
- **Breaking: typed governance timestamps in `governance_base_v3`** (#1792): every instant column that was ISO-8601 text (consent validity and revocation, request times, approval decisions, policy epochs, catalog tags/settings, semantic manifests, discovery artifacts, virtual filters, caller attributes, tenant registry, CDC watermarks, trusted documents, audit dead letters; on SQL Server also functional right mappings, identity and SCIM state) is `TIMESTAMPTZ` on PostgreSQL and `DATETIMEOFFSET` on SQL Server, and `CONSUMER_APP_QUERYNAME_DAILY.day` is `DATE`. Time predicates (expiry sweeps, request and retention windows) compare instants instead of strings. All instants are bound in UTC through one helper; the hash and signature inputs `AUDIT_LOG_ENTRIES.occurred_at` and the purge checkpoint times stay UTC ISO-8601 text, unchanged. Break-glass SQL in the operations runbook uses `now()` / `TODATETIMEOFFSET(SYSUTCDATETIME(), 0)`.
- **Breaking: persisted enum vocabulary, governance step `0002_persisted_vocabulary`** (#1791): enum columns that stored C# member names are UPPER_SNAKE (`CONSENTS.effect` `ALLOW`/`DENY`, grantee and subject types `USER`/`GROUP`/`SERVICE_PRINCIPAL`/`ROLE`, assignment kind `STANDARD`, virtual filter mode/status `LIVE`/`KEY_SET`/`ACTIVE`/`REJECTED`, product kind/authority/status, manifest proposal status, write policy mode, relation cardinality, documentation category and link kinds, procedure origin/state `GIT`/`ACTIVE`/`RETIRED`), and every enum column (text and integer) has a CHECK constraint on both engines. Stores map each value through an explicit vocabulary; an unknown, differently cased or numeric stored value fails the read with `STORED_VALUE_INVALID` instead of mapping to a default (for example a numeric write policy mode no longer reads as `Full`). The signed grant ledger keeps its hashed representation (`GRANT_RECORDS.grantee_type` and the decision JSON keep the member names), and audit payloads are unchanged.
- **Breaking: a canonical ClusterAdmin selects the tenant on handler-gated routes** (#1816): routes that act on the request tenant but decide administrative authority in the handler or service answer `400 INVALID_TENANT_ID` to a canonical ClusterAdmin without `X-Tenant-ID`: `GET /api/v1/governance/gdpr/export-pdf`, `GET /api/v1/governance/audit` (tenant form; `scope=platform` still refuses the header), the classification proposal read and decision, the governance domain writes (`POST`/`PUT`/`DELETE` of domains, `/owner-group`, `/tables`) and `DELETE /api/v1/governance/objects/{datasetId}/import-samples`, the HITL ticket decision, `POST /api/v1/products/sync/apply`, the tenant form of the column classification and mask override routes, and the dbt module imports (`/sync`, `/governance`, `/run-results`, `/semantic-manifest`). Automation that called them as ClusterAdmin without the header must send it.
- **ClusterAdmin routes that act on no tenant no longer need `X-Tenant-ID`** (#1816): the Events module CDC stream administration (`GET /api/v1/cdc/streams`, `POST .../resync`, `.../rotate-image-key`, `.../reset-watermark`), the dbt exposures, proposals, proposal decision and health routes, the CDC event ingest of a ClusterAdmin (the event names its tenant) and `GET /api/v1/governance/config-sync/status` (every tenant, or the tenant a ClusterAdmin selects with the header).
- **Breaking: the global classification scope refuses a tenant override** (#1816): `?scope=global` on the classification and mask rule routes and the column classification and mask override routes answers `400 BAD_REQUEST` when a ClusterAdmin selects a tenant with `X-Tenant-ID` (as tariffs do), and needs no header; a global change is never attributed to a header tenant. `scope=tenant` (the default) requires the header of a ClusterAdmin.
- **Breaking: UPPER_SNAKE enum values on the remaining REST and MCP fields** (#1817): data product `kind`, `status`, `authority` and column `class` (`/api/v1/products`, also in discovery and explain with `loadMode` and `freshness`, and the sync item `action`), lineage `type` (REST `include=lineage`, MCP `get_data_lineage`, e.g. `EXTERNAL_SERVICE`) and the caller attribute `value_type`, `cardinality` and import `outcome` were PascalCase (`SemanticModel`, `PiiMasked`, `ExternalService`) and now follow the #1627 rule (`SEMANTIC_MODEL`, `PII_MASKED`, `EXTERNAL_SERVICE`). Clients comparing case-sensitively must use the new values; inputs stay case-insensitive.
- **Breaking: UPPER_SNAKE on the last PascalCase response values** (#1822): the write-privileges report `dialect` (`GET /api/v1/admin/datasources/{name}/required-write-privileges`) and the effective-filter explanation `dialect` (`POSTGRESQL`, `SQL_SERVER`, `DATABRICKS`, `ORACLE`), the sunsetting `phase` of the `410`/`426` problem details (`HARD_SUNSET`, as in the `200` body), the bulk consent `maskingMode` (`POST /api/v1/consents/bulk`), the virtual-filter profile grantee `type` (`USER`, `GROUP`, `SERVICE_PRINCIPAL`; `servicePrincipal` was rendered as `serviceprincipal`, which the profile `PUT` did not accept) and the MCP `read_document` `category` (`API_ENDPOINT`) now follow the #1627 rule. The MCP document tools list the UPPER_SNAKE categories in their input schemas and still accept the earlier PascalCase names. Audit details keep their persisted spelling. Clients comparing case-sensitively must use the new values.
- **Governance step `0003_decision_history_and_sync_grant_source`** (#1814, #1818): runs on startup (or with `--migrate-governance`) on PostgreSQL and SQL Server. OpenMetadata sync consents get their own grant source `OPENMETADATA_SYNC` and no consent request id instead of the shared marker request id `0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19`; existing marker rows are moved in place, the grant source CHECKs of `CONSENTS` and `GRANT_RECORDS` admit the new value and existing ledger rows are not rewritten. The request-generation unique indexes are replaced by `ux_consents_request_renewal` and `ux_consents_request_item_renewal`, whose filter no longer names the marker. The sync reads and revokes only consents of its grant source without a request id (`SystemConsentOwner`); a consent that still carries the former marker id is an ordinary consent. Decision traces name the new grant source `OpenMetadataSync`.
- **Access profile assignment decision history is append-only** (#1818): `access_profile_assignment_decisions` no longer cascades from `access_profiles`, so deleting a profile (including the bulk-consent rollback) keeps its approve, reject and renew records; an `UPDATE` or `DELETE` of a decision row is rejected (SQL Server trigger, PostgreSQL rules). The PII register lists the table as append-only.

### Fixed
- **Data Protection key ring survives certificate renewal, or the start fails** (#1819): with `Gateway:DataProtection:Certificate` configured, the gateway checks every non-expired key at startup. A certificate renewed with the same private key (cert-manager `rotationPolicy: Never`) keeps the old keys readable (before, the new thumbprint made them undecryptable). A key that no configured certificate can decrypt now fails the start, naming the key ids and the missing thumbprints, instead of silently creating a new key and losing TOTP enrolments, webhook URLs, cursors and sessions. The chart documents a cert-manager `Certificate` with `rotationPolicy: Never` and the rotation procedure (operations runbook, section 4.ai).
- **Databricks LIKE treats a backslash in a caller value literally** (#1819): a LIKE pattern built from parameters (also with `||` or `concat`) is emitted as `replace(<pattern>, '\\', '\\\\') ESCAPE '\\'`, so `\` in the value matches itself as on PostgreSQL and SQL Server; before, it escaped the next character (`a\%` matched `a%`).
- **Metric list honours discoverability on REST** (#1817): `GET /api/v1/analytics/metrics` lists only metrics whose semantic models the caller can discover, with the same shared decision as MCP `list_metrics` (#1773), also for agent tokens; before, it listed every metric of the tenant.
- **Change feed expiry without an oracle or a race** (#1817): `GET /api/v1/catalog/changes` decides `410 CURSOR_EXPIRED` from the page it reads (a purge gap before its first change) instead of a separate `MIN(seq)` read that the retention purge could overtake, and answers it only together with a change the caller may see, so `sinceSeq` probes no longer reveal the tenant's retained floor (in a quiet tenant the number of all changes, hidden ones included). The consent event feed re-checks its retained range after reading the page, so a purge in between is never a silent skip.
- **No existence oracle at the transport gate** (#1817): a source disabled between the rewrite and the transport gate answers REST `GET /api/v1/data/...` like a missing dataset (`403 ACCESS_DENIED`) and MCP `query_dataset` with `DATASET_NOT_FOUND` (other MCP tools with the refusal of a source that is not usable), as OData already did, instead of `TRANSPORT_NOT_ALLOWED`.
- **Catalog identity lookups fail closed** (#1787): natural-key lookups that feed grants, key definitions, settings and the delete never take an arbitrary first row; a second match raises `CatalogIdentityConflictException`. A concurrent case-variant registration converges on one row (the catalog batch retries a unique violation).
- **Discovery artifacts are not relabelled** (#1787): an upload never changes the tenant of a stored artifact, and an artifact of another tenant is not overwritten (the upload answers `Forbidden`, the dbt synthetic samples are skipped with a warning).
- **Complete catalog delete** (#1788): deleting a catalog table also removes its relations (both directions), tags, settings, column settings, discovery artifacts, golden queries and domain assignments.
- **Consent event feed sequence** (#1786, #1785): the per-tenant sequence continues from `CONSENT_EVENT_HEADS` instead of `MAX(seq) + 1`, so the retention purge may delete every old event without the sequence restarting; a cursor beyond the head or below the retained range answers `CursorExpired`.
- **SQL Server pool kept on cancel and timeout** (#1815, also in 2.8.2): a cancelled or timed-out statement (client abort, statement deadline, command timeout, number 0 class 11 to 19, `3980`) on a session that is still open no longer clears the pool of the source. The ANSI pin and verification of every rental act as the probe of a pooled session: a session that fails them has its pool cleared and the rental is retried once with a fresh session. Fatal and transport errors still clear the pool. Pool clears are limited to one per data source every 5 s; skipped clears are counted in `autheris.datasource.connection.evictions.suppressed{data_source,reason}`, rental probe failures in `autheris.datasource.connection.evictions` with `reason="probe_failed"`.
- **`ProviderMessage` visible in logs** (#1815): the redacted driver message of a provider error is no longer replaced by `[redacted]` by the log redactor.
- **Merged pool sizes validated** (#1815): startup fails when a data source profile merged with `Defaults` has `MinPoolSize` above `MaxPoolSize`.
- **CDC data source profile** (#1815): CDC and custom-query pollers get the pool and timeout profile of their data source, and their evictions are recorded under the source name for the readiness check.
- **Compose image** (#1815): `docker-compose.yml` pins the 2.8.1 image by digest.
- **Managed NTLM negotiation per connection** (#1825, also in 2.8.2): managed NTLM SQL Server sources keep the `NegotiateAuthentication` and the TLS channel binding per physical connection instead of on the provider instance, which SqlClient shares among all physical connections of a pool, so one login can no longer dispose another login's state. A released or invalid channel binding is never used.
- **Managed NTLM pooling** (#1825, also in 2.8.2): managed NTLM SQL Server sources are pooled again. SqlClient compares the SSPI provider of a pool key by reference, and the gateway created a new provider for every open, so every open got its own pool and a full NTLM login (every readiness probe every 15 s, every statement), and each open left an idle physical session behind until SqlClient closed it 2 to 8 minutes later. The gateway now reuses one provider per source configuration; a rotated password gives a new provider and pool. Measured without a server: 100 sequential plus 32 concurrent opens of one source create 1 pool group instead of 132.
- **SSPI failure self-heal** (#1825): a managed NTLM open that fails with an SSPI error (`GenClientContext`) clears the pool of the connection (at most once every 5 s per source) and drops the source's cached provider, so the next open starts with a new one. The clear is counted in `autheris.datasource.connection.evictions{reason="sspi_failed"}` and degrades the `DataSources` readiness component. The login is not retried.
- **Windows authentication failure reason in logs** (#1825): the readiness probe warning and the WebSQL provider error log carry `WindowsAuthFailureCategory`, `NtlmStep`, `NtlmStatus`, `NtlmExceptionType` and `NtlmExceptionMessage` (bounded and scrubbed).
- **GraphQL neutral product names on a selected tenant** (#1816): for a canonical ClusterAdmin that selects a tenant with `X-Tenant-ID`, the neutral `products_<schema>_<name>` fields resolve on the selected tenant instead of answering as unknown fields; a claim and request tenant mismatch of any other caller still resolves no tenant.
- **Shape check detects unenforced constraints** (#1818): `--verify-governance` and the startup check report a disabled SQL Server index, FK or CHECK, an FK or CHECK that is not trusted (re-enabled without validation), a PostgreSQL `NOT VALID` FK or CHECK and a PostgreSQL FK whose enforcement triggers are disabled as missing (`GOVERNANCE_SCHEMA_DRIFT`), as PostgreSQL already did for an invalid index.
- **Lineage of a catalog table ingested by several tenants** (#1818): the in-memory lineage graph is keyed by tenant group and node id like the persisted graph, so a tenant's ingest no longer replaces another tenant's node of the same table, and live ingestion, restart and replica reload give the same result. Dataset lineage and consent impact analysis read the node of the caller's (or consent's) tenant, else the untenanted node; the unscoped lookup is deterministic (untenanted first, then the lowest tenant group).
- **Exact reads of persisted vocabularies** (#1791): stored grant sources, workflow modes, request kinds, grant kinds, approver capacities, container kinds, route scope kinds, discovery artifact provenance, catalog change kinds and the protection class and visibility of domains and data products are read case-sensitively; API input stays case-insensitive. An unknown container kind or approver capacity of a catalog visibility grant and an unknown route scope kind in the admin listing now fail closed with `STORED_VALUE_INVALID` instead of defaulting (domain, data owner, tenant scope); the legacy request kind `CONSENT` (rewritten by step 0002) is no longer accepted on read.

## [2.8.1] - 2026-12-10

Patch release for the container images and SQL Server source recovery (#1810). The v2.8.0 `autheris-full` image was not published: its release vulnerability gate found HIGH vulnerabilities in the .NET 11.0.0 runtime of the base image, which became known after the core image had been scanned. The release binaries were not affected (they are built with SDK 11.0.101 and ship runtime 11.0.1).

### Security
- Container base image `mcr.microsoft.com/dotnet/aspnet` raised from 11.0.0 to 11.0.1 (digest-pinned): fixes CVE-2026-128145, CVE-2026-133285, CVE-2026-133298 and CVE-2026-136572 (HIGH) and the medium ASP.NET Core runtime advisories in both the `autheris` and `autheris-full` images. Upgrade the v2.8.0 core image to 2.8.1.
- Container images upgrade `tar` (CVE-2026-18477, CVE-2026-18508) and `libc-gconv-modules-extra` together with `libc6`/`libc-bin` (CVE-2026-136270) from the Ubuntu security pocket at build time.

### Fixed
- SQL Server sources no longer fail every statement with `SQL_PROVIDER_ERROR` until a restart after one broken session (#1810). A timeout, a cancelled command, "A severe error occurred on the current command" (number 0, class 11 or higher) or a transport error now clears the pool of that connection on every source path, so the poisoned session is never handed out again; evictions are logged, counted in `autheris.datasource.connection.evictions{data_source,reason}` and reported by the `DataSources` readiness component as degraded for 60 s. Provider error logs now carry the driver message, the inner exception and the SQL Server error list with every bound value and quoted literal redacted, also for statements that bind caller values; the client response is unchanged.

## [2.8.0] - 2026-12-10

Full release: ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), the Helm chart with production wiring, and versioned `websql-reference.md` and `graphql-reference.md` query-language reference artifacts. It contains the API unification (#1570), which is **breaking for API clients**: read *Client migration* below before upgrading. Two forward governance schema steps run on startup: `0002_classification_source_provenance` and `0003_access_profile_assignment_decisions`. **Breaking for multi-replica installs:** a shared Data Protection key ring must be encrypted with a certificate (#1780; chart value `gateway.dataProtection.certificate.existingSecret`), and a canonical ClusterAdmin must send `X-Tenant-ID` on single-tenant administration routes (#1781).

### Client migration
Everything an API client has to change when upgrading from 2.7.0. All changes ship without aliases. Removed and moved routes answer `404`; an old query parameter answers `400 INVALID_QUERY` on the routes that validate their parameters and is ignored on the others; the old tenant selectors answer `400 INVALID_QUERY` (see *Tenant selection*). Details are in the **Breaking** entries.

| Area | Old | New |
|---|---|---|
| Route prefix (#1624) | `/api/governance/...`, `/api/auth/...`, `/api/admin/...`, `/api/webhooks/...`, `/api/dev/...` | same path under `/api/v1/...`; `GET /api/auth/session` is `GET /api/v1/me/session` |
| Module routes (#1624) | `/modules/dbt/...`, `/modules/events/v1/cdc/...`, `/modules/lineage/...` | `/api/v1/integrations/dbt/...`, `/api/v1/cdc/...`, `/api/v1/lineage/...` (e.g. `/api/v1/lineage/openlineage/sync`) |
| Consent and self-service routes (#1624) | `/api/v1/consent/...`, `/api/v1/governance/consents/{apply,proposals}`, `/api/v1/governance/consents/bundle`, `/api/v1/usage/me`, `/api/v1/governance/2fa/...` | `/api/v1/consents/...`, `/api/v1/governance/consent-manifests/...`, `/api/v1/consents/bundle`, `/api/v1/me/usage`, `/api/v1/me/2fa/...` |
| Grant listings (#1691) | `/api/v1/governance/grants`, `/api/v1/authz/objects/{datasetId}/grants`, `GET /api/v1/consent/grants` | `GET /api/v1/grants` |
| WebSQL and OData twins (#1628) | `POST /api/sql`, `/api/sql/statements/{id}`, `/odata/...`, `GET .../$batch` | `/api/v1/sql...`, `/odata/v4/...` (no `GET $batch`) |
| Other moved routes (#1628) | `.../{table}/change-token` | `.../{table}/changes/token` |
| OData errors (#1628) | PascalCase `error.code` (`AccessDenied`, `ResourceNotFound`, ...); an unknown entity set answered `404` | UPPER_SNAKE `error.code` (`ACCESS_DENIED`, `RESOURCE_NOT_FOUND`, ...); an unknown entity set answers `403 ACCESS_DENIED` like a hidden one, in every environment |
| Paging (#1620) | `pageSize`, `since`, `changedSince`, `truncated`, `rows`/`objects`/`changes`, `nextSince`; GraphQL `after: Int` | `limit`, `cursor`/`nextCursor` (signed), `sinceSeq`/`nextSinceSeq`, list body `items`; GraphQL `offset`, approval inbox `after` cursor (#1730) |
| Enum values (#1627) | lower, camel or Pascal case (`table`, `foreign_key`, `DataProduct`), integer enums in MCP | UPPER_SNAKE (`TABLE`, `FOREIGN_KEY`, `DATA_PRODUCT`, `APPLIED`, ...) Silent change: compare case-sensitive code against the new values, including `container.kind` and `datasetFacts.container.kind` (`DATA_PRODUCT`, `DOMAIN`) in generated WebSQL app code |
| Query parameters (#1627) | consent requests `table`; grant proof `grantee`, `table`; audit `targetTable` | `tableName`; `granteeRef.id`, `objectId`; `objectId` (also in audit items) |
| Addressing (#1684, #1737) | table GUIDs, `tableId`, slash or two-part dataset ids, `/products/{schema}/{name}` | `datasetId` = `domain.schema.table` (or `products.<schema>.<name>`, `semantic.<model>`), `columnId` = `datasetId.column`, `/api/v1/products/{schema.name}` |
| Tenant selection (#1625, #1781) | `?tenant=`, `?tenantId=`, body `tenantId`; a ClusterAdmin acting on the home tenant without a header | rejected with `400 INVALID_QUERY` (query on every route, body on administration routes): the tenant stays server-resolved from the caller's identity. Only header `X-Tenant-ID` from a canonical ClusterAdmin selects another tenant (own tenant is a no-op); a canonical ClusterAdmin must send it on every administration route (`400 INVALID_TENANT_ID` without it) |
| Effective filters (#1781) | `GET /api/v1/governance/effective-filters` `?tenant=`, `page`, `pageSize`, `objects`, `page_size`, `total` | `X-Tenant-ID` (ClusterAdmin), `cursor`/`limit`, `items`, `nextCursor` |
| Configuration (#1640) | `Gateway:WebSql:AllowedDataSources` | `Gateway:DataSources:Allowlist` (one list for every channel; the old key fails the start) |
| MCP tools (#1629, #1690) | `list_datasets`, `find_relevant_tables`, `get_table_schema`, `get_my_permissions`, `query_data_catalog`, `admin_set_dataset_state` | `search_catalog` (with/without `query`, `includeJoins`), `describe_dataset` (`format: "compact"`), `describe_my_access`, `admin_set_dataset_catalog`. An old name in `Mcp:DisabledTools` stops the start |
| Async jobs (#1623) | `GET /api/v1/jobs/{id}/status`, `jobId`, `resultDownloadUrl`, `invalid_format` | `202` + `Location`/`Retry-After`, `GET /api/v1/jobs/{id}` with `id`, `kind`, `state`, `links.{self,result,cancel}`, `INVALID_FORMAT`; MCP `statusUrl` is `/api/v1/jobs/{id}`; `GET /api/v1/jobs` lists own jobs. Synchronous `POST /api/v1/sql` is unchanged |
| Dataset settings (#1690, #1715) | `PUT .../governance/objects/{datasetId}/protection`, separate state, keys and required-filter routes | members of `PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings` |
| Optimistic concurrency (#1619) | `412 VERSION_MISMATCH`; no `If-Match` on most governance writes | `412 PRECONDITION_FAILED`; send the `ETag` of the read as `If-Match` on governance writes now: it is optional in this release and **required in the next release (#1771)** |
| GraphQL data product names (#1776) | `products_t_<hash>_<schema>__<name>` root fields and types (`..._filter`, `..._aggregate`, `...Connection`, ...) | `products_<schema>_<name>` and the same suffixes, resolved for the caller's tenant; the hashed names answer like unknown fields |

### Added
- Optional `If-Match` on the remaining governance writes: data products (`PUT /api/v1/products/{productId}`, `/owner-group`, `/settings`; tag = row version), classifications and mask rules (`PUT /api/v1/governance/classifications/{code}[/mask-rule]`; tag = row version), consent workflow routes and external systems (`PUT /api/v1/admin/consent/routes/{scopeKind}/{scopeRef}`, `/external-systems/{id}`), deputy relations (`PUT /api/v1/governance/deputies/sources/{source}/relations/{externalId}`) and tariff versions (`POST /api/v1/usage/tariffs/{dataSource}/versions`, tag = latest version of the list). The reads answer the `ETag` (deputy relations: `etag` per listed relation), a stale tag or `If-Match: *` on a missing resource answers `412 PRECONDITION_FAILED` after the authorization. Products and deputy relations compare the tag inside the write (atomic); classifications, mask rules, consent workflow routes, external systems and tariff versions compare it against the row read just before the write, so a narrow race with a concurrent write remains until the store-side compare-and-set of #1771. **Notice:** `If-Match` stays optional in this release and becomes required on these routes in the next release (#1771) (#1619).
- `?dryRun=true` on every governance `PUT` (virtual filters, access profiles, caller attributes, service sets, classifications, mask rules, access policy, governance domains incl. `owner-group` and `tables`, deputy relations, consent workflow routes and external systems, data products incl. `owner-group` and `settings`): same authorization, `If-Match` and validation as the write, same response document, nothing written and no change audit entry; the access audit record carries `dry_run=true` (#1619).
- Optional `Idempotency-Key` on the approval decision routes: consent manifest proposals, classification proposals, HitL tickets and governance plan `confirm`/`apply` (#1619).
- `GET /api/v1/jobs` lists the caller's own async query jobs of the request tenant (newest first, `?state=`, `limit`/`cursor`), on every replica through a per-owner job index, so lost job ids can be found and cancelled (#1623).
- Optional `Idempotency-Key` on `POST /api/v1/jobs/query` and `POST /api/v1/sql/materializations`: a retry with the same key replays the first answer instead of submitting a second job or materializing again (#1619).
- Short names for data products and semantic models on every channel: `products.<schema>.<name>` and `semantic.<model>` (MCP also a bare model name) are accepted by REST catalog, data and settings routes, WebSQL, MCP tools, the GraphQL catalog query, OData and the Arrow export, and are the names shown in dataset ids, `sqlName` and access hints. The tenant schema is added from the server-resolved request tenant only; the full form is accepted with the caller's own tenant schema only, any other answers like an unknown object (#1762, #1761).
- dbt semantic manifest import: `?dryRun=true` checks a manifest (validation, base-table resolution, product authorization, models that would be removed) without writing anything, and a rejected manifest (`400 DBT_MANIFEST_INVALID`) lists its validation findings in `errors` (code, path, fixed message, at most 100). The response reports the resolved base table per model (#1755).

- MCP `describe_dataset` (full and `brief`) names the SQL dialect of a table's data source (`sourceDialect`: `sqlserver`, `postgresql`, `oracle`, `duckdb`, `databricks`) and the configured SQL Server version (`sourceVersion`), so an agent knows which source functions to use (#1798).
- `SHOW FUNCTIONS FROM <source>` and `GET /api/v1/sql/functions` document source functions in the source's dialect: signatures and examples for `datediff` (SQL Server `datediff(day, start, end)`, Databricks `datediff(end, start)`), `dateadd`, `datepart`, `datename`, `eomonth`, and the `EXTRACT` fields per source; `SHOW FUNCTIONS` gains an `Example` column (#1798).
- The MCP query guide (`sql.md`) states the WebSQL language rules agents otherwise learn by trial and error: time literals, intervals, date parts, no `FORMAT`, quoted names, selectable sort, expressions on tables with a row policy, key continuation beyond the offset limit and which `convert_timezone` form fits which column (#1799).
- `/health/ready` probes every enabled SQL data source (SQL Server, PostgreSQL, Oracle) with a cached `SELECT 1` (3 s limit, 10 s cache, single-flight). A failing source is reported as degraded by name only; the default data source fails readiness after three failed probes in a row. Gauge `autheris.datasource.reachable{data_source}` (#1796).
- Metrics `autheris.sqlclient.pool{counter}` (Microsoft.Data.SqlClient pool counters: active, pooled, free and waiting connections, connects and disconnects) and the .NET `System.Runtime` meter (GC heap, pauses, thread pool queue) on Prometheus and OTLP (#1796).
### Changed
- **Breaking (GraphQL):** data products are addressed by tenant-neutral names. Root fields and types are named `products_<schema>_<name>` (with the usual suffixes `_aggregate`, `_groups`, `Connection`, `_filter`, `_order_by`, ...) and resolve per request for the caller's server-resolved tenant against the one shared schema; the hashed catalog-identity names `products_t_<hash>_<schema>__<name>` are removed from the client surface and answer like unknown fields, as does another tenant's product name. `describe_dataset`, `SuggestedGraphQlField`, precise validation errors, `__typename` and Development introspection (which lists only the caller's own products) use the neutral names; a neutral name that equals a real table's name stays the real table's. The MCP guardrail and `describe_dataset(graphQlField=...)` resolve the neutral names for the session tenant (#1776).
- CI duration budget: `ciPrWallClockMedianMinutes` is replaced by `ciPrCriticalPathMedianMinutes`, the median pull request critical path of the `ci.yml` `needs:` graph weighted with per-job compute time (no queue time, no contention between independent jobs, no parallel lanes off the chain). The budget stays at 20 minutes (median 13.88 minutes over 30 runs plus 20 %, rounded up to 5 minutes). The active run time and the queue-inclusive wall clock remain informational values, and `ci-duration.sh` now exits non-zero on API errors (#1769).
- **Breaking:** `Gateway:WebSql:AllowedDataSources` was replaced by the channel-neutral `Gateway:DataSources:Allowlist`. A data source is enabled for every channel or for none: the default data source (`WebSql:DefaultDataSourceName`) is always enabled, every other source must be listed, an empty list enables only the default source (the unrestricted behaviour of federation, OLAP and cross-source with an empty list is gone), and a `WebSql:DataSourceMappings` key is no longer enabled implicitly. The old key fails the start; a mapping key, a procedure connection or a procedure source that is not enabled also fails the start.
- **Breaking (API):** list routes share one paging convention (`cursor`, `limit`, signed cursors). Usage reports (`rows`), effective access (`objects`) and `GET /api/v1/catalog/changes` (`changes`) now return `items`; `nextSince` becomes `nextSinceSeq`; the query parameters `pageSize`, `since` and `changedSince` are removed (use `limit` and `sinceSeq`) and answer 400 `INVALID_QUERY`, as does a `limit` outside its range; `truncated` is removed (`nextCursor` is `null` at the end); the usage default `limit` drops from 100 to 50; catalog cursors must be signed (an unsigned cursor answers 400 `INVALID_CURSOR`, and a missing cursor signing key fails startup outside Development); `/api/v1/catalog/changes` gains a `nextCursor` to follow until it is `null` before checkpointing `nextSinceSeq` (#1620).
- **Breaking:** one `412` code. Every stale or malformed `If-Match` answers `PRECONDITION_FAILED`; `VERSION_MISMATCH` is gone (access policy, governance domains, documents, including the document store result code and its audit detail) (#1619).
- **Breaking:** the deputy reconciliation (`PUT /api/v1/governance/deputies/sources/{source}`) reads `dryRun` with the strict rule: only one `true` or `false` value; anything else answers `400` (#1619).
- **Breaking:** one polling model for async operations (#1623): `POST /api/v1/jobs/query` answers `202` with `Location: /api/v1/jobs/{id}` and `Retry-After: 2`; `GET /api/v1/jobs/{jobId}/status` is replaced by `GET /api/v1/jobs/{jobId}`, which returns `{id, kind: QUERY_JOB, state, createdAt, links: {self, result?, cancel?}}` plus the job details (`jobId` is now `id`, `resultDownloadUrl` is now `links.result`) and `Retry-After: 2` while the job is queued or running. A WebSQL statement still running after `wait_timeout` keeps answering `200` (synchronous contract unchanged) and additionally carries `Location` and `Retry-After`; statement and materialization bodies carry `kind` and `links`. The MCP job tools return `statusUrl` `/api/v1/jobs/{id}`.
- **Breaking:** removed route aliases (#1628): `POST /api/sql` and `GET`/`DELETE /api/sql/statements/{statementId}` (use `/api/v1/sql...`); the `/odata` twins of the OData routes (service document, `$metadata`, entity set, `$count`, flat entity set) and the two `GET $batch` stubs (use `/odata/v4/...`; the service root is always `/odata/v4`).
- **Breaking:** OData error codes in the OData error envelope are UPPER_SNAKE like on the other channels (`INVALID_QUERY_OPTION`, `NOT_IMPLEMENTED`, `TOO_MANY_REQUESTS`, `UNSUPPORTED_COLUMN_TYPE`, `RESPONSE_TOO_LARGE`, `GATEWAY_TIMEOUT`, `SERVICE_UNAVAILABLE`, `METHOD_NOT_ALLOWED`, `RESOURCE_NOT_FOUND`, `NOT_ACCEPTABLE`), and an unknown OData entity set answers `403 ACCESS_DENIED` ("Access denied.") in every environment, identical to a table the caller may not read (Development answered `404` before) (#1628).
- **Breaking:** the change token of a dataset moved from `GET /api/v1/data/{domain}/{schema}/{table}/change-token` to `GET /api/v1/data/{domain}/{schema}/{table}/changes/token`, so a row whose key is `change-token` can be read through the row route (#1628).
- **Breaking:** the sunsetting, EU AI Act certificate and GDPR export routes moved to `/api/v1/governance/sunsetting/{rules,evaluate}`, `/api/v1/governance/eu-ai-act/article-10-certificate` and `/api/v1/governance/gdpr/export-pdf` without aliases; no route remains under `/api/governance` (#1628).
- **Breaking:** async job errors are problem bodies with codes: unknown, foreign, malformed or switched-off jobs `404 RESOURCE_NOT_FOUND`, a full queue `429 TOO_MANY_REQUESTS` with `retryAfterSeconds`, `503 SERVICE_UNAVAILABLE`; the invalid result format code is `INVALID_FORMAT` (was `invalid_format`). OData bare `403`/`404`/`406` answers carry the OData error body (#1628).
- REST dataset denials (missing, hidden or denied dataset) answer fixed bytes without `traceId`, `instance` or `correlationId`, so a hidden dataset cannot be told apart from a missing one (#1628).
- **Breaking:** table protection is the `protection` member of `PATCH /api/v1/catalog/datasets/{datasetId}/catalog-settings`, written in the same transaction as the other members and part of the settings entity tag; `PUT /api/v1/governance/objects/{datasetId}/protection` is removed. MCP `admin_set_dataset_catalog` accepts the same member (#1715).
- **Breaking:** GraphQL `myAccessRequests` and `pendingApprovalsForMe` return a bounded page (`items`, `nextCursor`) read store-side and take a signed `after` cursor instead of `offset`; an application identity has no approval inbox (#1730).
- **Breaking:** one strict dataset address parser on every channel (REST, MCP, GraphQL arguments): exactly `domain.schema.table` with no trimming, slash form or two-part shortcut; the short names `semantic.<model>` and `products.<schema>.<name>` stay accepted unpadded. A malformed address gets 400 before any lookup and is never echoed (#1737).
- The audit list checks the owner scope explicitly before paging validation instead of a probe read (#1734).
- **Breaking (Helm and multi-replica hosts):** several replicas need a shared Data Protection key ring. With `HighAvailability:Replicas` above 1 or `HighAvailability:MultiNodeClusterMode=true` and no `Gateway:DataProtection:KeyDirectory`, the gateway refuses to start in every environment, and a configured key directory that is not writable fails the start. The chart adds `gateway.dataProtection.existingClaim` (ReadWriteMany claim, default placeholder `autheris-dataprotection-keys`) and `gateway.dataProtection.keyDirectory`, renders `Gateway__DataProtection__KeyDirectory` and `Gateway__HighAvailability__Replicas`, and fails the render for `replicaCount` above 1 or autoscaling without a claim; set `gateway.dataProtection.existingClaim=""` for a single replica (#1740).
- Write procedure products are supported on SQL Server data sources only: a `mode: write` procedure on a PostgreSQL data source is refused with the dedicated sync reason `PROCEDURE_WRITE_DIALECT_UNSUPPORTED` (`422 PRODUCT_SYNC_REJECTED`) instead of the generic `PROCEDURE_POLICY_REJECTED`, and the directory loader, restart reconcile and call path refuse it as well (#1654).
- **Breaking (Helm and hosts with a persisted key ring):** the Data Protection key ring is encrypted at rest with an X.509 certificate. Outside Development a configured `Gateway:DataProtection:KeyDirectory` (or the legacy `Authentication:BasicAuth:Session:KeyDirectory`) without `Gateway:DataProtection:Certificate:Path` fails the start; Development only warns. New settings `Gateway:DataProtection:Certificate:{Path,KeyPath,PasswordRef}` (PEM or PKCS#12, RSA, password by secret reference) and `Gateway:DataProtection:DecryptionCertificates` (old certificates for a rotation). Certificate failures name only the configuration key. The chart adds `gateway.dataProtection.certificate.existingSecret` (`kubernetes.io/tls` Secret, default placeholder `autheris-dataprotection-certificate`) and `gateway.dataProtection.previousCertificates`, and fails the render for a key ring claim without a certificate Secret. Existing unencrypted keys stay readable; keys created after the upgrade are encrypted (#1780).
- CI duration budget: `ciPrWallClockMedianMinutes` drops from the interim 240 to 20 minutes, the median active pull request run time since the CI speed-ups of #1725 (14.1 minutes over 14 runs) plus 20 %, rounded up to 5 minutes (#1686).
- **Breaking:** the catalog vocabulary is UPPER_SNAKE on REST and MCP like every other enum: catalog object `kind` (`TABLE`, `VIEW`, `PROCEDURE`, `METRIC_VIEW`, `SEMANTIC_MODEL`), column `defaultMaskingState` (`CLEAR`, `MASKED`, `PSEUDONYMISED`), `accessState`, `role` (`DIMENSION`, `MEASURE`), `callerState.access` (`GRANTED`, `REQUESTED`, `EXPIRED`, `NONE`) and `rowScope` (`FULL`, `ROW_RESTRICTED`), `container.kind` (`DOMAIN`, `DATA_PRODUCT`, also in `datasetFacts.container.kind` of WebSQL and MCP), relation `kind` (`FOREIGN_KEY`, `INFERRED`), change `kind` (`UPSERT`, `REMOVED`) and operation argument `location` (`PATH`, `QUERY`). The query filters `kind`, `accessStatus`, `mode`, `sort`, `direction` and `groupBy` stay case-insensitive. MCP results write every enum as an UPPER_SNAKE string instead of an integer; `search_catalog` join `direction` is `OUTGOING`/`INCOMING`. Persisted tokens and object hashes are unchanged (#1627).
- **Breaking:** `protection.outcome` (catalog settings, MCP `admin_set_dataset_catalog`), the column classification `outcome`, the protection `container.kind`, the virtual filter and access profile `status`, the caller attribute `status` and the webhook delivery `status` values are UPPER_SNAKE (`APPLIED`, `DATA_PRODUCT`, `ACTIVE`, `IGNORED`, `ACCEPTED`) (#1627).
- **Breaking:** query parameter names follow the glossary: `GET /api/v1/consents/requests` takes `tableName` (next to `domain` and `schema`) instead of `table`; `GET /api/v1/consents/grant-records/proof` takes `granteeRef.id` and `objectId` instead of `grantee` and `table`; `GET /api/v1/governance/audit` takes `objectId` instead of `targetTable` and its items carry `objectId` instead of `targetTable`. The old names are refused with `400 INVALID_QUERY`, never ignored (#1627).
- **Breaking:** the MCP catalog tools are merged into three: `search_catalog` lists the catalog page by page without `query` (the former `list_datasets`: `offset`, `limit`, `overview`, `format`, `graphQlField`, `tag`, `accessStatus`) and searches with `query`, where `includeJoins: true` adds the join conditions and the next step (the former `find_relevant_tables`); `describe_dataset` with `format: "compact"` returns the token-efficient schema of one or more datasets (`dataset` or `datasets`, the former `get_table_schema`); `describe_my_access` replaces `get_my_permissions`. `list_datasets`, `find_relevant_tables`, `get_table_schema`, `get_my_permissions` and the sample tool `query_data_catalog` are removed without aliases; an `Mcp:DisabledTools` entry naming one of them is rejected at startup (#1629).
- OData `$metadata`, the service document and the flat entity set route name a data product by its short name (`products_<schema>_<name>`), so no document carries a tenant hash; another tenant's data products are never OData candidates, and a tenant other than the catalog owner sees its own data products. The REST discovery fields `domain`/`schema`/`name` and the external `objectId` are documented as internal catalog identity; `datasetId` and `sqlName` are the client-facing short names (#1765).
- **Breaking:** one tenant selection rule (#1781). A canonical ClusterAdmin must name the tenant with `X-Tenant-ID` on every route that requires an administration policy (governance, lifecycle such as `POST /api/v1/lifecycle/deprovision`, functional rights `/api/v1/governance/rights/{realmId}`, usage reports, ...), otherwise `400 INVALID_TENANT_ID`; before, such a request silently acted on the ClusterAdmin's home tenant. Routes that act on no tenant are exempt (trusted documents, tenant registry, documentation sync and tenant purge, authorization migration report, sunsetting rules, data sources, token revocation; tariffs only for `scope=global`). The retired selectors `?tenant=` and `?tenantId=` answer `400 INVALID_QUERY` on every route (including the usage reports, which ignored them for non-ClusterAdmins), and a top-level `tenantId` body member on an administration route answers `400 INVALID_QUERY`; procedure and saved-query arguments keep any name.
- **Breaking:** `GET /api/v1/governance/effective-filters` takes the tenant from the request tenant (`X-Tenant-ID` for a ClusterAdmin) instead of `?tenant=`, and its list mode pages with `cursor`/`limit` (default 50, at most 200; `page` and `pageSize` answer `400 INVALID_QUERY`) and answers `{ user, items, nextCursor }` instead of `{ user, page, page_size, total, objects }` (#1781).
- Data product loads without `limits.maxRuntimeSeconds` run at most 300 s (was 900 s); an explicit limit up to 900 s stays, and loads stop on host shutdown (#1796).

### Fixed
- SQL Server sources: a caller parameter as `LIKE` pattern (`col LIKE @p`, `'%' || @p || '%'`, `CONCAT('%', @p, '%')`) is no longer refused with `422 SQL_CONSTRUCT_NOT_SUPPORTED` on WebSQL, MCP `query_sql` and dry runs. The value stays bound; `[` in it is literal text (the gateway emits `REPLACE(..., '[', '[[]')`), `%` and `_` stay wildcards, `\` is literal. `ESCAPE` remains limited to string-literal patterns. Any other pattern (a column, a function over a column) is still refused, now with `subject.construct` `like_pattern_expression` and a hint (`POSITION(expr IN col) > 0`); the MCP query guide states the rule (#1807).
- Governance cache invalidation: a cache target whose full-invalidation fallback throws is logged and skipped, so the targets after it (consent, epoch, protection, unmask, table invalidation log) are still invalidated instead of staying stale until their TTL (#1783).
- `GET /api/v1/me/inbox` no longer answers `503` when every source returns its full per-source cap: the merge is bounded by the number of sources times the per-source cap, and only a source that answers above its own cap fails closed (#1783).
- `Gateway:DataSources:Configuration` `MinPoolSize`, `MaxPoolSize` and `CommandTimeoutSeconds` were ignored; they now reach the source connection string (SQL Server, PostgreSQL; Oracle pool sizes only). A keyword the connection string sets wins. SQL Server sources default to `Pool Blocking Period=NeverBlock`, so the pool recovers as soon as the source does instead of refusing opens for up to 60 s after one failed open (#1796).
- `QueryTimeoutSeconds` (default 300, capped by `Ceilings:QueryTimeoutCeilingSeconds`) is now the overall deadline of a governed read including the streaming of rows to a slow client; on expiry the reader is cancelled, the read transaction rolled back and the caller gets `504 SQL_TIMEOUT`. Before, only each driver call was bounded and a slow client could hold a source session and its locks indefinitely (#1796).
- A SQL Server login block (`LoginFailureCooldownSeconds`) is lifted as soon as the Kerberos credential cache, keytab or NTLM user file changes, so a renewed ticket no longer waits out the 300 s block (#1796).
- REST row writes, GraphQL row mutations and WebSQL DML no longer hold source row locks while waiting on the governance audit: the write budget and the outcome audit before the commit, and every wait on the process-wide audit lock, are bounded to 15 s; on expiry the write is rolled back and answers 503 (no write without audit) (#1797).
- MCP `get_data_lineage` returns upstream sources (`upstreamNodes`) next to downstream consumers, follows an optional `depth` (default 1, at most 5) and flags a result cut by the cap of 100 datasets per direction with `truncated`; the REST `include=lineage` adds the direct upstream datasets. Hidden and foreign-tenant datasets are left out and never walked through, and upstream links are indexed per tenant. The lineage graph is written through a repository before it replaces the in-memory graph and restored from it at startup; the durable table follows with the governance base re-baseline (#1785), until then the graph is rebuilt by the next dbt ingestion (#1774).
- DML on a Databricks data source no longer fails with `501 NOT_IMPLEMENTED` after the intent record says `ALLOW`. Delta has no transaction, so the affected-row cap and the rollback cannot be enforced: WebSQL DML, the REST row routes and the GraphQL row mutations refuse a Databricks target before any connection with `403 DML_NOT_SUPPORTED_FOR_SOURCE`, audited as `WEBSQL_DML_REJECTED` (`DENY`) with that code. The REST and GraphQL row writes, which ran non-transactionally on Databricks, are no longer executed there (#1801).
- MCP `query_sql` accepts the short semantic form `FROM semantic.<model>`: the guardrail decides it on the session tenant's semantic model, as the WebSQL semantic route resolves it, instead of denying it as an unknown table; a full form with another tenant's schema stays unknown (#1765).
- A data source removed from `DataSources:Allowlist` at run time answers like an unknown source on WebSQL and MCP `query_sql`, as on the other channels (#1628).
- Consent event feed: the retention purge keeps the newest event of each tenant, so the per-tenant sequence never restarts after every event aged out, and a cursor that is older than the oldest retained event, beyond the newest event, or used against an empty log answers `410 CURSOR_EXPIRED` instead of an empty page that silently skipped new events (including revocations). Catalog change sequence allocation is serialised per tenant, so replicas indexing the same tenant no longer collide on the primary key (#1786).
- Catalog search memory: the caller-visible text check of each search candidate no longer joins and re-tokenizes the table and column text per request. Tokens are cached per text (shared by all callers, bounded to two generations of 2^20 texts; which texts count is still decided per caller), clean texts pass the sanitizer without a copy, and the per-candidate name sets and closures are gone. On a 5,000-table catalog a search allocates 50-130 MiB instead of 0.75-1.3 GiB, on a 5,500-table catalog with per-table descriptions 4-130 MiB instead of 17-1,620 MiB. The OData entity name index is built once per catalog version for concurrent cold requests (single flight) and stays cached while in use instead of being rebuilt every 10 minutes (#1795).
- Catalog search index memory: the BM25 index stores every distinct token once and each table as compact sorted term-id arrays instead of one string dictionary per field, and the search engine finds a hit's relevant columns without per-column closures. On a 5,500-table catalog with per-table descriptions the index retains about 25 MiB instead of 243 MiB, the search engine allocates 3-6 MiB instead of 42-70 MiB for a query with thousands of hits, and a broad catalog search allocates 53-70 MiB instead of 94-136 MiB (5,000-table catalog: 9-21 MiB instead of 52-121 MiB). Ranking and results are unchanged (#1802).
- Catalog search projection memory: a search verifies and ranks its candidates on a compact per-caller search view (one flag byte per column, only for a table that hides something from the caller; texts read from the catalog table when a restricted table is matched) instead of projecting a discovery object with every column for each candidate; the query is tokenized once per search instead of per candidate. On a 5,500-table catalog with per-table descriptions a broad catalog search allocates 12-15 MiB instead of 53-70 MiB. Visibility, ranking, paging and totals are unchanged (#1803).
- A blank or whitespace-only route id (for example `%0D`) answers like an unknown id instead of `500`: access profiles (read, delete, assignment decision), consent workflow routes (read, delete), async jobs (status, result, cancel), WebSQL and Trino statements (poll, cancel) and CDC subscriptions (delete) answer the unknown-id `404`; the Iceberg namespace table list and credential vending answer `400 BAD_REQUEST` like the table route (#1767).
- Footprint & CI duration nightly: the governed-query benchmark accepts the UPPER_SNAKE `"status":"SAVED"` answer of the catalog definition PUT (compared case-insensitively) instead of failing the catalog push (#1768).
- dbt semantic manifest import: a model binds only to the table its `relation_name` names, after the `Gateway:Dbt:DatabaseMappings` database mapping; the search by table name that could bind a same-named table of another source is gone. An unresolved model stays hidden with `BASE_TABLE_UNRESOLVED` (#1756).
- dbt semantic manifest import: models missing from the new manifest are deactivated in the same import (catalog entry inactive, product invalid), so they are no longer listed or described; a later import that contains them again restores them (#1757).
- MCP `query_metrics` now decides access with the semantic metric query's own evaluation, so a caller reaches the same metrics as over REST and WebSQL: a consent on the semantic model product (`semantic.<tenant>.<model>`, `products.<tenant>.semantic__<model>`), a `metric:<name>` consent and the product owner grant open it, an explicit Deny closes it, and a denied metric answers like an unknown one (`METRIC_NOT_FOUND`) (#1754).
- MCP `query_metrics` computes ratio and derived metrics (alone or mixed with simple metrics) through their input metrics, as WebSQL `MEASURE()` does, instead of answering `METRIC_NOT_FOUND`; the tool description names the supported metric types (#1759).
- Semantic metric queries on every surface deny a ratio or derived metric when one of its input metrics carries an explicit Deny for the caller, so a denied metric cannot be computed through a metric built on it (#1754).
- WebSQL semantic surface: a bound parameter in `WHERE` (including the documented `(@p IS NULL OR col = @p)` filter on `semantic.metrics`) no longer fails with `500`; the value is bound as a parameter of the planned read and never written into the source SQL, also on joined (star-schema) and metric-view reads. `LIMIT @n`/`OFFSET @o` are accepted with a non-negative integer, a list value answers `400 SQL_LIST_PARAM_POSITION`, and an omitted parameter answers `400 SQL_PARAMETER_MISSING` instead of `500` (#1758).
- Semantic metric queries over a single SQL-planned model (REST `POST /api/v1/metrics/query`, WebSQL `semantic.*`, MCP) no longer deny a caller whose access rests on a metric or semantic-product consent without a base-table consent: the planned read reuses the semantic layer's access decision, as the joined path already did; raw reads of the base table stay denied (#1754).
- WebSQL `dryRun: true` understands statements on the semantic surface: they are planned on their execution path (consent, column access, masking, negated-filter guard, routing) without reading data, and a refusal names the code of the execution's refusal instead of `SQL_SYNTAX_ERROR` (#1760).
- Catalog search finds a semantic model by the name, label, short label, synonyms, group path or description of its metrics (ratio and derived metrics included); a hit names the matched metrics in `matchedMetrics` (MCP `search_catalog`: `matched_metrics`). Visibility is unchanged: only models the caller may discover are found (#1753).
- `describe_dataset` on a semantic model names the semantic query path: WebSQL `SELECT <dimension>, MEASURE(<metric>) FROM semantic.<model> GROUP BY <dimension>` and MCP `query_metrics` (each only when enabled), with ready examples from a model metric and a dimension the caller can see; `sample_rows` and the Arrow export are no longer offered for a model (#1761).
- The access state of a semantic model (`describe_dataset.accessStatus`, catalog `callerState.access`, the `access` list filter) follows the semantic query decision: the backing-table read or a semantic-object grant, an explicit Deny wins. A grant on the virtual table alone no longer shows the model as granted (#1761).
- The owner of a data product or semantic model is named like on tables: the contact of its base table's governance domain when that domain is owned by the same group, otherwise the SCIM group name; it was often empty (#1761).
- Catalog facets count semantic models in the `semantic` domain as well as under their origin tables (#1761).
- Discovery treats a table with a tenant column as row-restricted for every caller: stored samples (uploaded samples and the import preview), the uploaded row count and size, and value statistics (distinct counts, lengths, min, max, top values) are no longer shown for it, since they describe the rows of every tenant while governed reads return only the caller's tenant rows (#1778).
- The approver inbox (`GET /api/v1/me/inbox`) lists pending access-profile assignments only to callers who pass the GovernanceAdmin policy of the decision route; other callers no longer see profile and assignment ids, and their inbox no longer reads the pending assignments or the catalog (#1779).
- The static query check (MCP `analyze_query`, WebSQL `dryRun: true`, `POST /api/v1/governance/queries/analyze`) answers a dataset hidden from the caller exactly like a name that does not exist: one `UNKNOWN_TABLE` text, no hidden-dataset count or hint (`hiddenMissingDatasetsCount` is always 0), and a hidden namesake no longer makes an unqualified name ambiguous. The caller-limits guide names `POST /api/v1/sql` with `"dryRun": true` when `analyze_query` is not in the session's tool set (#1772).
- The static query check resolves a short product name `products.<schema>.<name>` for the caller's tenant, as the execution does, instead of answering `DENIED` for a statement that executes (#1782).
- OData answers an entity set of a data source removed from `DataSources:Allowlist` (or unknown) like an unknown entity set (`403 ACCESS_DENIED`, "Access denied.") instead of `TRANSPORT_NOT_ALLOWED`; a transport refusal of an enabled source keeps its code (#1772).
- MCP `list_metrics` and `describe_metric` show only metrics whose semantic models the caller can discover (the decision of `describe_dataset` and the catalog search); a hidden model's metric answers `METRIC_NOT_FOUND` like an unknown name. The tool descriptions say what a caller who is no manifest administrator gets (#1773).
- MCP `get_golden_queries` applies `Catalog:Discovery:HideMaskedColumnCatalogTextForRestrictedScopes` and drops the same examples as `describe_dataset` for a restricted scope (#1775).
- Arrow export (`POST /api/v1/export/arrow`): `table` takes the strict dataset id of every channel (`domain.schema.table` or `semantic.<model>`, short product names for the request tenant); one- and two-part names are no longer completed with `default`/`public` and answer `400`. The download file name never contains a tenant schema (#1782).
- MCP `query_sql` answers `SHOW FUNCTIONS [FROM ...] [LIKE ...]` like `POST /api/v1/sql` instead of refusing it with `SQL_POLICY_DENIED`; the listing still names functions only for sources the caller may use (#1800).
- `SHOW FUNCTIONS` and `GET /api/v1/sql/functions` deny a source that is not allowed for the caller's tenant (`WebSql:TenantDataSourceAllowlist`) or no longer enabled, with the same answer as an unknown source (#1800).
- `convert_timezone` is listed for a single source where it runs (SQL Server, PostgreSQL) and for a combination when the federated engine supports it, instead of never (#1800).
- A statement without a table is refused with a `hint` that names the way out (a table of the source or `SHOW FUNCTIONS FROM <source>`); MCP `query_sql` answers it like `POST /api/v1/sql` (`SQL_POLICY_VIOLATION`) instead of `SQL_POLICY_DENIED` (#1798).
- `SQL_FUNCTION_NOT_PERMITTED` names `SHOW FUNCTIONS FROM <source>` in its `hint` and, where the source has one, the permitted form on its dialect (for example `datediff(day, start_date, end_date)` for `date_diff` on SQL Server, `EXTRACT(DAY_OF_WEEK FROM x)` for `day_of_week`) (#1798).
- WebSQL `indexHints` answer `reason: INDEXES_UNKNOWN` instead of `NO_USABLE_INDEX` when the catalog declares no index beyond the key, so a caller does not rewrite a statement the source may serve well (#1798).

## [2.7.0] - 2026-12-08

Full release: ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), the Helm chart with production wiring, and versioned `websql-reference.md` and `graphql-reference.md` query-language reference artifacts. No new governance schema steps. This release closes the v2.7.0 feature freeze (#1589); the API unification work (#1570) is not part of it.

### Added
- OData: `$apply` with `groupby`/`aggregate` (optional leading `filter`) runs through the governed aggregation, so minimum group size, masking, privacy and cost rules are those of the REST analytics API; single-level `$expand` follows declared catalog relations to tables the caller can see and applies the target's row and column policies; `$skiptoken` continues the declared key order with a signed cursor bound to caller, tenant, entity set and request shape, and `@odata.nextLink` uses it for keyed tables read in default order (#1596).
- OData exposes every semantic metric the caller can see as a read-only entity set `metric__{metric}` in `$metadata` and the service document: dimensions as properties, the metric value as a property, `$select` (grouping), `$filter` on dimensions, `$orderby` and `$top` within the OData row caps. Queries run through the governed semantic metric query, so consent, k-anonymity, step-up and cost rules are unchanged; a metric the caller cannot see is absent and answers like an unknown table (#1597).
- OData metric entity sets expose declared grain-suffixed and `metric_time` dimensions (`order_date__month`, `metric_time__quarter`) and dimensions on joined models (`customer__region`) under their declared names. A dimension is a property only when the caller can see every model it joins and every column it reads; otherwise only that property is left out (#1709).
- REST row writes on the governed data API: `POST /api/v1/data/{domain}/{schema}/{table}` (insert, `?upsert=true` for upsert), `PATCH` and `DELETE /api/v1/data/{domain}/{schema}/{table}/{key}` (single-column primary key), with a required `Idempotency-Key` header and a flat JSON object body. They run through the bounded row write service of the GraphQL row mutations (table write policy, write grants, row policy, tenant and server-stamped columns, transport allowlist, write budgets, idempotency, fail-closed audit with `transport: "REST"`); the access decision point now wires the `Rest` transport for writes and, as for GraphQL, requires an explicit table write policy. The routes exist only when `WebSql:AllowDml` is enabled (default off) (#1598).
- `POST /modules/dbt/sync?updateDisplayNames=true` sets the display name of every synced entry the caller may administer to the node name, also for entries rebound before #1707 whose name looks hand-set; each change is listed in `renamed` (dry run included) (#1717).
- `POST /modules/dbt/sync?deactivateOrphaned=true` deactivates the orphaned entries the sync reports, limited to the caller's tenant scope: only `is_active` changes, grants and consents are kept, one fail-closed `DBT_ORPHAN_DEACTIVATED` audit record per entry; listed in `deactivated` (dry run reports without writing). Invalid flag values are rejected with `400 INVALID_QUERY` (#1718).
- Explain decision trace: the access explanation lists the mechanisms that decided the answer (grant, row filter, virtual filter, federated filter, HitL step-up, hooks), each from the same rule the enforcement uses. (#1588).
- `Gateway:DataProtection:KeyDirectory` persists the ASP.NET Core Data Protection key ring independently of BasicAuth, so protected values (list cursors, webhook URLs, TOTP secrets, session cookies) survive restarts and work across replicas that share the directory. The legacy `Authentication:BasicAuth:Session:KeyDirectory` still works; two different directories fail the startup. Outside Development a missing directory logs a startup warning (#1735).
- Benchmarks: a governed-query latency benchmark with budgets (`governedQueryWarmP50Milliseconds`, `governedQueryWarmP99Milliseconds`, nightly and on dispatch) (#1586), an audit-chain advisory-lock load test (`Audit Chain Load` workflow, dispatch only) (#1587), and the informational fix-of-fix ratio per release (`benchmarks/scripts/fix-of-fix.sh`, `regression` label with `Regression-of: #N`) (#1589).

### Changed
- The SQL compiler's governed derived table now projects only the catalog columns a read statement can reach (any column name the statement spells, in any clause or scope), instead of every catalog column. Compiled statements and the compiled-statement debug log on wide tables shrink accordingly, and masks or per-cell rules of columns the statement does not reference are no longer emitted. Row policies, tenant predicates, per-cell conditions and mask guards are unchanged. Statements whose column use cannot be determined from their text keep the full projection: `*` and `t.*` (anywhere in the statement), `TABLE t`, `NATURAL` joins, whole-row references and all DML (#1681).
- Catalog search with `sort=relevance` (`GET /api/v1/catalog/objects?q=...&sort=relevance`) no longer builds the caller's full view of every match before cutting the page. Membership and `totalCount` stay exact (a match in the table name, schema or description is visible to every caller who sees the table; a match through column text only is still verified per caller), but the restricted state that only orders the matches is now resolved lazily up to the requested page. In a synthetic schema of 4,040 tables where a 7-letter word matches 2,021 descriptions, the first call now decides 37 objects for the caller instead of 2,021; a 2-character `q` decides 5. Request and response shape, cursor semantics, visibility and the search modes are unchanged (#1708).
- With `sort=relevance`, objects whose table name or display name starts with `q` rank first (an exact name first, then shorter names, then the object id), ahead of matches in descriptions or column text; the order uses only text the caller can see. Not applied in `mode=semantic` (#1708).
- Catalog search no longer builds the caller's full view of a match only to check it. Matches found only in column text, the restricted state that orders `sort=relevance` results, and the relevance fallback used while the search index is not ready now need only the caller's Discover decision per match (visible columns, withheld column texts); only the returned page gets the full view (owners, write state, artifacts, classifications, documents, origins). Membership, `totalCount`, ordering and paging are unchanged. In the 4,040-table schema, a word found only in 1,008 column descriptions now builds 20 full views on the first call instead of 1,008, a caller granted one table in 50 builds 20 instead of 389, and the fallback builds 20 instead of 2,021 (#1719).
- Product list and discovery (`GET /api/v1/products`, product discovery) continue with an opaque cursor. A page may hold fewer items than `limit`, or none, while `next_after` is set; the listing ends only when `next_after` is absent. A cursor is valid only for the caller and tenant it was issued to; any other cursor answers `400 INVALID_CURSOR` (#1736).
- CI and release: the CI duration budget measures active job run time instead of queue time, integration tests are built once per run and run their collections in parallel lanes with measured shard weights, and a release is gated on the green CI runs of the exact tagged commit instead of re-running the suites (#1695, #1696, #1697, #1698, #1699, #1701).
- The governed SQL rewriter parses each table's dialect once per statement (#1729).

### Fixed
- Declarative consent manifests (`POST /api/v1/governance/consents/apply`, plan, dry run and proposals): every literal row filter is checked with the row filter operator and value rules before anything is written. An array for a scalar operator, a scalar for `IN`, invalid JSON, an operator the decision path does not evaluate or an invalid column name rejects the manifest with `400 BAD_REQUEST` naming the policy index, instead of storing a grant that failed every query on the table with `500`. A stored row filter that cannot be rendered now denies access with reason `POLICY_UNAVAILABLE` (fail closed) instead of an internal error (#1726).
- MCP `query_dataset`: a governed SQL refusal that is not an access denial now answers with its own code, as the REST dataset endpoint does, instead of `DATASET_NOT_FOUND`. A limit refusal answers `SQL_LIMIT_EXCEEDED` with the limit kind in `limit` (no counts); likewise a refused function, construct or masked-column use keeps its code. Access denials, hidden and unknown datasets still answer one `DATASET_NOT_FOUND` (#1683).
- `POST /modules/dbt/sync`: the display name of an existing entry follows the renamed dbt node when dbt assigned it (it equals the node name in the recorded `dbt_unique_id` or in `previous_unique_ids`, or the table name of an entry without recorded id); a name set by hand is kept. The result lists each change in `renamed` (#1707).
- `POST /modules/dbt/sync` reports active entries of a package in the artifact whose dbt node left the manifest in `orphaned` (dry run included) instead of keeping them silently; they stay unchanged (#1707).

### Security
- GraphQL procedure fields answer a missing or retired procedure exactly like one the caller may not run: both return `ACCESS_DENIED` with the fixed text "Access denied." in every environment (previously `NOT_FOUND` "Procedure endpoint not found." next to `ACCESS_DENIED`). Outside Development the enumeration shield folds both into the generic validation answer, as before. REST, WebSQL and MCP `call_procedure` already answered both alike (#1688).
- Dataset discovery settings: every loosening of a discovery protection is now administrator-only. A dataset owner or delegate can no longer remove an entry from `hiddenColumns` or set `samplesDisabled` from `true` to `false` (unhiding a dataset was already admin-only); tightening stays allowed. The rule lives in the shared dataset catalog settings service, the only writer of these settings (today reached through `PUT /api/v1/catalog/datasets/{id}/discovery`; MCP admin tools and declarative manifests do not edit discovery settings), and applies to dry runs as well; an owner's write is applied tighten-only inside the storage transaction, so a protection an administrator adds concurrently cannot be lifted by a stale owner request. A refused loosening returns `Forbidden` and is audited as a `CATALOG_VISIBILITY_CHANGED` `DENY` entry with `reason: loosening_requires_admin` and the loosened members; an administrator's loosening is recorded in the `ALLOW` entry under `loosened` (#1693).
- Procedure existence timing oracle closed: an unknown, foreign-tenant, refused-write or non-Active procedure name now runs the visibility stage (catalog metadata read, access decision with consent and grant reads) against a never-visible placeholder before answering `404`, so it costs what an existing procedure without a grant costs on REST, WebSQL `CALL`, MCP and GraphQL. Responses and audit rows are unchanged (#1705).
- **Breaking for HTTP callers without a restricted scope:** HitL step-up now applies to every caller on a step-up table, on every channel, whatever the token scope. Human and app tokens (for example `Apps.Read`) reading a step-up table over REST data, OData, GraphQL, WebSQL, SQL endpoints, procedures, analytics, OLAP, async jobs, Arrow or Trino now get `STEP_UP_REQUIRED` with a `ticketId`, as MCP already did; an approved ticket in `X-Autheris-HitL-Ticket` unlocks the request. The GraphQL `cdc_all` subscription, whose events cannot be approved one by one, no longer refuses restricted-scope tokens; instead, while `Gateway:HitLStepUp:Enabled` is true, it drops the events of step-up tables for every caller (no row, table name or metadata of such a table is delivered; a table that becomes a step-up table mid-stream stops emitting) and streams the other tables as before. The internal opt-out that let HTTP paths skip step-up for callers without a restricted scope is removed (#1720).
- Outbound CDC webhooks no longer deliver step-up tables without step-up. While `Gateway:HitLStepUp:Enabled` is true, the events of step-up tables are dropped for every subscription, whoever created it, before any payload is built (the `cdc_all` rule: classified per event, so a table that becomes a step-up table stops emitting; fails closed when the check is unavailable). Drops are counted as `autheris_cdc_webhook_dropped_total{reason="step_up"}` and `droppedStepUp` in the `CDC_WEBHOOK_DELIVERY_BATCH` audit. Creating a subscription whose `filterTable` names a single step-up table answers `403 STEP_UP_REQUIRED` (#1724).
- Product discovery no longer derives its continuation cursor from a row hidden from the caller; cursors are encrypted, authenticated and bound to the caller and tenant, and the listing stays complete (#1736).
- Container image: the base packages `passwd`, `login.defs` and `libzstd1` are upgraded (CVE-2026-135901, CVE-2026-124851) (#1741).


## [2.6.2] - 2026-12-07

Patch release on top of 2.6.1. Ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), the Helm chart and the versioned query-language reference artifacts with this version. Governance schema: no new steps, but the schema is re-baselined to `governance_base_v2` (the v1.5.0 base and steps 0002-0060 folded in, PostgreSQL and SQL Server); a governance database created by an earlier build fails closed with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` and must be recreated (see Changed).

### Changed
- Every refused WebSQL DML statement now writes a `WEBSQL_DML_REJECTED` audit record with a closed `denyCode` (and a `policyReason` rule code where a policy or compiler rule decided): request-guard refusals (read-only token, missing `Idempotency-Key`, idempotency conflict), catalog, tenant-column and write-decision refusals, and stops before execution (write connection, budget). Previously the guard refusals left only `AUTHZ_ENDPOINT_DENIED` and the write decision's code was lost. Trino protocol DML refusals are audited too. The HTTP response keeps its fixed code and message; the record carries no value and no statement text (#1710).
- `Gateway:WebSql:DataSourceMappings` is derived from `Gateway:Dbt:DatabaseMappings` for a dbt database that WebSQL already allows but has no explicit entry for (explicit entries win, no allowlist is widened); each derived entry is logged at Information (#1710).
- **Breaking for clients:** error codes that used to be replaced on the way out now reach the client as themselves with a fixed text. REST: the classification administration codes (`CLASSIFICATION_*`), the deputy relation codes (`DEPUTY_*`), `FUNCTIONAL_RIGHT_NOT_CONFERRABLE`, `FUNCTIONAL_RIGHT_SELFWIDENING` and `FUNCTIONAL_RIGHT_AUDITFAILED` instead of the status default (`ACCESS_DENIED`, `BAD_REQUEST`, `RESOURCE_NOT_FOUND`, `CONFLICT`, `UNPROCESSABLE_ENTITY`, `SERVICE_UNAVAILABLE`). GraphQL: the subscription codes `AUTH_NOT_AUTHENTICATED`, `AUTH_TENANT_MISMATCH`, `AUTH_GROUPS_DEGRADED`, `AUTH_TOKEN_EXPIRED`, `AUTH_TOKEN_REVOKED`, `CDC_RESYNC_REQUIRED` and `TOKEN_REVOCATION_UNAVAILABLE` instead of `INTERNAL_SERVER_ERROR`. `TABLE_IN_QUARANTINE`, `UPGRADE_REQUIRED`, `FIELD_PERMANENTLY_DECOMMISSIONED` and the request-level `AUTH_NOT_AUTHENTICATED` keep their code but now carry a fixed message that no longer names the table, model, field or sunset date; the structured extensions stay (`table`, `field`, and `sunsetting` with the public deprecation metadata that the `Sunset` header and the success-path notices already carry) (#1615).
- **Breaking for operators:** the governance schema is re-baselined: the v1.5.0 base and the migration steps 0002-0060 are folded into a new base `governance_base_v2` (PostgreSQL and SQL Server). Governance databases created by an earlier build fail closed with `GOVERNANCE_SCHEMA_UNSUPPORTED_BASE` (startup, `--migrate-governance`, `--verify-governance`; nothing is executed) and must be recreated; re-create the governance data through the Admin API or seeding (#1585, #1573).
- Data products are readable through GraphQL: a product root field (and its count) runs as a governed SQL read after the channel's own decision, audit and step-up (#1656).
- CI runs a light suite on draft pull requests and the full suite once a pull request is ready for review; pushes, schedules and pull requests into `integration/**` keep the full suite (#1680).

### Removed
- The unused `GovernedTableCacheExecutionService` and its registration (#1599).

### Fixed
- WebSQL DML refused every token whose `Sql.Write` capability scope arrived in the RFC 9068 `scope` claim (realm, ADFS) instead of `scp`, answering `SQL_POLICY_VIOLATION`; the scope is now read from `scp`, its mapped URI and `scope`. A read-only marking still wins. The `Sql.Write` requirement is now documented (#1710).
- OData query responses emit `@odata.context` with the same (possibly collision-suffixed) entity-set name as `$metadata` for the caller, on the structured and the flat route, without a catalog read per query; a table the caller cannot see never changes the name (#1605).
- Governed SQL errors on named SQL endpoints (`/api/v1/queries/{name}`), such as limit, paging, quota-unavailable or source-drift refusals, now answer with their stable code and fixed message like WebSQL instead of a generic 500 `INTERNAL_ERROR`; the operator statement's position and names are not echoed. Cost and quota rejections carry the same members everywhere: the global exception handler now adds `estimatedCost`/`maxAllowedCost` and `retryAfterSeconds` with `Retry-After`, and WebSQL, dataset endpoints, Arrow export, async jobs and MCP read these figures also from a wrapped cost or quota exception (#1650).
- WebSQL cost: `POST /api/v1/governance/queries/analyze` and execution now share one SQL cost estimator. Analyze prices each SQL statement on its own against the caller's effective ceiling and row limit, accepts optional `pageSize`/`pageOffset` per item, and returns a per-statement `statements` list; a page bound by the rewriter is priced at `page.size` on both paths, and a page is clamped to the caller's `MaxResultRows`. The MCP guide names analyze as the cost pre-check (#1611).
- Data product load failures answer their stable product codes (`PRODUCT_STALE`, `PRODUCT_LOAD_FAILED`, `PRODUCT_UNAVAILABLE`, ...) with fixed texts on WebSQL, Trino, REST, OData, GraphQL and MCP instead of HTTP 500, `SQL_POLICY_VIOLATION` or `EXECUTION_FAILED`; a mapped 503 carries `Retry-After` (#1651).
- Data product definer loads over SQL sources honour the definer decision for the declared base objects instead of denying them (#1653).
- The table cache and data product loading are registered in the real host, an unparsable table cache flag fails start-up, and definer loads are exempt from the interactive cost ceiling, so products without `limits.maxRows` load again (#1645, #1646).
- Reads that touch only data products pass the cross-source transport allowlist on REST, MCP, OData, GraphQL, Arrow export, async jobs, named SQL endpoints and OLAP (#1669, #1679).

### Security
- `file:` secret references open only non-empty regular files: a FIFO, socket, device or empty or whitespace-only file under the secrets directory (also behind a link) is refused with the generic missing-file error before it is opened, so it can no longer block or stream secret resolution (#1634).
- Discovery statistics (REST catalog, GraphQL catalog, MCP `describe_dataset`) no longer publish `minValue`, `maxValue` or `topValues` to a row-restricted caller (row policy, mandatory or Virtual Filter, row-dependent grants) or when the row state is undetermined; such callers keep only `nullable` and `nullRatio`. Tables whose uploaded statistics report fewer than 20 rows, or no row count, publish no min, max or top values, and `nullRatio` is coarsened to 5 % steps (#1599).
- Owner-uploaded and imported catalog sample rows (`GET /api/v1/catalog/datasets/{id}/samples`, GraphQL `catalogSamples`) are no longer served to a row-restricted caller (row policy, consent filter, mandatory or Virtual Filter, row filter parameters, row-dependent or per-cell grants) or when the row state is undetermined; such callers receive `available: false` and `samplesAvailable: false`, and the REST and GraphQL catalog statistics omit `approxRowCount` and `sizeBytes` for them. MCP `sample_rows` reads live rows through the governed, row-filtered path and is unchanged. The import-sample preview (`ServeImportSamples`) is no longer served to a caller without access when the table has a row-level restriction configured (Virtual Filter or hard row policy profile, row-filtered or row-scoped grant, access profile with a row scope) or when that cannot be determined; previously a caller denied by a mandatory Virtual Filter received every imported row (#1675).
- Dataset key and required-filter writes are limited to the tenant that owns the table; a shared table is changed only by a canonical ClusterAdmin or the catalog owner tenant, and every other case answers the same 404 as an unknown dataset (#1573).
- GraphQL answers a retired, stale or deleted catalog field and a denied or unknown product filter column like a denied one (`ACCESS_DENIED`), so an ungranted caller cannot tell them apart (#1670, #1656).

## [2.6.1] - 2026-12-06

Patch release on top of 2.6.0. Ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), the Helm chart and the versioned query-language reference artifacts with this version. No new governance schema steps.

### Fixed
- Declarative consents: a manifest refused with `SECRET_GRANT_REQUIRES_FOUR_EYES` now names the refused policy and its catalog table (`policyIndex`, `target`) in the problem body, and lists every refused policy as `violations` (at most 1000, with `violationsTruncated`) instead of stopping at the first. This applies to apply, dry run, proposal submit and confirm. The manifest is still refused as a whole (#1662).
- Short governed statements on wide tables (for example `SELECT COUNT(*)`, a one-column read or `SELECT *` on a 300-column table) no longer fail with `SQL_LIMIT_EXCEEDED`: the unmasked catalog columns of the governed projection are gateway-generated text and are no longer charged to the output expansion factor. Masks, row policies, tenant predicates and guards stay charged, and the absolute emitted-length cap (`4 x MaxQueryLength`) still bounds the whole statement. `SQL_LIMIT_EXCEEDED` problem bodies on WebSQL, REST and MCP name the limit kind in `limit` (for example `PolicyExpansionFactor`), without lengths (#1676).

## [2.6.0] - 2026-12-06

Full release: ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), the Helm chart with production wiring, and versioned `websql-reference.md` and `graphql-reference.md` query-language reference artifacts. No new governance schema steps.

### Added
- MCP tools `submit_query_job`, `get_query_job` and `cancel_query_job` (async SQL jobs with the same caps, metering and step-up as `POST /api/v1/jobs/query`; owner-only status and cancel) and `get_changes` (governed change detection, bounded by `Mcp:MaxResultRows`) (#1556).
- REST table reads: `count=true` returns `totalCount`, keyset paging via `nextCursor`/`after`; `GET /api/v1/catalog/datasets/{id}?include=examples,lineage` and the GraphQL `examples` field expose golden queries and lineage outside MCP; `POST /api/v1/sql` accepts `"dryRun": true` (#1556).
- `Gateway:RowLimits:OData` (`DefaultMaxRows` 100, `MaxAllowedRows` 1000) bounds OData page size and `$top` (#1556).
- One error-code registry backs `lookup_error_code` and `/api/v1/docs/errors/{code}` across REST, SQL, GraphQL, MCP, OData and Trino codes (#1556).

### Changed
- Helm chart: the render now fails for releases with more than one replica or autoscaling unless Redis is fully configured and either a shared scratch claim (`highAvailability.sharedScratch.existingClaim`) or session affinity (`highAvailability.sessionAffinity.enabled`, default on, Secure HttpOnly sticky cookie plus Service `ClientIP`) is set; `Gateway__AsyncJobs__*` and `Gateway__Caching__Redis__*` are reserved `extraEnv` prefixes (#1573).
- WebSQL cost model: the row term of a root aggregate statement (`GROUP BY`, `DISTINCT` or aggregate-only projection) is weighted by the new `Gateway:WebSql:Cost:AggregateRowCostWeight` (default 0.1), `Gateway:WebSql:Cost:MaxStatementCost` now defaults to 6000, and start-up fails when `MaxStatementCost` is below the cost of a statement with the largest permitted `LIMIT` and two joins. `GET /api/v1/me/limits`, `describe_my_access` and the MCP guide show the caller's SQL cost ceiling and the cost model, and the `QUERY_COST_QUOTA_EXCEEDED` message now says to lower the `LIMIT` or page (#1572).
- **Breaking for clients:** Trino `/v1/statement` and WebSQL async statements report the governed code in `errorName` (for example `REQUIRED_FILTER_COLUMN_MISSING`, `QUERY_COST_QUOTA_EXCEEDED`, `STEP_UP_REQUIRED` with `ticketId`) instead of a generic Trino name; generic and internal failures keep the Trino names (#1556).
- **Breaking for clients:** the analytics aggregate and metrics endpoints answer `400 REQUIRED_FILTER_COLUMN_MISSING` when a required filter is missing (aggregate answered `INVALID_AGGREGATION_QUERY`, metrics left it unmapped) (#1556).
- **Breaking for clients:** GraphQL and OData errors carry fixed texts per code in every environment (cost/row limit, masked or cross-source relation keys, response too large, column not released, invalid query, throttled, not implemented, unsupported column type, unauthorized); column names, native types and exception messages are no longer returned. The `CROSS_SOURCE_*` codes that used to become `INTERNAL_SERVER_ERROR` are now passed through (#1556).
- Unified truncation signal: OLAP, WebSQL async statements, async jobs, REST data and OData mark a server-capped result with `truncated: true` (OData: header only) and `X-Autheris-Truncated: true` (#1556).
- MCP `query_metrics`, `call_procedure` and `invoke_api` data reads apply `Mcp:MaxResultRows` before the read; `invoke_api`/`describe_api` name the real routes `POST /api/v1/sql` and `/api/v1/data/{domain}/{schema}/{table}` (the old routes stay as aliases) and accept `/api/v1/data/{datasetId}` (#1556).
- Client SQL is cost-metered on the Arrow export, async jobs and OLAP; per-scope limits apply to procedures, OLAP and change detection (#1556).
- OData entity names that collide get a stable `_{8 hex}` suffix in `$metadata`, the service document and the flat route (#1553).

### Fixed
- WebSQL, the REST dataset data endpoint and the Arrow export now return `estimatedCost` and `maxAllowedCost` in the `QUERY_COST_QUOTA_EXCEEDED` problem body, as MCP `query_sql` does; both members admit numbers only (#1647).
- Rejected `POST /api/v1/products/sync/{plan,apply}` commits answer `PRODUCT_SYNC_REJECTED` / `HTTP_API_SYNC_REJECTED` with a closed-set `reason` and `fileIndex` instead of `UNPROCESSABLE_ENTITY` (#1636).
- Declarative HTTP sources validate arguments by location: query values and upstream cursors containing `/` or `..` are no longer rejected as path traversal (#1553).
- Performance: one shared Stage-1 SQL analysis per distinct text (paged and Trino requests no longer parse twice, the deny path never parses), Trino admissions are always settled, the OData flat route and `get_golden_queries` no longer read the whole catalog, `datasetFacts` visibility is batched, catalog batch upserts invalidate per chunk (#1553).

### Security

- The release workflow now refuses to release a `v*` tag unless the tagged commit has a completed, successful `ci.yml` run from a push to `main`; a cancelled or failed run must be re-run on the same commit.
- Consent decisions are cached only if no table, tenant, global or catalog invalidation happened during their load (also across nodes); a failed table invalidation no longer skips the catalog publish and broadcast; the consent cache no longer clears a shared memory cache (#1553).
- Declarative HTTP sources reject `.`/`..` path arguments in any encoding before the upstream request (#1553).
- The GraphQL dbt quarantine gate resolves the real tables of catalog root fields, connections and relations, so a quarantined model cannot be read through them (#1553).
- `STEP_UP_REQUIRED` and its ticket reach the client on Trino, MCP (`call_procedure`, `query_sql CALL`) and async jobs instead of a generic failure (#1556).

## [2.5.0] - 2026-12-06

Full release: ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), the Helm chart with production wiring, and versioned `websql-reference.md` and `graphql-reference.md` query-language reference artifacts.

### Added
- WebSQL function catalog: `SHOW FUNCTIONS [FROM <source>[, <source>...]] [LIKE '<pattern>']` on WebSQL, MCP `query_sql` and the Trino transport, and `GET /api/v1/sql/functions?sources=a,b` (JSON with `ETag`) list the functions WebSQL permits, computed from the allowlists and scoped to the named visible sources; an unknown or invisible source is refused with one fixed `403 SQL_POLICY_DENIED`. The MCP query guide and `websql-reference.md` now generate their function sections from the catalog (core functions with signatures, source-only names per dialect, syntax constructs) (#1543).
- External catalog relations: `GET /api/v1/catalog/objects/{id}` returns `relations` (outgoing relations with ordered column pairs, plus `outgoingCount`/`incomingCount`), and the new `GET /api/v1/catalog/objects/{id}/relations` pages both directions with `q`, `groupBy=target` and signed cursors; relations and counts cover only tables and columns the caller can see (#1541).
- Procedure objects in the external catalog API carry `callName`, the exact identifier WebSQL `CALL` resolves for the caller's tenant; `displayName` is documented as a display label only (#1552).
- Catalog owner DTOs (`ExternalCatalogOwnerDto`, GraphQL `DiscoveryOwner`) gain optional `id` (group SID) and `kind` (`"group"`); `?owner=` also matches the owner id (#1540).
- Procedure origin, `outputs[].description`, `outputs[].source`, `referencedTables` and origin-based facets in the external catalog and discovery APIs (#1485).
- dbt semantic models exposed as cube data products (`DataProductKind.SemanticModel`, `kind=semantic_model`), with owner, visibility and protection class from `config.meta`, governance schema step `0057_tables_object_kind_semantic_model`, and shared cube blocks across the external catalog, discovery and MCP `describe_dataset` (#1486).
- WebSQL `datasetFacts` include the governance `container` and `origin`/`origins` of each table (#1491).
- WebSQL per-request `resultCache` object `{ "maxAgeSeconds": <int >= 0>, "store": <bool> }` on `POST /api/v1/sql`: `maxAgeSeconds` bounds the acceptable cached entry age (clamped to the source's `ResultCacheTtlSeconds`, `0` forces a fresh read), `store: false` reads existing entries without storing; new cache reason codes `max_age` and `store_disabled` and audit fields `resultCacheMaxAgeSeconds`/`resultCacheStore` (#1492).
- Declarative HTTP APIs: `GET` path and query parameters from OpenAPI/Swagger are exposed as table arguments on GraphQL, WebSQL (`WHERE col = literal|@param` pushdown), cross-source relations, MCP and the catalog APIs; a missing required argument answers `400 HTTP_REQUIRED_ARGUMENT_MISSING` before any upstream call (#1496).
- Declarative HTTP APIs: per-table `pagination` (including `strategy: none`) and `jsonRootPath` in `*.api.yaml`, `x-autheris-pagination`/`x-autheris-json-root-path` OpenAPI extensions, and a single-page notice for unpaged HTTP tables in `describe_dataset`; the gateway no longer injects hard-coded `limit`/`offset` upstream (#1495).
- New setting `Gateway:DataSources:Connections:<name>:SqlServerVersion` (`2017`, `2019` or `2022`; unset means `2017`). Any other value, or the setting on a non-SQL-Server connection, fails startup. `2022` enables native `IS [NOT] DISTINCT FROM`; all other generated SQL is identical across versions (#1564).
- `Gateway:Hosting:MaxHttp2StreamsPerConnection` (default 100), with range validation of all hosting limits before Kestrel starts (#1432).
- Helm chart: production values wire every setting the gateway requires outside Development, referencing keys by Secret only (`gateway.security.hmacSecretExistingSecret` or `hmacSecretKeyVaultRef`, `bulkStreamSigningKey`, `grantRecordsSigningKey`, audit anchor `gateway.audit.anchor.signerKey`/`persistentVolumeClaim`, Kerberos keytab mounted read-only with mode 0400), a writable `/app/data` volume (`dataVolume`) for the read-only root filesystem, and `extraEnv`/`extraEnvFrom`/`extraVolumes`/`extraVolumeMounts`; with `gateway.production.enforceRequiredSettings` the render fails for a missing setting or an `extraEnv` entry that overrides a security-relevant variable. A new CI job (`helm-boot`) installs the chart in a kind cluster (#1576).
- CI runs the SQL Server compiler execution tests against SQL Server 2019 in addition to the default image (#1565).

### Changed
- A function that is not permitted now always answers `403 SQL_FUNCTION_NOT_PERMITTED` with `function` (REST and MCP), including in federated and metric-view statements that previously answered `SQL_POLICY_VIOLATION`; in federated statements a fixed `reason: "federated"` is added when the function is permitted on a single source only (#1543).
- Supported SQL Server minimum is 2017. Governed SQL for SQL Server is portable to 2017 and 2019: `PARTIAL_MASK` no longer uses `GREATEST` (governed queries on masked tables failed with `SQL_STATEMENT_REJECTED` before 2022), two-argument `ltrim`/`rtrim` are rejected at compile time, and `mod`, `round(x)`, `stddev*`/`var*` are translated to their T-SQL forms (#1551, #1543).
- **Behaviour change:** `greatest`/`least` return `NULL` when any argument is `NULL` on every dialect (WebSQL semantics), and are limited to 1–8 unqualified arguments (#1551).
- **Breaking:** `log` with any argument count other than 2 is rejected with `SQL_CONSTRUCT_NOT_SUPPORTED` on all dialects; on SQL Server `log(b, x)` now emits `LOG(x, b)` (the argument order was reversed) and `ln(x)` emits `LOG(x)` (#1555).
- **Breaking for operators:** secrets of Git-synced HTTP APIs must be provisioned under `datasource:{domain}:_gitsync:{sourceName}:`; refs to any other `datasource:{domain}:` secret are rejected. Admin OpenAPI ingestion rejects server URLs with userinfo or a fragment (#1524).
- dbt: the numbered protection prefixes `1_public` … `4_secret` are always translated to the four house classes with a deprecation warning; a `DbtAdmin` sync can again lower a column below its stored class or clear a non-Secret override (only Secret and data categories are ratcheted) (#1468, #1542).
- Data product catalog `owners` come from the product owner group (`OwnerGroupSid`) with the group name resolved via SCIM; the SID is never shown as display name (#1540).
- Git sync of data products and declarative HTTP APIs is atomic across a mixed apply (compensation, `MIXED_SYNC_PARTIAL_APPLY`), validates schema-key table names (`TABLE_NAME_INVALID`), and enforces commit ordering with an optional `expectedPreviousCommit` compare-and-set (#1497, #1498).
- **Breaking for clients:** `POST /api/v1/products/sync/apply` requires the `planHash` that `POST /api/v1/products/sync/plan` returned for the same body, sent as `planHash` or `expectedPlanHash`. Without it the apply is rejected with `422 PRODUCT_SYNC_REJECTED` (reason `PLAN_HASH_REQUIRED`); when the plan no longer matches the reviewed one, including because the stored catalog changed in between, the reason is `PLAN_HASH_MISMATCH` (`422 HTTP_API_SYNC_REJECTED` for a commit with HTTP APIs only). Nothing is applied. Clients that sent the same body to `plan` and `apply` in 2.4.0 must add the `planHash` from the `plan` response. Commits are also ordered per source (the `repository`; without it one default source for data products and each `sourceName` for HTTP APIs), in `plan` and in `apply`: a commit that was applied before and has since been superseded (A → B → A) is rejected with `STALE_COMMIT`, as is a `commitTimestamp` older than the last applied commit or a `parentCommits` list that does not contain it. Re-sending the current head commit is accepted. Clients that derive the commit id from the content get `STALE_COMMIT` when they return to an earlier content and need an id that is new per change. The optional `expectedPreviousCommit` (empty string: no commit applied yet) is rejected with `EXPECTED_PREVIOUS_COMMIT_MISMATCH` when it does not match the last applied commit. See `docs/features/f-api-04-openapi-ingestion.md` §3.5 (#1497, #1525, #1637).
- `WebSql.TenantDataSourceAllowlist` is deny-by-default for unlisted tenants when non-empty; global fallback requires a `"*"` entry or `TenantDataSourceAllowlistMode=AllowGlobalForUnlisted` (#1516).
- Semantic-manifest imports are authorized through product authority: a `DbtAdmin`-only caller cannot set or change `product_owner` (`OWNER_NOT_AUTHORIZED` diagnostic) (#1521).
- **Breaking for operators:** API-registered HTTP data-source secrets are persisted AES-256-GCM-encrypted in the governance database (new table `datasource_secrets`, governance schema step `0060`) and shared across replicas. The new required operator secret `datasource-secret-kek` (at least 32 bytes, e.g. env `DATASOURCE_SECRET_KEK`) encrypts them; without it, data-source secret operations fail closed. Git-sync secrets (`datasource:{domain}:_gitsync:{source}:{key}`) are read only from operator-mounted files under `/run/secrets/autheris-datasource/{domain}/{source}/{key}`; see `docs/operations-runbook.md` §10.1 (#1574).
- Docker Compose quick start: the dev override starts a local PostgreSQL, the gateway keeps its SQL endpoint files on the data volume (read-only root filesystem), and the base file no longer sets a rejected SQLite governance connection string; all shipped compose files are ratcheted in CI (#1575).

### Deprecated
- WebSQL `resultCache: "bypass"` string form, an alias for `{ "maxAgeSeconds": 0 }` (#1492).
- dbt sync query parameter `allowLegacyProtectionPrefixes`: accepted for compatibility but a no-op; a non-boolean value is still a `400` (#1468, #1542).

### Fixed
- dbt import: individual validation of key declarations with warnings, removal of cleared keys and vanished relations, `relationships` tests with role-playing and nested arguments, rejection of weaker required filter column groups, the column classification gate on `non_personal`, and documented intended behaviours pinned by tests (#1500, #1501, #1504, #1511, #1514, #1542).
- OpenAPI table paths resolve from `GET` 200 operations (#1507); the consent request approval no longer inserts `CONSENT_WRITE_RULES` twice (#1506).
- Semantic layer: time-grain `WHERE` rewrites, governance column retention for expression dimensions, a single-pass SQL qualifier, token-aware metric-view filter comparison, and join planner fixes (#1520); keyset pagination unique-index nullability and `CASE` selector capture (#1517).
- MCP `query_sql` executes `CALL` statements through the governed WebSQL procedure pipeline (#1471).
- Virtual filter pattern match timeouts raised to 1 s so CPU load cannot flip an authorization decision (#1481).
- Remaining Low review findings across WebSQL, persistence, governance, policy, MCP, catalog and Databricks `regexp_replace` validation (#1431, #1433, #1434, #1435, #1436, #1437, #1440, #1441).
- Code-review findings in MCP tools and prompt guardrails, dbt/events/lakehouse modules, Git sync scoping (empty-commit guard, `planHash` binding), and twelve integration test regressions (#1478, #1497, #1521, #1523).
- SQL Compiler Gate: G7 weights rebalanced and mutation-killing tests restore the score above the break (#1472, #1549).

### Security
- HitL step-up is enforced for restricted token scopes on every HTTP read path (WebSQL, federated SQL, REST Data API, exports, custom SQL endpoints), not only MCP, without an existence oracle (#1458).
- HitL step-up tickets bind the full request payload (filter parameters, query arguments, order, time buckets, limits, semantic `Where`/`TypedWhere`), are consumed atomically across nodes and all-or-nothing for multi-table requests, and sign the justification; four-eyes second approvals bind to the first plan (#1518, #1519, #1522, #1523).
- Explicit semantic object or metric `Deny` overrides a table-level `Allow` (#1522).
- Data product origins, `referencedTables` and origin facets are redacted when the caller cannot see the base object (#1533).
- Stale owner grants are reconciled table-scoped and revoked on every owner sync, including after a failed sync and rollback (#1519, #1535).
- Required audit is fail-closed for large and streaming responses; plugin bulkhead half-open circuit; Redis idempotency failures surface to callers; CDC delivery re-resolves the creator's roles live and drops events when identity is unavailable (#1516, #1521).
- Data-source secret records are bound to their canonical secret ref; a missing or wrong key, a database error or a tampered row fails closed with one generic error and writes nothing (#1574).
- dbt health endpoints enforce tenant isolation (#1510).
- Container base packages (openssl, util-linux) upgraded; benchmark lockfile CVE-2026-140009 and CVE-2026-114604 remediated; full container module signing isolated in the `module-release` environment (#1476, #1483, #1487).

## [2.4.0] - 2026-12-03

Full release: ships the `autheris-full` container image, the signed module archive (including the dbt, events, lakehouse, lineage, and OpenMetadata modules), and versioned `websql-reference.md` and `graphql-reference.md` query-language reference artifacts.

### Added
- Support for dbt 1.12 semantic manifests, metric views as an equivalent semantic layer backend, time grains, offsets, time-axis alignment, and cumulative windows (#1388, #1389, #1395, #1400, #1412).
- Orthogonal 4-class house protection synchronization from dbt data categories, explicit and orphaned `dbt_unique_id` rebinding, streaming gzip decompression with configurable `MaxManifestBytes`, configurable dbt relation limits, deterministic cutoff, and skipped relation reporting (#1383, #1403, #1405, #1406, #1409, #1410).
- Product sync visibility and governance domain support (#1407).
- Static cross-scope query validation (`check_query_scope`) without evaluating sensitive row values (#1335, #1430).
- Per-data-source Oracle `AllowTcp` opt-in outside Development (`DataSources:Connections:<name>:AllowTcp`, default `false` keeping TCPS required by default), emitting a startup warning while retaining key-vault secret, non-privileged account, local IPC/BEQ rejection, and TLS requirements for other providers (#1455).
- Wired MCP Human-in-the-Loop (HitL) step-up approval enforcement in `AiDataGuardrailService` (`Gateway:HitLStepUp:Enabled`) issuing `STEP_UP_REQUIRED` challenges and verifying bound approval tickets (#1440, #1448).

### Changed
- `FederationOptions.DefaultMaskUnknownSensitiveScalars` now defaults to `true` (fail-closed masking when catalog classifications cannot be loaded) (#1437, #1452).
- Authentication plugin role and group-SID enrichment now requires explicit allow-lists (`AllowedRoles`, `AllowedGroupSidPrefixes`) alongside deny-list defense in depth (#1437, #1452).
- `ProductLoadService` `Live` load mode coordinates concurrent readers through `SingleFlightAsync` with a 5-second minimum freshness window and lease-wait coordination instead of immediately rejecting concurrent readers (#1434, #1450).
- `TrinoQueryResultsWriter` now validates page tokens statelessly without node-local token state (#1432, #1449).

### Fixed
- WebSQL and Trino SQL engine correctness and parity: raised `SqlSecurityValidator` engine limit to 8,000 characters for virtual-filter predicates, reused existing cross-source quota admissions on Trino REST paths, aligned cross-source dry-run validation with execution transport/parameter rules, handled scalar JSON `null` endpoint parameters properly, made `SqlPlaceholderScanner` comment-aware, preserved quoted identifiers in `SqlParameterExtractor.NormalizeForAst`, flattened homogeneous OData `$filter` chains, mapped DuckDB OLAP column types explicitly, and aligned WebSQL `CALL` paging and metadata (#1398, #1416, #1422, #1433, #1438, #1439, #1443, #1447, #1451, #1453).
- Persistence and governance lifecycle: added `WITH (HOLDLOCK)` to remaining SQL Server `MERGE` upserts, restricted `TrustedDocumentStore` concurrency conflict mapping strictly to unique violations, made `SubmitBundleAsync` atomic with compensation, preserved distinct `quarantined` and `deprecated` dataset lifecycle states, wired route-level `Docs:MaxBundleBytes` request body limits on doc bundle uploads, preserved administrative endpoint takedowns across HTTP API Git sync, isolated per-subscription failures in CDC webhook fan-out, honored webhook egress allowlists at CDC subscription creation, and replaced backtracking regex LIKE matching in `SemanticPostProcessor` with a linear matcher (#1420, #1431, #1432, #1434, #1435, #1436, #1437, #1442, #1445, #1446, #1449, #1450, #1452, #1454).

### Security
- Enforced tenant isolation across classification proposals and endpoints, server-side protection snapshot loading with step-up 2FA and four-eyes downgrade protection, and validated AI classification merges with deterministic floors and zero-touch exclusion (#1432, #1436, #1449, #1454).
- Prevented DML self-references from overwriting write decisions and evaluated access decisions prior to reporting unsupported source types or dialects (#1433, #1453).
- Enforced protection mask categories for `RowDependent` per-cell columns, delegated OLAP authorization to the DI `IAccessDecisionPoint`, added memoized spread budgets against diamond fragment expansion in GraphQL query cost analysis, and upgraded `TrinoSqlEngine` masked-output tracking to positional vectors covering wildcards with alias lists, unaliased expressions, set operations, `LATERAL`/FROM-less subqueries, `NATURAL JOIN`, and SQL Server `varchar` ASCII representability (#1413, #1414, #1415, #1417, #1418, #1419, #1421, #1424, #1425, #1426, #1427, #1429, #1435, #1438, #1439, #1443, #1446, #1447, #1451).
- Hardened gateway middleware and background services: ordered per-SID rate limiting before authorization with 403 audit aggregation, classified persistent connections strictly by endpoint metadata and verified upgrade features, added pre-flush response buffering for required-audit routes, hardened `SecretScrubber`, added thread-pool offload and concurrency bulkheads for plugins, added cross-tenant webhook guards in OpenMetadata sync, enforced CDC creator liveness and live group re-resolution, restricted Iceberg REST `LoadTable` metadata exposure, scoped `QueryAnalysisService` lookups to the caller tenant, blocked internal decisions on externally routed consent requests, and applied owner-grant masking protections (#1420, #1436, #1437, #1440, #1441, #1442, #1444, #1448, #1452, #1454).

## [2.3.0] - 2026-12-02

Full release: ships the `autheris-full` container image, the signed module archive (including the dbt module), and versioned `websql-reference.md` and `graphql-reference.md` query-language reference artifacts.

### Added
- Unified WebSQL query surface for the dbt semantic layer (`POST /api/v1/sql`): cross-model entity joins (`primary`/`unique`/`foreign`), grain-accurate `simple`, `ratio`, `derived`, and `cumulative` evaluation, multi-backend execution (`SqlEngineSemanticBackend` + Databricks `MEASURE()` pushdown via `DatabricksMetricViewSemanticBackend`), ad-hoc calculations and window post-processing marked `certified: false`, full WebSQL parity (bound parameters, optional filters, `view`, result cache, paging, aggregate-only grants, minimum group size), and dbt `materialized: metric_view` recognition (#1367, #1381).
- Automatic, auditable owner grant records (`OD-34`, `GrantKind.Owner`) for governance domain/table owners and data product owners (views and stored procedures), granting immediate clear access to owned data including classified/masked columns while remaining revocable through standard grant governance (#1328, #1366, #1380).
- Git-synced stored procedure declarations in the Governance DB (PostgreSQL and SQL Server migration `0055_procedure_definitions`): `POST /api/v1/products/sync/plan` and `…/apply` validate, persist, activate, and deactivate `*.proc.yaml` contracts across restarts and replicas without requiring a local procedure directory copy (#1364, #1379).
- Procedure data products in the catalog: projected with `ObjectKind = Procedure`, declared parameters and outputs, domain visibility, access requests routed to the product owner (`OD-44`), and MCP `list_datasets` / `describe_dataset` signatures (#1365, #1378).
- Governed stored procedures exposed via WebSQL (`CALL <procedure>(@p1, ...)`) and typed GraphQL query fields for active read-only procedures, delegating 1:1 to `IProcedureExecutionService` with full `ADR-018` enforcement (#1375, #1377).
- Declarative HTTP/REST API Git sync (`*.api.yaml` + OpenAPI specs) through `POST /api/v1/products/sync/plan` and `…/apply` into the Governance DB (`TABLES.http_endpoint_json`), enforcing `secretRef`-only credentials, egress/OAuth2 URL policies, soft-deactivation, and WORM audit (#1374, #1376).
- OAuth2 `client_credentials` token acquisition, bounded in-memory token cache, single-flight refresh, failure backoff, `401` retry, SSRF/egress policy (`EgressIntegrations.OAuth2TokenEndpoints`), and two-step connectivity testing for declarative HTTP/REST data sources (#1357, #1358).
- WebSQL on SQL Server: compile `LATERAL` joins to `CROSS APPLY` / `OUTER APPLY` with `TOP (n)` (#1334, #1345).
- WebSQL structured `view`: `caseInsensitive: true` text filters (`contains`, `startsWith`, `endsWith`) across all 5 SQL dialects and random-access `page.offset` for data grids (#1337, #1360).
- WebSQL keyset paging: accept non-nullable unique indexes as keyset tie-breakers and leading deterministic `CASE @sort` expressions in `ORDER BY` (#1338, #1362).
- MCP improvements: effective-tool-set-driven tool descriptions, server instructions, and query guide (#1347, #1356); agent query guide served as SEP-2640 skills extension (#1330, #1354); versioned `websql-reference.md` and `graphql-reference.md` release artifacts (#1348, #1353).
- dbt source metadata ingestion (PostgreSQL and SQL Server migration `0054_table_source_metadata`): import and surface `source_description` and `source_meta` (#1349, #1355).
- Consent API: pull-only observer external systems without a webhook URL (#1343, #1351).

### Fixed
- dbt sync: replaced full `JsonDocument` DOM parsing with a streaming `Utf8JsonReader` over a 64 KB pooled SOH buffer, reported HTTP `503 INSUFFICIENT_MEMORY` on OOM instead of `"Manifest parse failure."`, guarded dry-run test-map mutation, and reclaimed LOH memory after large syncs (#1359, #1361).
- WebSQL paging: bound `TokenBoundParameters` on keyset continuation tokens and pinned exact `MaxOffset` boundary behavior (#1339, #1363).
- Agent query guide SQL section updated for v2.2.0 value forms, error codes/members, comment rules, and `OFFSET` before `LIMIT` syntax (#1336, #1344).
- Auth and consent hardening: consent-only scope enforcement, owner view access, app-only client scoping, and `ConsentReviewer` role support (#1340, #1341, #1342, #1346, #1350).

## [2.2.0] - 2026-11-30

Full release: ships the `autheris-full` container image and the signed module archive (including the dbt module).

### Added
- Unity Catalog provisioning for Databricks data sources (PostgreSQL and SQL Server migration `0052_uc_provisioning`): desired-state planner, fenced ledger, per-consent provisioning feedback and consent events, drift detection and repair, and SCIM grantee resolution (#1122, #1233, #1237, #1242, #1245, #1247, #1253, #1267, #1272).
- Unity Catalog provisioning accepts `Provisioning:DriftMode = Revert` (opt-in per Databricks data source, requires `Mode = Enforce`): foreign privileges on managed tables are removed after a fenced `REVERTING` audit entry and audited as `REVERTED` only after a confirming read (`REVERT_FAILED` with backoff and one `REVERT_OVERDUE` otherwise; `REVERT_UNKNOWN` when the cycle is cancelled after the update). Schemas are only reported. Foreign principals appear in the audit only as opaque per-process ids (#1244).
- Persistent UC drift-revert intents (PostgreSQL and SQL Server migration `0053_uc_drift_revert_intents`): open `REVERTING` intents left by a process exit or failed outcome write are completed with their observed outcome (`REVERTED`, `REVERT_UNKNOWN` with `NOT_REMOVED`, or `SECURABLE_GONE`) on the next drift check without storing principal names in audit logs (#1321).
- UC provisioning claims its per-source fencing token via a fenced no-op write at the start of every source cycle so a new lease holder immediately blocks stale holders even on no-op cycles (#1322).
- Governed DuckDB result materialization for WebSQL interactive follow-up queries: `POST /api/v1/sql/materializations`, `GET /api/v1/sql/materializations/{handle}`, `FROM materialized."<handle>"`, `410 MATERIALIZATION_EXPIRED`, and `Cache-Control: no-store` (#1172).
- WebSQL structured `view` over fixed stored statements: optional filter, sort, total count, `view.groupBy` and `view.aggregates`, keyset continuation with automatic PK tie-breaker, per-scope view disable, and leading non-key `ORDER BY` with NULL-safe keyset seek (#1203, #1238, #1269, #1293, #1294, #1295).
- WebSQL optional filter reduction, typed timestamp parameters, and opt-in dataset facts for WebSQL, `query_sql`, and GraphQL (#1194, #1202, #1268, #1289).
- Flat `<table>_groups` GraphQL aggregation selection (one row per group) and `Analytics:Aggregation:DefaultTimeZone` (default `UTC`, validated at startup) for time buckets (#1182, #1190).
- Consent API: `GET /api/v1/consent/grants?includeGroups=true` and `GET /api/v1/consent/grants/{id}` allow a person to list and read grants of their own authenticated group SIDs (#1325).
- `describe_my_access` without a target, `GET /api/v1/me/limits` and a "Your limits" section of the MCP query guide return the effective query limits of the calling token (concurrency, rows, offset, list values, timeouts, GraphQL bounds), each with its source (installation, tier or scope). Only the caller's own values are exposed (#1274).
- MCP improvements: `query_sql` parameter support, `describe_dataset` relations and aggregate/connection/variable type names, token-budget whole-row shortening, unified error envelopes with specific codes, and query guide served whenever any query tool is enabled (#1186, #1191, #1192, #1209, #1210, #1211).
- Query analysis compile parity checks for SQL endpoint definitions and simulated targets, plus execution verdict reporting for ad-hoc SQL (#1204, #1240, #1270).
- Authentication controls: allow named `AppOnlyClientIds` as read-only when `AppOnlyTokens=Deny`, restrict delegated `AccessReviewScopes` tokens to the consent API, and restrict configured token scopes to table root fields (#1198, #1280, #1281).

### Changed
- MCP `query_sql` takes `sql`, `dataSource`, `parameters`, `page.size` and `next` and returns the `POST /api/v1/sql` body; `query_graphql` returns the `POST /graphql` body and errors without the MCP row cap; `_meta.pageSizeCapped` (#1208).
- WebSQL rejects explicitly projected or grouped `ColumnAccessLevel.Deny` columns with `403 SQL_POLICY_DENIED` (while `SELECT *` and aliases remain allowed) and routes whole-row guard rejections through the unknown-vs-denied path (#1278).

### Fixed
- WebSQL error diagnostics name rejected functions, constructs, comments, and unknown columns; zone-less timestamps serialize without a `Z` suffix; metric views apply aggregation minimum group size and negated-filter rules (#1200, #1205, #1223).
- GraphQL fixes: connection `totalCount` returns the governed total; stop multiplying synthetic connection wrappers by `defaultListMultiplier`; reject `and: null` like `or: null`; precise validation errors for fully visible tables while shielding variable coercion errors; sibling root fields share table read slots (#1189, #1199, #1221, #1258, #1288).
- Interactive data owners can pass `ConsentDecide` without `GovernanceAdmin`; consent API rate limits apply per person rather than per client (#1279, #1283).
- Webhook delivery and registration honor the egress allow-list for private addresses (#1282).
- `search_catalog` `join_relations` are populated from stored table relations (#1185).

### Security
- `GET /api/v1/consent/events` answers only registered external systems; every person gets `404` instead of the tenant's whole event feed (#1284).
- AI output guardrails applied for GraphQL and WebSQL with agent tokens, and Trino, named SQL query, and Arrow read paths guarded for agent tokens (#1228, #1264).
- Refuse optional client filters in `UPDATE` and `DELETE` statements (#1239).
- Metric query errors no longer reveal whether a metric exists; MCP semantic resources withhold catalog text of masked columns (#1224, #1234).

## [2.1.2] - 2026-11-27

Full release: ships the `autheris-full` container image and the signed module archive (including the dbt module).

### Added
- Opt-in governed WebSQL result cache: node-local, in-memory, for complete successful reads; every hit still runs authentication, the governed rewrite, admission, rate limits and a fail-closed audit, and only skips execution at the source. Paged requests are sliced from one cached full result. Enabled globally with `Gateway:WebSql:ResultCacheMaxMegabytes` and per data source with `ResultCacheTtlSeconds` (optionally `ResultCacheTables`); invalidated on governance, table and catalog epoch changes; delegated and on-behalf-of sources are not eligible (#1163).
- Consent events: observer external systems receive all consent events and can read requests (#1161); `request.decided` and `request.updated` for decisions, first approvals and withdrawals (#1165); `grant.revoked` for deprovisioning and external-system revocations (#1170); `grant.renewed` on renewal (with `previousGrantId`) and `grant.revoked` for profile-assignment revocations (#1173).

### Fixed
- GraphQL aggregations report `truncated: true` when the governed SQL result was cut, and refuse to aggregate a truncated result without group counts (#1164).
- A duplicate of the caller's own pending consent request is answered with `409 DUPLICATE_PENDING_REQUEST` and the open request's id instead of a generic `400` (#1168).
- Consent request index `ux_consents_request` is replaced by indexes keyed on request, profile item and renewal generation (migration `0051`, PostgreSQL and SQL Server), so grant renewals and multi-target profile assignments no longer collide; `renewal_count` is now persisted (#1187).
- MCP `_meta.isMasked` reports column masks applied by the governed executors for every data tool, not only the guardrail's own scrub (#1181).
- `simulate_query` resolves the tables of a query in the gateway's GraphQL schema from its AST, like `query_graphql` (same access decision per table, fail-closed when a table cannot be resolved), and returns the estimate instead of always denying (#1180).
- WebSQL page tokens are verified against the data source the request resolves to, so continuation works for requests without `dataSource` (including the MCP `query_sql` cursor) (#1207).
- GraphQL `extensions.autheris.indexHints` render column objects instead of a C# type name (#1184).
- Pre-flight simulator block reason in English; stale `table(domain:, name:)` references removed from the docs (#1197).

### Changed
- The `table(domain:, schema:, name:)` form of `simulate_query` is no longer accepted; it is not part of the gateway schema and is now denied as an unresolvable query (#1180).

### Security
- Classification fails closed on regex match timeouts: a timed-out PII pattern counts as a match and the column is flagged for steward review; timeout raised to 1 s, `RegexOptions.NonBacktracking` where possible, and the pattern cache is case-sensitive (#1177).
- Catalog hydration fails closed on unknown persisted object kinds, and the governed SQL catalog, the GraphQL schema and the REST table-query path refuse `Procedure` entries (#1183, #1196).

## [2.1.1] - 2026-11-26

Patch release on top of 2.1.0. Ships the `autheris-full` container image and the signed module archive (including the dbt module) with this version.

### Fixed
- Windows builds no longer skip every governance migration step after the frozen baseline. Embedded step resources are matched independently of the platform path separator, and SQL Server batches are joined with `\n` so the executed text matches the LF-normalised, checksummed step text on every platform (#1166, #1167).

## [2.1.0] - 2026-11-26

### Added
- Explicit table-level write policies (`TableWritePolicy`, PostgreSQL and SQL Server migration `0049_table_write_policies`, `TableWritePolicyStore`, `TableWritePolicyService`, admin endpoints, and `TARGET_NOT_WRITABLE` enforcement in `WriteGrantEvaluator`, `AccessDecisionPoint`, and `PermissionRequestEngine`) (#1154, #1157).
- Bounded single-table DML (`INSERT`, `UPDATE`, `DELETE`) on Databricks reusing existing `SELECT` row-level security predicates via `PreExecutionRowCheck` (SQL 3VL check prior to database execution), `BoundedPkPredicateValidator`, `DmlWritePermit`, `GovernedSqlCompiler`, and `DatabricksCheckedDmlExecutor` (#1155, #1157).
- Typed GraphQL row-write API (`insertDatasetRow`, `upsertDatasetRow`, `updateDatasetRowByPk`, `deleteDatasetRowByPk`, `setTableWritePolicy`) backed by `BoundedRowWriteService` and catalog-quoted parameterized `BoundedWriteSqlBuilder` (`MERGE` on Databricks/SQL Server, `INSERT ... ON CONFLICT DO UPDATE` on PostgreSQL) (#1156, #1157).
- Externally sourced deputy relations as eligible deciders in governance approval workflows (#1126, #1131) and four-eyes approval for grants on secret data (#1130).

### Changed
- Removed legacy multi-step approval API (#1132, #1143) and raised the PR net-LOC ceiling to 4000 lines (#1157).
- Improved startup, catalog, and GraphQL performance: reused catalog snapshot at startup, skipped disabled federation interceptor, avoided blocking host start on GraphQL schema build, registered transport ingress field middleware as a delegate, and completed PDP/access-view cache consolidations (#1063, #1089, #1117, #1129, #1135, #1136).

### Fixed
- Enforced classification masks on baseline and explain paths and allowed open-domain `describe_dataset` with `accessStatus: "REQUEST_ACCESS"` while keeping `get_table_schema` grant-gated (#1144, #1150, #1151).
- Accepted datasets on domain table assignment, exposed domain tables and containers, resolved domain owners in the caller tenant (#1153), fixed PostgreSQL consent error handling, exposed unmask grants, and refused duplicate unmask requests (#1152).
- Streamed string cells in `DatabricksDataReader.GetChars` (#1142), kept `SET TRANSACTION READ ONLY` as the sole transaction-control statement on Oracle governed reads (#1141), stabilized flat/child-derived GraphQL relation field names (#1127), self-healed legacy SQL `source_type` on startup and dbt re-ingestion (#1128, #1134), and preserved keys over masked columns with restricted-scope explanations and dedicated time-bucket limit error codes (#1125).
- Used injected `TimeProvider` for consent validity in `ConsentResolutionService` (#1118) and expanded discovery/hidden-object surface parity and served GraphQL schema pinning test coverage (#1123, #1124, #1133, #1137).

### Security
- Enforced group SIDs, pattern ownership, write masking, fresh renewal IDs, and batch SQL filters across policy and grant evaluation (#1098, #1113).

## [2.0.0] - 2026-11-25

### BREAKING
- Governance & authorization v2 model (#1009, #1024, #1026, #1030, #1031, #1033, #1039, #1041, #1051, #1057, #1060, #1067, #1075, #1085, #1086, #1104): replaced legacy per-table data-owner assignments, legacy consent pipelines, four-eyes second-approver rules, classification clear grants, and recertification workflows (migrations `0036`–`0046`) with governance domains, protection classes (`ProtectionSnapshotProvider`), container ownership and tenant-scoped container visibility, single-approval rules for attributes/virtual filters/profiles, category masking with time-bounded unmask grants, unified `PermissionRequestEngine` decision inbox, IT self-grants, staged expiry reminders, and declarative IT manifest proposals.
- Separate database migration credentials and `INSERT`-only runtime audit role enforcement (#1029), and retirement of the catalog-mode procedure validator in ADR-018 (#1071, #1073).

### Added
- Databricks support in the single-statement GraphQL nested-relation tree compiler (`TreeSqlCompiler`, `TreeSecuredSourceBuilder`, `GovernedTreeQueryService`) with Catalyst-compatible JSON/struct projection, `SetBased` CTE keysets, binary tenant isolation, and Spark 4.0 integration coverage (#1110, #1114).
- Governed cursor pagination on MCP `query_sql` (#1064), per-scope query concurrency, duration, and row limits (#1065), and token-scope to resource-group tier mapping (#1054, #1062).
- SCIM deprovisioning revocation sweeps, cache synchronization, and group-exit TTL bounds (#1033, #1067, #1095, #1108).

### Changed
- Shared catalog visibility evaluation, cached tenant consents, batched discovery artifacts, whole-catalog read ratchets, and consolidated `GovernanceWriteInvalidator` across governance stores (#1063, #1076, #1077).
- Batched protection lookups and cached tenant access policy settings (#1049, #1056, #1061), plus .NET, container, Compose, NuGet, GitHub Actions, and Swagger UI dependency updates (#1078–#1084).

### Fixed
- Resolved `Table.SourceType` from the configured connection provider dialect (`Databricks`, `Oracle`, `PostgreSql`, `SqlServer`, including `WebSql:DataSourceMappings` and self-healing on re-PUT) in `PutDatasetDefinitionHandler` instead of storing the raw connection name, and propagated `TimeProvider` deterministically into `ConsentResolutionService` (#1115, #1116).
- Classified `SetOperationDegreeMismatchException` as a typed rejection in the SQL compiler gate (#1032, #1058) and synced `Sim.ApiHost` lockfile and SQLite `OFFSET 0` fence handling (#1034, #1059).

### Security
- Enforced realm-bound user, service-principal, and group identifiers, isolated tenant role caches, rejected Active Directory SIDs in non-workforce realms, and hardened Entra group overage and degraded resolution fail-closed checks (#1027, #1028, #1091, #1101).
- Unified MCP/GraphQL caller principal resolution and verified TOTP replay invariants (#1025), preserved app-only MCP client claims, and enforced tenant-bound `GovernanceAdmin` roles (#1093, #1103).
- Unified tenant catalog boundaries, container visibility across discovery/external catalog surfaces and import samples, realm group validation, and grant revoke authority (#1066, #1072, #1074, #1092, #1096, #1102, #1112).
- Hardened consent cache invalidation, runtime async-job policy fingerprint verification, governance write atomicity, virtual filter sync/ownership, app-only self-widening guards, scope quotas, and `DENY` masking-rule ranking (#1046, #1094, #1097, #1100, #1111).

## [1.10.7] - 2026-11-24

### Fixed
- `describe_dataset` without `brief` (including `include` narrowing on densely related sources) no longer performs a blind transitive graph walk up to 500 datasets when loading golden query examples or repeated per-relation target metadata queries. When a dataset has zero candidate golden queries, example loading returns immediately without touching relation targets; otherwise `GoldenQueryCallerView` walks only the relation fields referenced in candidate GraphQL queries while preserving fail-closed visibility and hidden-column verification. `McpDescribeNarrowing` section (`include`) and `relations` filters now run before computing skipped sections, relation target visibility and visible columns are resolved in single-evaluation snapshot batches (`ICatalogVisibilityService.FindVisibleManyAsync` with `ICatalogSnapshotProvider`), and example/describe resolution durations are logged numerically (#1068).
- `CatalogGraphQlMap` no longer rebuilds its `CatalogSchemaModel` every 30 seconds inside request threads via multi-page metadata/relation scans. It reuses the live `CatalogGraphQlTypeModule` model when available, builds from the in-memory `CatalogSnapshotProvider` when rebuilding, keeps the cached model while the catalog version is unchanged, serves warm requests lock-free with O(1) dictionary lookups and memoized table mappings, coalesces concurrent cold starts via single-flight with per-caller wait cancellation isolation, and refreshes asynchronously in the background on `catalog:changed` events and the 10-minute backstop without blocking active callers (#1069).

## [1.10.6] - 2026-11-23

### Fixed
- Catalog discovery with an access filter no longer costs time in proportion to the caller's grants after the first request. The caller's access view (which tables are granted) is cached across requests per tenant, user, channel and claim set, and keyed on the policy invalidation log, the catalog version and the virtual-filter generation. A revoke, a new grant, a deny, a classification or a catalog change on this replica takes effect before the next request; only the invalidated tables are decided again. With Redis, a cluster-wide invalidation count detects an announcement this replica missed, and the view is rebuilt. The view selects only which objects are in the filtered set (list, facets, search); every listed object and every data request is still decided per request, and a listed object whose own decision contradicts the view drops it. Views are bounded in memory (`Gateway:Catalog:Discovery:AccessViewCache`, default 64 MB, 300 s) and end at the earliest consent expiry or scheduled deny. They are not used while the invalidation signal is degraded, group resolution is degraded, or authorization plugin hooks are active (#1044).
- The access filter decides only whether a table is allowed. The column classification stage is skipped unless it can turn the allow into a deny. The caller's consents are read once per filter run instead of once per block of 500 tables. The Discover, Insert, Update and Delete decisions of a catalog page share one consent read, and the page's artifacts and column classifications are read in one statement each (#1047).
- `GET /api/v1/catalog/objects/{id}` resolves the object from the catalog snapshot instead of reading the whole catalog, and checks hidden-object ownership for that object only. An unknown id is answered at once. The row-scope descriptions of granted objects read the consents of the listed objects only (#1050).
- Measured on PostgreSQL with 10,000 granted tables (22 columns each), warm requests:
  - facets with `accessStatus=granted`: 5.5 s → 0.06–0.1 s;
  - 50-item list: 7 s → 0.25–0.3 s;
  - search: 7.2 s → 0.2 s;
  - a single object: 0.16–0.2 s; an unknown id: 0.02 s.
  The statement count per request no longer depends on the number of granted tables (8 for facets, 36 for a 50-item page).

### Security
- Every change to a pattern consent (including those of profile assignments) re-evaluates cached access decisions consistently.

## [1.10.5] - 2026-11-23

### Fixed
- The dbt governance import no longer rejects an unchanged governance file as a masking relaxation after an upgrade from 1.8.x: a rule that persists to the same column mask override as the stored one (same mask function, parameters and key; `REDACT` and `TYPE_SAFE_REDACT` with the same constant count as equal) is not a weakening, and `HMAC`/`HMAC_SHA256`/`HASH` count as one rule type. Genuine weakenings are still rejected; upgraded deployments recover on the next import without a data migration (#1042).
- `GET /api/v1/catalog/objects?accessStatus=granted` and `/objects/facets?accessStatus=granted` no longer issue governance statements per granted table and column. A batch of access decisions (`IAccessDecisionPoint.DecideManyAsync`) now reads the caller's consents, the tenant's pattern consents, and the column classifications and mask overrides once per block of 500 objects in set-based statements. Each decision re-applies the per-table consent validity rules at its own time, a prefetch older than 5 s is not used, and decisions built from it are not written to the consent decision cache. Classification and mask override reads in the classification resolver, the indexing hidden-text resolver (search index build) and the discovery page are per table instead of per column; the table sensitivity lookup reads the structural metadata without the dataset overlay and its tenant classifications in one statement, and stops when the request is cancelled (#1043).

## [1.10.4] - 2026-11-22

### Fixed
- Optimizer evaluation fences (`OFFSET 0`, `ORDER BY (SELECT NULL) OFFSET 0 ROWS`, `ROWNUM >= 1`) for PostgreSQL, SQL Server, and Oracle subqueries under row or tenant predicates (keeping DuckDB, Databricks, and ANSI SQL unfenced), together with actionable `ROW_POLICY_EXPRESSION_NOT_ALLOWED` errors and safe `TRY_CAST`/`NULLIF` hints (#1038).
- Non-raising widened SQL generation (`TRY_CAST`/`CAST` to `decimal`/`double` and `BigInteger` bucket conversion) and typed `ROW_POLICY_EXPRESSION_NOT_ALLOWED` error mapping for typed GraphQL `SUM`/`AVG` aggregates under row predicates (#1035).
- Suppressed per-table `TENANT_UNRESOLVED` dbt sync warnings when `meta.golden_queries` is not declared (#1036).

### Security
- Consistent `UNKNOWN_COLUMN` diagnostics and omitted-column handling for denied columns in `POST /api/v1/governance/queries/analyze` (#1037).

## [1.10.3] - 2026-11-22

### Added
- `EnglishOnlySourceRatchetTests` enforcing English-only code, comments, workflows, and deployment configurations across source, modules, `.github/`, and `deploy/` (#999, #1014).
- Testcontainers real-Redis integration coverage for Redis rate-limiting and cluster lease Lua scripts (#1000, #1001).

### Changed
- Excluded transitive host native runtime assets (`runtime;native`) from module project references so signed modules reuse the host's native libraries (`libduckdb`, `libonnxruntime`) instead of bundling multi-platform copies (#989).
- Retired completed `docs/plans/` documents and moved planning/coordination to GitHub Issues (#990).
- Replaced hardcoded route-prefix checks in edge and middleware routing with endpoint metadata (`GatewayEndpointMetadata`) and replaced broad prefix stripping with an explicit internal deny-list (`InternalHeadersToStrip`) (#1016).
- Hardened CI, deployment, and repository hygiene: bound `release.yml` nightly verification gates to the exact tagged commit SHA, updated Compose image digests and Azurite healthcheck failure behavior, removed `deploy/*` from documentation-only CI skips in `.github/scripts/ci-changes.py`, and translated remaining non-English source comments and deployment text (#999, #1014).
- Architectural security consolidations (#1000):
  - Unified GraphQL caller-principal resolution across resolvers and interceptors via `GraphQlCallerPrincipal` (#1004).
  - Unified consent workflow routing and submission controls across consent endpoints, profile assignments, and bundled consent requests via `ConsentSubmissionPipeline` (#1005).
  - Unified separation-of-duties evaluation (`SeparationOfDutiesService`) and hardened four-eyes approval and TOTP verification controls (#1006).
  - Consolidated SQL identifier validation and quoting into `SqlIdentifierGuard` (#1018, #1022) and unified row-filter representation around `DecisionRowFilter` (#1022).
  - Enforced required constructor dependencies on `ODataHandler` and `StreamRlsPolicyEnforcer` (#1020).
  - Standardized endpoint authorization on declarative named `GatewayPolicies` and typed `ConnectorSecurityAttestation` (#1021).

### Removed
- Unwired legacy security types and obsolete protocol/cache members (`PolicyShapeAnalyzer`, `SubgraphSecurityValidator`, `DynamicTableType`, `IMcpProtocolHandler`, and `IConsentCacheService.EvictTableDecisionsAsync`) (#998, #1019).
- Unbuilt drifted `Dockerfile.production` and `Dockerfile.staging` files (#999, #1014).

### Fixed
- Packaged and signed all 5 release modules (`lakehouse`, `dbt`, `openmetadata`, `events`, `lineage`) into the `autheris-full` container image and trimmed non-Linux module runtimes in release archives (#989).
- Regenerated `Autheris.Tests.Simulation` NuGet lockfile for `Simulation nightly` (#988, #991).
- Cross-source federation: hardened subtree compilation, per-subtree parameter isolation, pushdown identifier quoting, and dialect function policy enforcement (#993, #1008).
- Webhooks: preserved inbound product-sync webhook headers (`X-Autheris-Timestamp`, `X-Autheris-Delivery`, `X-Autheris-Signature-256`) at the edge header-stripping middleware and ensured webhook audit attribution (#994, #1002, #1016).
- Concurrency and resource limits: added atomic WebSQL statement session slot reservation, `McpPathResolver`-based MCP/GraphQL workload-tier and audit-channel routing, async SQL analysis (`McpDataTargetResolver`) and async parse budgets (`FastSqlEngine`), bounded GraphQL paging and batch previews, linear-time PII regex evaluation, and request body, DuckDB pool, and query cost limits (#995, #1011, #1012, #1016).
- Lakehouse and connectors: fixed S3 SigV4 RFC 3986 URI and query encoding, hardened Iceberg metadata discovery via `version-hint.text` and storage listing with fail-closed loading, refused unsigned Azure Blob requests by default, routed `OpenLineageApiKey` through `SecretReferenceResolver` with fail-closed resolution outside Development and URI/path log sanitization, and hardened relative and root-relative `@odata.nextLink` resolution with HTTP(S)-only scheme checks and post-resolution host matching (#996, #1010).
- Query and runtime correctness: fixed coalesced table-cache single-flight and fallback handling (`TableCacheManager`), federated result masking for read-only dictionaries (`SubgraphResultMasker`), event bus unsubscription under lock (`InMemoryGatewayEventBus`), and catalog discovery, grant-validity, Databricks token cache, and CDC/OData query correctness defects (#997, #1013, #1015).
- Redis rate limiting: fixed Redis Lua script key and value parameter passing and decimal fence-token preservation (#1000, #1001).

### Security
- Hardened persistent DuckDB table cache metadata with HMAC verification and per-table DEK derivation, made MCP session `Touch` atomic without resurrecting expired sessions, switched MCP table fast-path dispatch from tool names to explicit `TargetTable`, gated Fusion subgraph client registration on `Federation.Enabled`, and tightened latent fail-closed guards across policy, analysis, and endpoint paths (#998, #1017, #1019).
- Enforced canonical `ClusterAdmin` evaluation and tightened MCP golden examples and discovery sample visibility (#1000, #1003).
- Enforced realm `UserKeyClaim` identity binding (`RealmUserKeyResolver`), tenant request scoping, and role-resolver cache isolation and prefix-aware key bounds (`RoleResolverCache`) (#1000, #1007).

## [1.10.2] - 2026-11-21

### Added
- In-process local ONNX multilingual catalog embeddings (`#628`, `#986`) for cross-language and semantic catalog search without external embedding APIs.
- Unified catalog search (`#978`, `#984`): `/api/v1/catalog/objects`, facets, and MCP `list_datasets` share `DiscoveryService` + `CatalogSearchEngine` with per-caller visible-text verification and unindexed-candidate fallback.
- Explicit `sqlName` field on MCP datasets and columns (`#710`, `#981`) and `graphQlField` lookup support across `describe_dataset`, `describe_my_access`, and `list_datasets` (`#678`, `#682`, `#964`).
- Per-policy `key_set_max_keys` on virtual filters (`WP-KS-1`, `#955`) and `SetDiscoveryAsync` / catalog batch upsert scale harness (`#672`, `#673`, `#960`).

### Changed
- Catalog scalability optimizations: incremental snapshot & BM25 delta updates (`#675`, `#676`, `#959`), dbt manifest resync unchanged-table skipping (`#674`, `#958`), snapshot & paged discovery reads (`#677`, `#681`, `#965`), and GraphQL catalog schema build optimization for 1k–50k tables (`#679`, `#979`).
- Configuration surface simplification (`WP-SIMPL-32 PR 1–4b`: `#954`, `#961`, `#966`, `#972`, `#982`, `#983`), removal of legacy consent row filter key-set model (`WP-KS-2`/`3`: `#963`, `#975`), and declared-indexes-only dbt verification (`#459`, `#976`).
- Documented installing signed `Autheris-modules-<version>.tar.gz` release archives into the core image (`#977`).

### Fixed
- `Autheris.ModuleSigner` mixed-case entry assembly and type resolution (`#977`, `#985`), enabling signed release module archive packaging (`Autheris-modules-<version>.tar.gz`).
- Security & hardening fixes: AD FS realm token read-only scopes (`#945`, `#952`), discovery artifacts restricted-scope withholding (`#707`, `#957`), retention startup validation & usage pseudonymization (`REQ-SEC-271`, `#956`), atomic catalog insert-if-absent & GraphQL LOWs (`SEC-282-5`, `#962`), query analysis target scope (`#492`, `#971`), DML hardening (`#505`, `#973`), integration test hardening (`#503`, `#974`), parameterized cache filters (`#491`, `#980`), simulation SQLite planner & error classification (`#950`, `#953`), and resource/rate-limiting fixes (`#479`, `#485`, `#571`, `#713`).

## [1.10.1] - 2026-11-20

### Added
- Databricks Metric Views governed read access (#916, #920): `DataObjectKind.MetricView`, governance migration step `0033_metric_view_kind_and_column_role`, dbt ingestion support, `MEASURE()` aggregate / `GROUP BY` / `WHERE` pushdown guards, and discovery / OData / GraphQL / MCP visibility.
- Functional right mapping four-eyes pending approval support (#922, #939): nullable `approved_by` / `approved_at` with governance migration step `0032_functional_right_mapping_pending_approval` and cross-engine contract tests.
- Access profile items governance migration step `0031_access_profile_items` (#937).
- Databricks typed query results and long-statement execution polling (#925, #938).
- Catalog object paging and `kind` facets (#894, #898, #934).
- Extracted runtime-loaded signed modules `Autheris.Modules.Events`, `Autheris.Modules.Lineage` (#941), `Autheris.Modules.Dbt`, and `Autheris.Modules.OpenMetadata` (#942).
- `WP-SIMPL-32 PR 0` configuration flag decision matrix and `OptionsAuditTests` (#947), `S34b_UncoveredDenyOnly` grant-model parity row (#946), and Issue `#443` latest-per-parent CTE parity/security/benchmark tests (#948).

### Changed
- Enforced final `WP-SIMPL-23` test, mock, sleep, naming, and ceiling ratchets (#940) and updated master-plan / audit documentation (#943, #949).
- Trino protocol metadata follow-ups (#887, #929) and security test inventory scanner literal/comment masking (#909, #930).

### Fixed
- SQL Server governance migration step batch error attribution and retry (#849, #926), product definer provenance (#891, #927), `GenericOidc` realm token read-only scopes (#889, #928), CDC reset watermark lock order (#915, #931), SQL Server procedure row-scope aggregate handling (#921, #932), OpenMetadata webhook replay fail-closed guard (#918, #933), virtual filter require-approval SQL filter handling (#923, #935), and Databricks OBO certificate and authority handling (#924, #936).

## [1.9.0] - 2026-11-19

### Added
- Trino protocol metadata: `system.jdbc.{catalogs,schemas,tables,table_types,columns}` list the caller's discoverable objects with access status from the decision point (denied and no-consent columns are omitted); `SHOW` and `information_schema` use the same visible set. `WHERE` supports `=`, `IS NULL`, `IN` and `LIKE ... ESCAPE` over the view columns (at most 8 conjuncts, pattern length 256) plus `ORDER BY`. Every other metadata shape (`OR`, joins, `UNION`, subqueries, `LIMIT`, aggregates, other `system.*` schemas) is rejected as not supported and never forwarded to a source.
- `callerState.rowScopeDescription` on `GET /api/v1/catalog/objects/{id}` and the list route: the owner-authored description of the caller's own applicable allow consent (the one `describe_my_access` shows; user or service principal before group, then earliest expiry), `null` unless `access` is `granted` (#858).
- Workload identity: a GenericOidc realm maps an exact OIDC subject (for example a Kubernetes service account) to gateway roles through `SubjectRoles` configuration, and takes its signing keys from a static JWKS file (`Jwks:File`, no outbound key fetch). `ClusterAdmin` needs `AllowPrivilegedSubjectRoles`, a fixed tenant and the role in `AllowedGatewayRoles`; every mapped authentication writes a required `WORKLOAD_ROLE_MAPPING_APPLIED` audit record. GenericOidc realms now validate issuer, audience, lifetime and signature per realm (#853).
- `GET /api/v1/catalog/objects` accepts a text query `q` over names, descriptions and the column names the caller may see (never values). It is applied before `totalCount` and `nextCursor`, combines with `accessStatus` and the other filters, and is verified per caller like the other catalog channels. The `nextCursor` is bound to `q` and `accessStatus` (another value gives 400); `q` is trimmed, at most 256 characters, and for user callers only (#857).
- Linked documents and applications appear on discovery objects (`documents`, `applications`, per-column `documents`; GraphQL and MCP `describe_dataset`, `documentCount` in `list_datasets`). A document is returned only when it is readable for the caller (official or same tenant), not hidden from discovery, and its target is discoverable. At most 10 documents per object and 5 per column, newest first.
- MCP tool `read_document` returns one whole document as sanitised Markdown with `trust`, the untrusted-content notice for tenant text and a 64 KiB window (`truncated`, `nextOffset`). `search_docs` accepts `dataset` and `column` filters and lists the discoverable `linkedTargets` of each hit.
- `search_catalog` hits and `find_relevant_tables` candidates carry `accessStatus`, the caller's own status as `list_datasets` reports it (`GRANTED`, `PENDING`, `EXPIRED`, `REQUEST_ACCESS`); the REST `/api/v1/catalog/search` hits carry it too. `find_relevant_tables` recommends an access request instead of the query tools for candidates the caller cannot read (#804).
- Optional `accessStatus` filter on `list_datasets`, `search_catalog`, `find_relevant_tables` and `GET /api/v1/catalog/objects` (`granted`, `requested`, `expired`, `none` there), applied before ranking, limit and paging, so `total`, `nextOffset`, `totalCount` and `nextCursor` count the filtered set. The filter evaluates only the caller's grant candidates: one consent read per request and one access decision per table the caller holds a grant on, kept for the whole request (also across the internal pages of the REST list), not one per catalog table. Empty and unknown values are rejected (#798, #804).
- `GET /api/v1/catalog/graphql-schema-status` (authenticated) reports whether the GraphQL schema this instance serves is behind the catalog: `200 {"status":"Current"}` or `503 {"status":"Updating"}` with `Retry-After: 1`. A client that writes the catalog and then queries (a seeding job, integration tests) polls it until 200. It compares the served schema with the catalog version in the store, so it is correct even before the change event arrives; the body carries no catalog names, counts or versions. `/health/ready` is unchanged and does not turn 503 during a schema rebuild (#802).
- A dbt model with `materialized: view` is registered with `kind` `view` on `GET /api/v1/catalog/objects`, `/objects/{id}`, `/catalog/search`, MCP and GraphQL (every other materialization stays `table`). dbt sources and entries without a model take `meta.autheris.object_kind` (`table` or `view`); any other value registers as `table` with a sync warning and never fails the sync. Governance step 0030 adds `TABLES.object_kind` (existing rows read `table` until the next sync). The kind is descriptive only and never changes an access decision (#896).

### Changed
- Governed SQL accepts only expressions that cannot raise a data-dependent error on statements that touch a table with a row policy or a tenant predicate, in queries and in UPDATE and DELETE. Other expressions are refused with a fixed message; statements without such a table are unchanged (#847). Client values that meet a typed column in such a statement are checked against the column family when they are bound, and a refused value gets the same fixed message. Breaking query shapes: arithmetic on columns, casts of columns, functions outside the allowlist, comparisons or CASE results made only of client parameters (for example `CASE WHEN c THEN @a ELSE @b END`), and text compared with numbers.
- Table reads decide through the access decision point itself: the policy decision adapter that built a new decision point per call is removed. Analytics reads (aggregation, semantic metrics) are decided with the `Analytics` transport and REST reads (table stream, data query, change detection, relations) with `Rest`; the decision cache and audit of the shared decision point now apply to them. The aggregation and semantic metric services require the decision point and deny when it is missing.
- CDC subscriptions fail closed without a transport gate and for the all-tables topic, Iceberg namespace and table listings hide sources whose transport is denied, and webhook events dropped by the transport gate are counted under their own reason (GHSA-92vp-663x-pp52).
- One rule for the metadata of a denied column on every catalog channel (#871). A column the caller cannot see is never named, described or counted: `GET /api/v1/catalog/datasets/{id}` no longer returns `maskingState: "Deny"` rows, and an object without access lists table-level metadata and no column. `GET /api/v1/catalog/objects` for a person no longer lists denied columns, never uses `accessState: "noaccess"` and omits the hidden-column appendix. Partition columns, keys, indexes and required filters name only visible columns on REST, GraphQL and MCP, and a denied column never matches a catalog search. The external catalog service-principal view now uses the same predicate as the API authorization layer: a token with a user subject never gets it.
- `describe_dataset(brief: true)` returns column signatures only (`name`, `type`, `access`, and `primaryKey: true` on key columns) plus `primaryKeyOrder`, `indexes` and `requiredFilterColumns(Groups)`. The brief answer no longer carries the per-column `description`, `displayName`, `sensitive`, `classifications`, `clearRequestable` and `graphQlType`, nor the top-level `domain`, `schema`, `table`, `longDescription`, `tags`, `dataOwner`, `dataOwnerDelegates` and the empty `examples`. `list_datasets(format: "compact")` lists each dataset as `id`, `displayName` (only when it differs from the table name), the first sentence of the description (at most 120 characters), `sensitivity`, `accessStatus` and `kind` (only when not `table`). Measured on the serialized tool result: a 287-column dataset 92,541 to 15,757 characters with `brief` (-83.0 %), a 100-dataset list 38,624 to 18,924 characters with `compact` (-51.0 %). The legacy describe path labels a column with an explicit Clear on a sensitive column as `access: "clear"` (the caller's effective level); for the administrator view a sensitive column stays `mask` and is no longer part of a reported key or index. List and search summaries no longer end the first sentence at abbreviations such as "z. B." or "Nr." and cut long text at a word boundary (#799).
- Core consumers of the dbt integration depend on core contracts only: the new `ISemanticMetricImport` (in `Autheris.Application.Catalog.Semantic`) is the import seam for semantic manifests, and `IDbtHealthCircuitBreaker` defaults to the core `NoDbtHealthData` (every table healthy, nothing recorded) until the dbt integration registers the recording implementation.
- `consents/apply` treats more differences as a change and replaces the stored consent (#806):
  - An active consent with write rules, row scopes or classification access (for example the write grant of an approved consent request) is now revoked and replaced by the declarative consent when a manifest policy for the same grantee and table is applied. The manifest never creates these, so such a consent no longer counts as `unchanged`.
  - An earlier `validUntil` is a change for group policies too (before: individual grants only). Group grants stored with a later expiry than the manifest's `validUntil` are therefore replaced once on the first apply after the upgrade. A later `validUntil` still never extends a grant.
  - A row filter `valueType` or filter group difference is a change (before: ignored).
- F-GOV-15 shows a group and a user manifest instead of a role grantee and describes the current apply rules (`validUntil` for every policy, no `validityDays`, no role grantees) and the four-eyes rule for individual grantees, including how to seed test and demo environments; F-GOV-22 explains `INDIVIDUAL_GRANT_REQUIRES_FOUR_EYES` on the manifest path; the simplification migration guide describes what the upgrade does to role consents (#800, #801).
- Documents hidden from discovery are no longer returned by `search_docs`, `list_doc_topics`, `list_applications` counts, `get_procedure`, `lookup_error_code` or the document search, list and read routes, except to their writer. A hidden or foreign document answers exactly like an unknown one.
- **Breaking:** a loopback `Gateway:CatalogSearch:OllamaEndpoint` (`localhost`, `127.0.0.0/8`, `::1`) is refused at startup validation, because the outbound egress policy never allowed it. Private Ollama hosts need `Gateway:Egress:TrustedInternalHosts` or `TrustedInternalNetworks` plus `CatalogEmbeddings` in `Gateway:Egress:TrustedIntegrations`.

### Removed
- The unwired audit archive export (WORM export service, `Gateway:Audit:Worm:*`, egress name `AuditWorm`) is removed. Any `Gateway:Audit:Worm` key now fails startup, with any value. Retention purge still writes signed purge checkpoints and anchors, and chain verification still passes across a purged range.
- Configuration key `Gateway:CatalogSearch:Enabled`. Catalog search validation and the index warm-up are always active; use `Gateway:CatalogSearch:WarmupOnStartup` to control the startup warm-up. The key fails startup with any value, including `false` or empty.
- **Breaking:** role grantees are removed from consents, access profile assignments and virtual filter profiles. `GranteeType` has no `Role` member (the persisted value 3 stays unassigned), `consents.role_id` and `consents.role_name` and the index `ix_consents_tenant_role` are dropped by governance schema step `0029_drop_role_grantee` (PostgreSQL and SQL Server), the REST consent grant DTO (and the OpenAPI document) no longer carries `roleName`, and the GraphQL `Consent.roleName` field is removed. The step aborts with the id of the first row and changes nothing while an active (unrevoked) role grantee exists in `CONSENTS`, in a virtual filter access profile or in an access profile assignment: revoke it, or recreate it as a group or user Deny, before the upgrade. Revoked role rows and their child rows are deleted by the step. Pending consent requests for a role grantee are set to the terminal `REJECTED` status (a request carries no grant). A stored consent row with an unsupported grantee type text fails its read instead of being mapped to another grantee. All nodes must run this build before the step applies. A role grantee is refused with a fixed 400 on every input path (bulk grants, virtual filter profiles, profile assignments, declarative manifests reject the whole document before any write); the dbt and OpenMetadata imports skip such an entry and report it in the run summary (dbt behaviour change: a virtual filter profile with an unknown or unsupported `grantee.type` is now skipped with a warning instead of defaulting to a user grantee); the authorization migration report no longer lists revoked role consents.
- Governance schema step `0027_drop_legacy_governance_columns` (PostgreSQL and SQL Server) drops `CONSENT_REQUESTS.itsm_ticket_id` with its unique index `ux_consent_requests_ticket` and `TABLE_CATALOG_SETTINGS.visibility`. The GraphQL consent request types no longer expose `itsmTicketId`. All nodes must run this build before the step applies.

### Fixed
- SQL Server CDC streams: a stream descriptor read no longer deadlocks with a concurrent producer append (error 1205). The read locks the stream row and then the watermark row, the append took them in the reverse order; the append now updates the stream row first. A rarely used admin watermark reset can still take the locks in the reverse order; tracked in #915.
- A failed governance migration step now reports the phase, the SQL Server error line, the batch number and the first 200 characters of the failing statement (static migration or catalog text, never row values or the server message), including failures outside the step batches (shape check, post-conditions, history row); this makes the intermittent SQL Server error 102 attributable (#849).
- Catalog keyword search now computes its BM25 corpus statistics (document count, term frequency, partial-match vocabulary) over the tables the caller may see, so tables the caller cannot see no longer move scores. The catalog embedding client now follows the outbound egress policy (integration name `CatalogEmbeddings`, usable in `Gateway:Egress:TrustedIntegrations`); private targets are refused unless allowlisted.
- `GET /api/v1/catalog/objects` and `/catalog/objects/{id}` answer interactive person tokens without a gateway role or `Autheris.*` scope, like MCP and `/catalog/datasets`. Discovery still decides what each caller sees; app-only and service-principal tokens still need `Autheris.Catalog.Read` or a gateway role (#856).
- Data products hardening (#851): a cached result is no longer served after a base object was deactivated, the Git sync scan rejects with `PRODUCT_SYNC_TOO_MANY_PRODUCTS` instead of truncating, the write procedure rate limit is cluster wide and fails closed, rejected webhook deliveries are audited at most once per tenant and minute, and the webhook answers "Delivery accepted".
- GraphQL schema: a catalog change that removes a root field, type, column or relation field (hide, deny, retire) rebuilds the schema without waiting for the quiet period or the deferral cap; the single-outstanding rebuild latch still applies. The change-signal check keeps the version short-circuit (it reads the store version uncached but skips the full check when it is unchanged), and polls of `GET /api/v1/catalog/graphql-schema-status` are audited as one aggregated row per minute instead of one row per poll (#835).
- A column the caller has no access to is no longer named or counted on MCP `get_table_schema`, `get_my_permissions`, the `catalog://` schema resource, the `list_datasets` `columnCount` and GraphQL catalog discovery (`catalog`, `catalogObject`: `columns`, `columnNames`). One shared rule feeds these and `describe_dataset`: only a Clear or Masked column is listed, an ungranted table lists no columns on MCP, and an unresolved column state lists nothing (#845, #838).
- WebSQL caller parameters named like an internal bind marker (`@p0`, `@p1`, `@P12`) are accepted: the compiler rejected them with 403 `SQL_POLICY_VIOLATION`, although caller names are bound by source name and never alias an internal slot. Names starting with `__`, `gql_` or `autheris` stay refused with 403. A request that sends two spellings of one parameter name (`p0` and `P0`, `@p0` and `p0`) on the federated route is refused with 400 `BAD_REQUEST` instead of keeping the first key (#869).
- Re-importing a dbt semantic manifest no longer loosens stored governance of an existing virtual table (GHSA-jw88-9j35-3c96): stricter settings, deactivation and masking rules are kept.
- Module host: a module loads only when its manifest `hostVersion` equals the host version exactly (major.minor.patch and prerelease; build metadata is ignored), outside Development a symlinked module root or module directory is rejected, and listed module files with group or other write bits are rejected. Module versions must be three-part (`major.minor.patch`); `Autheris.ModuleSigner` rejects two-part versions.
- `benchmarks/load` configures the PostgreSQL governance provider instead of the removed SQLite one: the compose files and `appsettings.bench.json` point at a `governance` database, and the cold-start scripts read `AUTHERIS_BENCH_GOVERNANCE_CONNECTION`; stale SQLite entries in the sleep-count and G7 weight baselines are removed (#812).
- The simulation nightly corpus harness binds the PostgreSQL-compiled statements to its SQLite reference with named parameters, so every row-filter probe and tenant-parameter query no longer ends as `crash or hang`; a first execution timeout is retried once, so a stall on a starved runner no longer turns the run red while a repeated hang or any leak still fails it (#746).
- `consents/apply` is idempotent for columns with several rules, for example a base rule plus a scope rule on the same column (#806). Column rules and row filters are compared as multisets independent of order, scopes as sets in their stored form. Re-applying an unchanged manifest reports `unchanged` and writes no revocation, consent, grant record, audit entry or epoch bump. Duplicated rules or scopes can no longer hide a difference.
- `consents/apply` ignores the grantee's pattern grants (#806). The subject read also returns the grantee's pattern grants of the whole domain. Before, a matching pattern grant, even one for another table, could count as the identical consent (no grant was created for the table), and a changed policy revoked the grantee's domain-wide pattern grants.
- Consent manifests (`consents/apply`) and consent request decisions (column masking input) reject a scope entry that is blank or contains a comma with `400` before anything is written. The store keeps a rule's scopes comma-separated and drops empty entries on read, so `applicableScopes: [" "]` silently became a base rule for every scope (for example `Clear` for all callers instead of one scope), and a comma split one entry into several scopes. An empty list still sets the base level (#806).
- MCP `describe_dataset` and the REST catalog detail (`GET /api/v1/catalog/datasets/{id}`) report the declared primary key again (`primaryKey` per column, `primaryKeyOrder` with `ASC`/`DESC`, REST `primaryKeys` in key order with `primaryKeyDirections`) and the declared indexes with their column order and directions (#805). Since 1.8.0 the discovery-service path returned none of them. A key or index is reported only when every one of its columns is Clear for the caller, as before.
- A `describe_dataset` answer above `Mcp:MaxTokensPerCall` is shortened at column boundaries instead of being replaced by the `TOKEN_BUDGET_EXCEEDED` notice: id, descriptions, keys, indexes, required filters, relations and access status stay, the answer keeps the longest column prefix that fits, and `_meta` reports `returned`, `omitted` and `nextColumnOffset` (call again with `columnOffset`, or select columns by name with `columns`). Also applies to `brief: true`. With the default 4,096 tokens a table with more than about 53 columns used to return nothing. When not even one column fits, the notice names the ways to a smaller answer (`columns`, `include` without `longDescription`, `brief: true`). A shortened `list_datasets` / `search_catalog` result keeps at least one dataset (otherwise the notice) and is written with the same relaxed JSON encoder as the unshortened answer: the values are unchanged, non-ASCII text is no longer escaped, so more datasets fit (#820).
- `describe_dataset` reports `requiredFilterColumns` and `requiredFilterColumnGroups` again; the REST catalog detail gains both members (omitted when the dataset has none). A required filter column is named only when the caller has at least masked access to it and it is not discovery-hidden; a group only when every member qualifies (#807).
- New datasets are queryable within seconds after a dbt sync, a governance import or another catalog write instead of after the next periodic catalog check (about 60 s of `GRAPHQL_VALIDATION_FAILED`): the GraphQL catalog module now listens to `catalog:changed` and runs a debounced check (1 s after the first change, at the end of a burst after a quiet period of the last build's duration, 2 to 60 s). Rebuilds stay coalesced as in #786, a write without schema effect (for example a consent apply) never rebuilds, and the `reloadSchema` mutation now reaches the module. Other instances learn about the change through the Redis event bus, or at their periodic check without Redis (#802).

- A tree query whose root has a set-based list child no longer fails with an invalid column when the root `orderBy` omits the unique key and the key is not selected: the page CTE now projects the tie-break key columns it orders by; they are not returned unless selected. The root and child tie-break keys are resolved to their catalog spelling, and access is checked on that name: a key declared as `ID` for column `id` is written as `id` (the same column on SQL Server, a fix on PostgreSQL), and a key column that is unknown, not a safe name, masked or denied is never used as tie-break (the next clear unique index is used, else the list stays correlated) (#836).

### Security
- Fixes for GHSA-92vp-663x-pp52, GHSA-jw88-9j35-3c96, GHSA-66xj-4459-x8gx, GHSA-x8g9-cm3h-p6jq and GHSA-rxr4-mf28-p2hv. Details: private advisory.

### Upgrade notes
- Back up the governance database first. There is no downgrade; v1.5.0 is the oldest supported base.
- Governance schema steps run automatically at startup, forward-only and in order: 0023 `drop_is_sensitive`, 0024 `drop_superseded_governance_columns`, 0025 `golden_queries`, 0026 `doc_links`, 0027 `drop_legacy_governance_columns`, 0028 `data_products`, 0029 `drop_role_grantee`, 0030 `table_object_kind`. Steps 0023, 0024, 0027 and 0029 drop data structures: all nodes must run this build before they apply (no rolling upgrade across them).
- Before upgrading, revoke or recreate every active role grantee as a group or user grantee; step 0029 refuses to run while one exists.
- Remove `Gateway:CatalogSearch:Enabled`, `Gateway:Catalog:DefaultVisibility` and every `Gateway:Audit:Worm:*` key from all configuration sources; each fails startup with any value. Move a loopback Ollama endpoint to a trusted internal host.
- Realms that use `SubjectRoles` or `Jwks` must be defined in host configuration (appsettings, environment, command line), not only in code; startup fails closed otherwise.
- Container images: the default tag is the `core` flavor without modules; installations that load modules use the `-full` image, whose modules are signature-verified at image build.
- Clients: governed SQL refuses more query shapes on tables with a row policy or tenant predicate (see Changed); `describe_dataset(brief: true)` is slimmer; denied columns are no longer listed on any catalog channel; case-only duplicate WebSQL parameter keys answer 400.

## [1.8.5] - 2026-11-17

### Added
- `get_table_schema` columns carry `access` (`clear` or `mask`), the caller's own column state (#711).
- The DML intent and executed audit records carry `sql.bound_values_digest`, a keyed HMAC-SHA256 over the client and literal values the statement binds, so a record is tied to the exact new values without storing any (#505).

### Changed
- Dependency updates: coverlet.collector 10.1.1, dotnet-stryker 5.1.0, node 26.13.1 in the load benchmark image.
- `docs/configuration-guide.md` is in English (#485).
- The container image is 409 MB uncompressed (was 421 MB): the published `libduckdb.so` is stripped of its static symbol table (-11 MB) and the localized satellite resource assemblies of the dependencies are no longer published (`SatelliteResourceLanguages=en`). The footprint budget is lowered from 440 MB to 430 MB.
- Governed SQL compile cache hits no longer allocate the cache key string: the key is built in a thread-local builder, hashed from a pooled buffer and compared chunk by chunk (allocation per cached compile 6.6 KB to 3.2 KB for a 0.5 KB statement, 13.9 KB to 3.2 KB for 4 KB; cache keys and hashes are unchanged).
- Audit entry hashing (`AuditChainEngine`, `AuditCanonicalizer`) streams the canonical payload into a pooled buffer instead of building a payload string and a byte array (152 B instead of 1.8 KB per entry, about 25 percent faster); hash values are byte-identical.
- The access decision point builds the role set without LINQ, pre-sized, and shares one empty set for subjects without roles.

### Removed
- The unused OpenJev client, `IOpenJevClient`, `JustificationTriageService`, `IJustificationTriageService` and the justification triage result types (#503).
- `IDelegationCapability.SourceEnforcesRowSecurity` and `SourceEnforcesMasking`: no code read them (#503).

### Fixed
- The footprint budget nightly workflow no longer fails at start-up: the reusable footprint workflow used the same concurrency group as its caller.
- `describe_dataset` returns the column `longDescription` (when requested with `include`) on the discovery-service path too (#714); the GraphQL `DiscoveryColumn` type gains the nullable field `longDescription` (sanitized, visible columns only).
- The native DuckDB library is no longer loaded at startup: the time zone conversion state runs the DuckDB ICU probe lazily on the first DuckDB conversion check instead of in the startup hosted service, so a node that never uses DuckDB does not map `libduckdb.so` (the footprint lazy-load check reports `lazy: true`).
- Idle CPU and memory growth after a large catalog sync (#786): the GraphQL catalog module now gets the catalog version provider in the application composition, so an idle refresh tick exits on an unchanged version instead of rebuilding the whole candidate model every minute (a full check still runs every 10 minutes as a backstop); rebuild requests are coalesced (one running, one waiting with the newest model, instead of one full schema build per change line); a burst of changes rebuilds once it settles (at the latest after 5 minutes) while a single change still rebuilds at once; the refresh timer no longer overlaps a running check; the bulk relation read is authoritative (no per-table fallback reads) and reverse relations are found through an index (O(n) instead of O(n^2)); the log gains `schema build started` and `schema build finished` lines with the duration and a `phase=check|rebuild` field on progress lines (counts and durations only, no catalog names).
- A retry that started right after a failed key-set load could receive the finished load's failure instead of starting its own load (the single-flight cache released its waiters before unregistering the load); the Virtual Filter key set cache and every other user of `SingleFlightKeySetCache` are fixed.

## [1.8.4] - 2026-11-17

### Fixed
- The release footprint gate budgets the .NET 11 / Ubuntu 26.04 image at 440 MB uncompressed (measured 421 MB, was 360 MB on .NET 10); v1.8.3 was not published because the 340 MB budget failed. 1.8.4 is the first published release containing the .NET 11 platform, the module trust anchor rotation and the module container fixes listed under 1.8.3.

## [1.8.3] - 2026-11-17

### Changed
- The platform runs on .NET 11 (SDK 11.0.100, `net11.0` for all projects) and the container images use Ubuntu 26.04 (`aspnet:11.0.0-resolute`). `double` and `float` values are converted to `decimal` through `DecimalConversions` (15 and 7 significant digits) because .NET 11 converts exactly; quota thresholds, filter coercion, row filters, masking input and exports use it. An empty string for a boolean setting now fails startup with the key name; a ZIP entry with a wrong CRC raises `InvalidDataException`.
- The module trust anchor (`module-release-pub.pem`) was rotated; release modules are signed with the matching key from the `AUTHERIS_MODULE_SIGNING_KEY_PEM` secret. The maximum size of a single module file is 256 MiB (was 64 MiB) so the DuckDB native library of the Lakehouse module can load.

### Fixed
- Module directories in the container image are read-only (0555/0444); production refused to load modules from the writable directory the image shipped with.
- The signed-module container e2e runs against a PostgreSQL sidecar.

## [1.8.2] - 2026-11-17

### Fixed
- The release footprint gate starts the Production image with a TLS-verified PostgreSQL sidecar and measures it with `Migrations:Mode=Verify`; v1.8.0 and v1.8.1 were not published because the gate could not start the container. Budgets: image 340 MB, cold start 5.0 s (10 percent tolerance unchanged). 1.8.2 is the first published release of the 1.8 line and contains everything listed under 1.8.0 and 1.8.1.

## [1.8.1] - 2026-11-17

### Added
- `GET /api/v1/catalog/objects` accepts a text query `q` over names, descriptions and the column names the caller may see (never values). It is applied before `totalCount` and `nextCursor`, combines with `accessStatus` and the other filters, and is verified per caller like the other catalog channels. The `nextCursor` is bound to `q` and `accessStatus` (another value gives 400); `q` is trimmed, at most 256 characters, and for user callers only (#857).
- MCP discovery ergonomics: `list_datasets` and `search_catalog` return short summaries; `describe_dataset` selects sections and columns and filters relations by term; `search_catalog` filters by tag; over-budget results are shortened by whole datasets; `get_table_schema` reports the GraphQL field per table and visible column.

### Fixed
- The release footprint gate builds the container image with an empty `dist/modules` directory; v1.8.0 was not published because this gate failed. 1.8.1 is the first published release of the 1.8 line.

## [1.8.0] - 2026-11-16

### BREAKING
- OpenSchema removal (OD-19): The `Gateway:OpenSchema` and `Gateway:Catalog:OpenSchema` keys were removed and setting either key triggers startup failure via `LegacySwitchGuard`. Anonymous catalog access is not supported. Authenticated users discover the catalog by default ("visible unless hidden"); objects and columns can be explicitly hidden using `PUT /api/v1/catalog/datasets/{id}/discovery`, and the legacy `visibility` tier is ignored.
- MCP `search_catalog` and `find_relevant_tables` name a table hit and its join targets with the `list_datasets` id `domain.schema.table` instead of `domain.table` (`table`, `join_relations[].target_table`, `candidates[].dataset`, `candidates[].relations[].targetTable`), so a hit can be passed to `describe_dataset` and tables with the same name in two schemas are distinct hits (#627). `join_condition` keeps the table names.
- An unsupported governance provider fails startup: `Gateway:GovernanceDb:Provider` accepts only `PostgreSql` (default) and `SqlServer`; `Sqlite` and SQLite connection strings are rejected in every environment, and an empty connection string fails startup. There is no migration tool from SQLite governance files. The deploy stack (compose, Helm, benchmark) uses PostgreSQL and the `governance-seed` container is removed. See [Governance store migration](docs/operations/migration-simplification.md#3-governance-store-migration-postgresql-and-sql-server).
- Role grantees retired (ADR-020): a role never matches a grant. `POST /api/v1/governance/consents/apply` refuses a policy with `granteeType: "Role"` (any effect) for a table registered in the catalog with `400 BAD_REQUEST`, and every such manifest policy, group and `Deny` policies included, needs an absolute `validUntil` within `Gateway:Governance:Grants:DeclarativeMaxDuration` (`MaxDuration` when unset); `validityDays` has no effect. Governance step `0011_role_grantee_and_profile_assignment_retirement` revokes every non-`Deny` role consent on upgrade (revoke reason `ADR020_ROLE_GRANTEE_UNSUPPORTED`) and deactivates access profile assignments; role `Deny` consents stay and keep restricting. The canonical ClusterAdmin lists the revoked consents with `GET /api/v1/admin/authz/migration-report`; re-create the access as group grants. See [Role grantees and declarative consent manifests](docs/operations/migration-simplification.md#4-role-grantees-and-declarative-consent-manifests-180).
- SQLite data-source support removed (OD-2): `Gateway:DataSources:*` with `Provider = "Sqlite"` (or `"sqlite3"`) or an empty `Provider` fails startup fail-closed with `UnsupportedDataSourceDialectException`; `Microsoft.Data.Sqlite` is removed from production and module projects.

### Added
- `GET /api/v1/catalog/objects` accepts a text query `q` over names, descriptions and the column names the caller may see (never values). It is applied before `totalCount` and `nextCursor`, combines with `accessStatus` and the other filters, and is verified per caller like the other catalog channels. The `nextCursor` is bound to `q` and `accessStatus` (another value gives 400); `q` is trimmed, at most 256 characters, and for user callers only (#857).
- Authorized data discovery replaces the anonymous OpenSchema: catalog listing, search and describe tools return only what the caller may see, with per-column access states (`Clear`, `Mask`, `Deny`).
- External catalog and consent API with a configurable workflow mode, time-limited signed grants (grant records with a verifiable hash chain), owner grants, profile assignments, consent events and a webhook with HMAC signatures.
- Unified authorization model: one grant model and one decision point for REST, GraphQL, MCP, SQL, Envoy ext_authz, streaming, Lakehouse and federation; row policies, dynamic object coverage and per-cell column state.
- Classification-based masking and governed classifications; masked catalog text is configurable per scope.
- Usage accounting per user and AD group; MCP row cap and truthful catalog hints for query clients; WebSQL client contract with cost and quota, typed columns, syntax positions and paging.
- Docs ingestion and MCP doc tools on a governance document store (migration step `0022_docs_store`); governed stored procedures with a clean core design.
- Catalog performance for large catalogs: paged and filtered catalog reads, batch upserts for table metadata, one version bump and change event per multi-table write, incremental search index updates.
- Catalog search: BM25F per-field weights and matching query tokens as parts of indexed words.

### Changed
- Grant validity: grants may be valid for several years. There is no compiled-in maximum; `Gateway:Governance:Grants:MaxDuration` and `DefaultDuration` are required configuration (startup fails without them), `DeclarativeMaxDuration` is optional and defaults to `MaxDuration`, and `Gateway:Governance:IndividualGrants:*` are optional operator limits. The former per-class ceilings (180/90/30/7/365/90 days) and the group exemption are gone. REST requests without a duration use `DefaultDuration`.
- Governance schema steps `0013` to `0022` are new (`0012_dbt_unique_id` stays as released); only PostgreSQL and SQL Server are supported governance stores.
- Authentication and authorization core with direct and upstream-header modes; the Casbin engine and its options were deleted.

### Removed
- Anonymous `OpenSchema` options (`Gateway:OpenSchema`, `Gateway:Catalog:OpenSchema`, `OpenApiDocumentOptions.OpenSchema`) and branches across GraphQL, OData, WebSQL, SQL endpoints, and stored procedures.
- SQLite governance store (repositories, migration runner, baseline, steps), the `governance-seed` compose container and `tools/migrations/upgrade_governance_v1_1_to_v1_2.sql`, and SQLite data-source runtime support (`DatabaseDialect.Sqlite`, `Microsoft.Data.Sqlite` production dependency, and the CI `parity-sqlite` job) per OD-2.

### Moved to modules
- None yet.

### Fixed
- WebSQL logs why a catalog entry cannot be used: no catalog metadata registered, entry inactive, or no declared columns (for example a SQL Server synonym registered without columns). The caller's answer is unchanged (#669).
- WebSQL reaches tables of a data source mapped through `WebSql:DataSourceMappings`, for example a dbt database mapped with `Dbt:DatabaseMappings`: the governed catalog now uses the mapped connection for connection, dialect and fingerprint, and admission stays on the requested name. Startup fails for a mapping with an empty or unknown target, a chain, a cycle or a self-mapping, and warns for a dbt-mapped database in `WebSql:AllowedDataSources` without a WebSQL mapping (#668).
- dbt sync registers sources under their `identifier` and models and seeds under their `alias` (falling back to `name`), so catalog entries, relations and generated SQL endpoints point to the physical table; new entries show the dbt name as display name. A catalog entry records the dbt node that owns it (governance step 0016); a node whose physical name is taken by an entry of another origin, and all nodes of one manifest that map to the same table, are skipped with `PHYSICAL_NAME_COLLISION` (before, the second of two such nodes was skipped as `DUPLICATE`). Entries registered under the logical name are left unchanged and reported with the warning `PHYSICAL_NAME_CHANGED` (#666).
- Catalog search hits (MCP and `GET /api/v1/catalog/search`) suggest the real GraphQL root field of the table (`domain_schema_table`, sanitized) from the catalog GraphQL schema, or none when the table has no root field, instead of a non-existent `domain_table` (#682).

- A first approval on a table with a sensitive column left the consent request `APPROVED` without creating a consent; the approval path no longer routes by grant class.
- SCIM realms other than the default realm always answered 403; the realm of the authenticated SCIM handler is kept.
- The grant record hash chain no longer breaks when PostgreSQL stores timestamps with microsecond precision.
- The grant expiry sweep accepts consents of the platform tenant; owner grants without a request tenant are readable.
- `CONSENT_REQUEST_NOT_FOUND` and the related decision codes are no longer masked as `INTERNAL_SERVER_ERROR`.
- Audit details keep fields such as `primaryKeyDirections` and `pushdownKeyCount` instead of redacting every key that contains `key`.
- `POST /api/v1/authz/explain` and the grants view answered 404 for every REST caller (#733); the request principal is now attached to the security context.
- The attribute table provider reads `citext` columns and compares tenant and issuer ordinally in the database.
- `is_active` is bound as a boolean, so classification reads work on PostgreSQL; timestamps of consent and virtual filter writes are bound as `timestamptz`.

### Security

- Container images come in two flavors: `autheris` (core, no modules) and `autheris-full` (signed modules, verified offline against the embedded release key at image build). The module signing key is only reachable from jobs in a protected environment.
- GET on a SQL endpoint refuses every definition that is not a single SELECT (#730).
- A hard row policy whose stored pattern cannot be evaluated denies access (`VF_PATTERN_EVALUATION_FAILED`) instead of failing open.
- Streaming applies the stricter column level of the decision point (strict access profile) over the consent level.

## [1.7.0] - 2026-10-15

- Added Relay keyset cursor connections with HMAC tamper binding.
- Implemented index-aware pricing for root-list plans in GraphQL cost model.
- Added admission estimate and complexity ceiling per tier for GraphQL root lists.
- Reconciled physical key and index directions during dbt ingestion and admin refresh.
- Decomposed gateway authentication into scheme-specific configuration.
- Closed security advisory GHSA-mgv5-4r69-mwww (Admin role model).

## [1.6.0] - 2026-09-01

- Added physical non-unique indexes in describe_dataset and catalog detail endpoints.
- Introduced single default tenant configuration, explicit realm definitions, and tenant resolver.
- Enforced table stream slice limits and governed status responses.
- Implemented governed aggregation whole-key reads on SQLite backends.
- Bound query cost options from Gateway:QueryCost with unified admission multiplier.
- Closed security advisory GHSA-6523-m29q-c397 (Governed aggregation).

## [1.5.0] - 2026-08-01

- Hardened SCIM mass-deprovisioning guard to fail closed.
- Connected Helm high-availability timings to gateway configuration with render validations.
- Introduced TimeProvider abstractions for ReBAC and consent cache expiration.
- Standardized closed rejection error codes without inner exception leaks.
- Unified persistence SQL cores across outbox and consent grant tables.
- Closed security advisory GHSA-3953-r994-fg4m (Transport gate).

## [1.4.0] - 2026-07-01

> Unsupported upgrade base. Oldest supported migration base: v1.5.0.

- Removed deprecated batch-relation and chunked-query pipelines.
- Implemented bucket-state refill rate probes for rate limiting.
- Hardened catalog invalidation precedence over in-flight version loading.
- Added automated Trivy filesystem container scans to continuous integration.
- Unified GraphQL error mapping and simulation test runners.
- Closed security advisory GHSA-wvwx-q6jg-44wv (CDC webhooks).

## [1.3.0] - 2026-06-01

> Unsupported upgrade base. Oldest supported migration base: v1.5.0.

- Added automatic registration of SQL data source tables via dbt synchronization.
- Introduced runtime-managed, app-scoped trusted GraphQL documents.
- Added support for gated WITH RECURSIVE CTE execution in WebSQL.
- Hardened GraphQL subscriptions validation for read-only access tokens.
- Upgraded runtime base image dependencies for vulnerability remediation.
- Closed security advisory GHSA-hw85-rqjh-cwxx (Token client allowlist).

## [1.2.0] - 2026-05-01

> Unsupported upgrade base. Oldest supported migration base: v1.5.0.

- Implemented typed aggregations in GraphQL queries for read-only tokens.
- Added same-source AST subtree partitioning in cross-source WebSQL.
- Added support for co-located data sources multi-database execution.
- Added dynamic key-set filters in cross-source WebSQL joins.
- Added bound parameterization in federated WebSQL queries.
- Closed security advisory GHSA-547h-29x4-m4ch (dbt sync).

## [1.1.0] - 2026-04-01

> Unsupported upgrade base. Oldest supported migration base: v1.5.0.

- Implemented AST target dialect generation across SQL backends.
- Added mandatory OData-Version 4.0 header for PowerQuery and Excel compatibility.
- Added active stored procedures documentation in OpenAPI schemas.
- Enhanced GraphQL schema introspection documentation.
- Closed security advisory GHSA-jcpx-6m27-2m97 (Error responses).

## [1.0.0] - 2026-03-01

> Unsupported upgrade base. Oldest supported migration base: v1.5.0.

- Initial release of Autheris Enterprise GraphQL Gateway.
- Zero-trust data-owner consent governance and access policy engine.
- High-throughput SQLite persistence with WAL mode and tiered audit batching.
- Multi-protocol gateway supporting GraphQL, WebSQL, and Envoy ext_authz.
- Built-in multi-tenant isolation and security controls.
- Closed security advisory GHSA-qfx6-4vp6-4hjv (Windows authentication).

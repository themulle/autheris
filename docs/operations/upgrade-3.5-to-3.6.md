# Upgrade from 3.5.0 to 3.6.0

This list contains everything an operator has to check or do. The [changelog](../../CHANGELOG.md) explains each change. An installation of 3.4.0
works through the [list for 3.5.0](upgrade-3.4-to-3.5.md) first; both upgrades can be done in one step.

## 1. Plan

- **Schema:** there is no new governance schema step. Replicas of 3.5.0 stay ready next to replicas of 3.6.0.
- **Rolling upgrade:** possible, except with change webhooks. Workers of both versions must not work on one queue at the same time: stop the old
  replicas first, or switch change webhooks off until all replicas are replaced.
- **Rollback:** start 3.5.0 again. Decide about all columns that the dbt sync added before (section 4), because 3.5.0 shows an undecided column to
  everybody with an unmask grant on the table.

## 2. Before the upgrade

| Check | Why |
|---|---|
| Clients that write rows over REST or GraphQL with a token that carries scopes | They need the scope `Sql.Write`, otherwise they get `403 READ_ONLY_TOKEN`. |
| Queue of the change webhooks | Let it run empty. Older events whose masked values cannot be recognized become dead letters. |
| Results of asynchronous jobs over data products | Fetch them before. They cannot be downloaded afterwards; run the job again. |
| HTTP API sync that sends one source name for two domains in separate requests | Each request deactivates the tables of the other domain. Send both domains in one request, or use two source names. |
| MCP clients that read `totalCount` of a table tool | It is present only when all rows were returned. Use `count` and `hasMore`. |
| Clients that read HTTP, plugin or lakehouse tables with MCP table tools or `tableRecords` without a limit | They get 50 rows. Pass the limit that is needed. |
| SQL with window functions on Databricks metric views | It is refused when the minimum group size is above 1 (the default is 5). |

## 3. Upgrade

Replace the replicas and check `/health/ready`.

## 4. After the upgrade: dbt

Run the first dbt sync only when every replica runs 3.6.0.

1. Call the sync with `?dryRun=true` and read `addedColumns`. The sync adds all columns that the manifest declares and the catalog does not have yet,
   and asks the sources whether they exist. With `?addColumns=false` it only reports them.
2. Run the sync. Added columns are masked. `SELECT *`, exports and the GraphQL schema contain them from now on.
3. Decide about each added column, with the governance import, a classification or a mask override. Tables that are read through Envoy `ext_authz` are
   refused until all their new columns are decided.
4. Tables with a Unity Catalog grant made by Autheris get only columns that are declared protected, and the grant is withdrawn then. Other new
   columns are listed in `skippedColumns`; holders of the grant see them in Databricks.

Semantic models without `product_owner`, with `visibility: hidden` or with an unresolved base table disappear from the catalog of users with the next
import. Correct the manifest to show them.

## 5. Later: reads that only the protection class allows

`GET /api/v1/admin/authz/migration-report?section=class-reads` counts from the upgrade on who reads a table only because of its class
([runbook 4.ak9](../operations-runbook.md#4ak9-reads-that-only-the-protection-class-allows)). Look at it after about four weeks. Nothing has to be changed for this version.

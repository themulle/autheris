# Upgrade from 3.4.0 to 3.5.0

This list contains everything an operator has to check or do. The [changelog](../../CHANGELOG.md) explains each change, the
[runbook](../operations-runbook.md) has the queries. Work through the sections in order.

## 1. Plan

- **Maintenance window.** Version 3.4.0 does not stay ready next to the new governance schema. As soon as the first new replica or the migration
  job has applied the steps `0008` to `0012`, all replicas of 3.4.0 leave the load balancer ([runbook 4.ac](../operations-runbook.md#4ac-governance-schema-upgrades-wp-arc-b-12-issue-388)).
- **Rollback** means restoring the database backup taken before the upgrade. Version 3.4.0 does not become ready with the new schema, whatever is set.

## 2. Before the upgrade: access

Run the queries on the database of 3.4.0 and correct what they list. Items at the top can show more data than intended.

| Check | Where | Why |
|---|---|---|
| Grants created by access plans | runbook 4.ak6 | Version 3.4.0 accepted a row filter in a plan and did not apply it: such a grant covers all rows. |
| Data products over columns that only a mask override protects | list the overrides of the base tables | Version 3.4.0 loads products without these masks. From 3.5.0 on the masks apply; load the product again. |
| Whole-table unmask grants, and unmask grants whose type does not fit the grantee | runbook 4.ak7 | The first show more columns than before, the second stop having an effect. |
| Columns that a grant recorded as clear before they were protected | runbook 4.ak4 | They are masked after the upgrade. Confirm intended releases with an unmask grant. |
| Row filters whose value does not fit the type of the column | runbook 4.ak8 | They deny the table after the upgrade, for example a local date format, or a number with `GT` on a text column. |
| Grants from access profile requests, and deputies stored by name | runbook 4.ak1, 4.ak3 | Older approvals can cover more than was requested, or have no effect. |

## 3. Before the upgrade: configuration

- **Unknown keys stop the start**, now also below `Authentication:Realms`, `Analytics`, `Docs`, `Semantic` and `Governance`. In the Helm chart an
  unknown key of a realm stops the render: run `helm template` with your values first.
- **Realms:** an empty `allowedClientIds` admits every client. A `GenericOidc` realm with a `metadataAddress` that never worked accepts tokens now.
- **Access plan signing key:** at least 32 bytes, otherwise the gateway does not start.
- **Lists replace the built-in default** instead of extending it, except lists that protect something. Review configured lists.
- **Plugins:** every file on the hash list must be present, and every plugin must load completely.
- **Usage quotas** count all SQL channels now. Review the limits.
- **Persistent table cache:** one directory per replica.

## 4. Before the upgrade: data sources and queries

- **Paged HTTP tables:** raise `pagination.maxPages` of tables with more pages. They returned a part of the rows without a sign and fail now.
- **Queries over several sources and data products:** joins inside one source run in the gateway. Check large tables against the staging limits
  (runbook 4.ak5). `NATURAL JOIN` over several sources is refused.
- **Procedures from Git:** rename one of two procedures with the same name in different products.
- **Metrics:** minimum, maximum and distinct counts are refused while the minimum group size is above 1 and the exact column is not a group column.
  Answers over REST and MCP contain only the requested metrics.
- **Change events:** tables of delegated sources, with a mandatory row policy, or with a policy that reads another table deliver none. With Debezium for
  MySQL the table is named by its database instead of `public`.
- **EU AI Act certificate:** the route is removed. Use the audit chain with its signed anchors as evidence.

## 5. Upgrade

1. Back up the governance database and the audit anchor file together.
2. Stop the replicas of 3.4.0, or accept that they stop receiving traffic.
3. Apply the schema: `Autheris.Api --migrate-governance`, the migration job of the chart, or the first start.
4. With a separate runtime login, run `deploy/sql/governance-app-role.postgresql.sql` or `governance-app-role.sqlserver.sql` again. The steps create
   twelve tables, and rights are granted per existing table.
5. Start 3.5.0 and check `/health/ready`.

## 6. After the upgrade

- `GET /api/v1/admin/authz/migration-report` lists grants, write rules and row policies that still do not fit.
- Load data products again when a mask or class of a base column changed since their last load.
- Repeat step-up approvals and requests of finished async jobs: earlier ones are not accepted.
- The external catalog change feed announces every object once. Entries that 3.4.0 left in `AUDIT_DEAD_LETTER` are appended to the audit chain.
- Approve metadata proposals only after every replica runs 3.5.0.

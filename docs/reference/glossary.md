# Business glossary

A glossary names the terms people use for data: labels in several languages, synonyms, technical names and definitions. Tables and columns are bound to terms in their data contracts. The catalog search then finds a table by the words people ask with, and `describe_dataset` explains what a column means.

A term is information. It never changes a classification, a mask, a grant or a required filter.

## Glossary document

```yaml
apiVersion: autheris.glossary/v1
kind: Glossary
id: enterprise-glossary
version: 1.0.0
concepts:
  - id: crane_position
    status: proposed            # proposed | confirmed | deprecated
    domain: machine_data
    prefLabel: { en: Crane Position, fr: Position de la grue }
    altLabel: [Crane location, GPS position]
    hiddenLabel: [gps_pos]
    definition: { en: "Reported location of a crane." }
    broader: position
    related: [geofence]
```

| Field | Rule |
|---|---|
| `id` of the document | Letters, digits, `_`, `-` and `.`, at most 128 characters. Stored in lower case. |
| `version` | At most 64 characters |
| `concepts` | Required, at most 10,000. An empty list removes every term. |
| `concepts[].id` | Same format as the document id. Unique across all glossaries; letter case does not distinguish ids. |
| `status` | `proposed` (default), `confirmed` or `deprecated` |
| `prefLabel` | One label per language, at least one. A label is the preferred label of one term per language. |
| `altLabel`, `hiddenLabel` | At most 50 each. Technical names belong into `hiddenLabel`: they are searched and never shown. |
| `definition` | One text per language |
| `broader` | At most one term. A cycle rejects the document. It is stored and has no effect on search. |
| `related` | At most 50 terms |
| `domain` | Free text, informational |

The field names are the ones of SKOS. RDF and Turtle files are not read.

Unknown fields reject the document. The YAML rules and size limits are the same as for [data contracts](data-contract-import.md). Labels and definitions are untrusted text: control and invisible characters are removed, labels are cut after 128 characters and definitions after 2,000.

## Import

`POST /api/v1/integrations/data-products/glossary/import` (module `dataproducts`)

```json
{
  "commit": "3f2a9c1d",
  "repository": "glossaries",
  "planHash": null,
  "document": { "path": "enterprise.yaml", "content": "apiVersion: autheris.glossary/v1\nkind: Glossary\n..." }
}
```

Caller, `dryRun`, `Idempotency-Key`, body limits and the number of parallel imports are the same as for the [contract import](data-contract-import.md#import-route). The audit events are `GLOSSARY_IMPORT_APPLIED` and `GLOSSARY_IMPORT_REJECTED`; they hold ids, counts and the plan hash, no labels.

One document replaces the stored glossary with the same `id` as a whole. The plan holds:

| Field | Content |
|---|---|
| `applicable`, `planHash` | The hash an apply must send. `null` when the plan is not applicable. |
| `counts` | Number of terms to add, change, remove and leave unchanged |
| `items` | Every term that is added, changed or removed |
| `items[].affectedTables` | For a term that is removed or becomes deprecated: the number of tables bound to it that the caller of the import may discover |
| `rejections` | Why the document cannot be applied |
| `findings` | `UNKNOWN_TERM` when `broader` or `related` names a term the document does not hold |

A term that another glossary holds is rejected with `TERM_IN_OTHER_GLOSSARY` and the id of that glossary. To move a term, first import the other glossary without it.

| Status | Code | Meaning |
|---|---|---|
| 200 | | Planned or applied. `written` is `false` when the stored glossary already was the same document. |
| 409 | `GLOSSARY_IMPORT_CONFLICT` | The glossary was changed during the import. Plan again. |
| 422 | `GLOSSARY_IMPORT_REJECTED` | Nothing was written. `reason` is `REJECTED`, `PLAN_HASH_REQUIRED` or `PLAN_HASH_MISMATCH`. |
| 429 | `GLOSSARY_IMPORT_BUSY` | Other imports are running |

A change reaches every replica with the next change event, or after at most 5 seconds. From then on a removed or deprecated term finds and explains nothing. The search index is rebuilt in the background; until then the order of the results can still reflect the former labels. A glossary change does not move the catalog version, so it invalidates no access decision and announces no object in the change feed.

## Bindings

Bindings are custom properties of a data contract:

```yaml
schema:
  - name: gps_position
    customProperties:
      - { property: autheris_terms, value: [crane_position] }
      - { property: autheris_logicalTable, value: telemetry.gps_position }
      - { property: autheris_tableRole, value: main }
    properties:
      - name: latitude
        customProperties:
          - { property: autheris_terms, value: [crane_position] }
```

| Key | Level | Value |
|---|---|---|
| `autheris_terms` | table, column | 1 to 20 term ids. On a table: what the whole table stands for. |
| `autheris_logicalTable` | table | Name that all copies of one table share |
| `autheris_tableRole` | table | `main`, `variant` (the same table for another unit), `copy`, `technical` (backup, staging) or `standard` (no copies) |
| `autheris_mainTable` | table | The main copy, as `schema.table` or a table of the same schema. It groups copies that have no logical table. |

The import turns every binding into a [proposal](data-contract-import.md#review-of-the-proposals) (`table.terms`, `column.terms`, `table.logicalTable`, `table.tableRole`, `table.mainTable`). A second person approves it, because a binding decides which tables people and agents are led to. Bulk approval covers bindings. An approved binding stays whatever a synchronization brings, like an [approved text](data-contract-import.md#approved-texts-and-other-sources), until a proposal of a later import is approved. The same keys in other metadata have no effect; a table that a source creates or changes does not keep them.

A term id that no glossary holds is the finding `UNKNOWN_TERM` of the contract import, not a rejection. The binding is proposed all the same and counts as soon as a glossary holds the term.

## Search

- Labels of terms bound to a table weigh like its declared search terms (8), labels of terms bound to a column like column names (2).
- `proposed` and `confirmed` terms count; results name the status. `deprecated` terms do not count.
- Copies of one logical table are one result: the main copy when it was found, otherwise the best match. Technical tables follow all other results.

A hit of `search_catalog` with a query has these additional fields (REST search: the same in camel case):

| Field | Content |
|---|---|
| `matched_concepts` | At most five terms that match the most words of the query, each with `id`, `label`, `status`, `matched_label` and the bound `columns`. `matched_label` is absent when only a technical name matched. Several terms can mean that the question is ambiguous. |
| `granularity` | What one row stands for |
| `logical_table`, `table_role` | See the bindings |
| `variants` | At most 50 other copies with `table`, `display_name` and `table_role`, the main copy first |

`describe_dataset` returns `glossary` with the terms (`definition`, `wholeTable`, `columns`), `granularity`, `logicalTable`, `tableRole` and `variants`. Required filters are in `requiredFilterColumns` and `requiredFilterColumnGroups`, join paths in the relations of the `graphQl` block. The brief and the compact description have no `glossary`. Labels and definitions are returned in the requested language, otherwise in the first language of the glossary document.

### What a caller sees

- A term that is bound only to columns whose texts the caller may not read neither finds the table nor appears. It does not change the position of any other table.
- Copies are grouped over the tables the caller may discover. A copy the caller may not discover is not counted, listed or hinted at: `table_role` is absent for a variant or copy without a visible main copy, `logical_table` for a table without a visible copy, and `autheris_mainTable` is never returned.

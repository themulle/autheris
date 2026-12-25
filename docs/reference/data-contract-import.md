# Data contract import (ODCS)

The optional module `dataproducts` reads data contracts in the [Open Data Contract Standard](https://github.com/bitol-io/open-data-contract-standard) (ODCS, versions `v3.2.0` and `v3.1.0`), compares them with the catalog and returns a plan. An apply writes the contracts and stores every change that needs a second person as a proposal. An approved proposal is written to the catalog. An import never creates a table, a connection, an owner or a grant, and an imported contract has no effect on reads.

Enable the module with `Gateway:Modules:Enabled = ["dataproducts"]`. Without it the route answers 404.

## Import route

`POST /api/v1/integrations/data-products/contracts/import`

| Aspect | Behaviour |
|---|---|
| Caller | The `DataProductSync` identity, as for `POST /api/v1/products/sync/apply`. A read-only token can plan but not apply. |
| `dryRun` (query) | Defaults to `true`: the route returns the plan and writes nothing. `dryRun=false` applies. Any other value is `400`. |
| `Idempotency-Key` | Optional, for the apply. A plan is computed every time and never replayed. |
| Audit | `CONTRACT_IMPORT_APPLIED` (a plan carries `dry_run`), `CONTRACT_IMPORT_REJECTED` with the reason. An apply is audited before its first write. Entries hold codes, counts and the plan hash, no document content. |
| Concurrency | Two imports at a time per node. A further one answers `429 CONTRACT_IMPORT_BUSY`. |

```json
{
  "commit": "3f2a9c1d",
  "repository": "contracts",
  "planHash": null,
  "documents": [
    { "path": "sales/orders.odcs.yaml", "content": "apiVersion: v3.2.0\nkind: DataContract\n..." }
  ]
}
```

`commit` (7 to 64 hexadecimal digits), `repository` and `path` are optional and only identify the source. Unknown fields are refused.

### Plan

| Field | Content |
|---|---|
| `applicable` | `false` when a document or an item is rejected |
| `planHash` | The hash an apply must send. `null` when the plan is not applicable. |
| `documents` | Index, path, contract id, version and number of tables of each document |
| `counts` | Number of items per action |
| `items` | Changes that are applied (`APPLY`), controls that are planned but not written (`NOT_APPLIED`), and items without a change (`UNCHANGED`, `IGNORED`) |
| `proposals` | Changes a second person decides (`PROPOSE`) |
| `notApplied` | The `NOT_APPLIED` items per field with their number and the reason `WRITE_PATH_NOT_AVAILABLE` |
| `rejections` | Why the import cannot be applied. An unknown value of a closed vocabulary carries `allowedValues`. |
| `findings` | What was read and is not used, for example `IGNORED_TEAM` or `LINK_NOT_STORED`. `UNKNOWN_TERM` names a glossary term (`term`) that no glossary holds; it is not part of the plan hash. |

Every entry names the document index and the place in it, for example `$.schema[3].properties[7]`. The current text of a table or column is not returned; the reason `CHANGED` says that a stored text would be replaced.

### Apply

The apply sends the same body with the `planHash` of the plan. The gateway plans again and writes only when the hash is still the same.

| Status | Code | Meaning |
|---|---|---|
| 200 | | Applied. The response holds `runId`, `contractsWritten`, `proposalsStored`, `counts` and `notApplied`. |
| 400 | `BAD_REQUEST` | The body, a parameter or the number of documents is invalid |
| 409 | `CONTRACT_IMPORT_CONFLICT` | A contract was changed or created by someone else during the apply. It is not replaced. The contracts written before it stay (`contractsWritten`); plan again. |
| 413 | `PAYLOAD_TOO_LARGE` | The body is larger than `MaxRequestBytes` |
| 422 | `CONTRACT_IMPORT_REJECTED` | Nothing was written. `reason` is `REJECTED`, `PLAN_HASH_REQUIRED` or `PLAN_HASH_MISMATCH`. |
| 429 | `CONTRACT_IMPORT_BUSY` | Other imports are running |

The last import counts: a proposal replaces the pending one of the same field, which expires, when its value or its reason differs. A proposal that is already pending with the same value and reason is not stored again. Proposals for relationships never replace each other.

## Review of the proposals

| Route | Purpose |
|---|---|
| `GET /api/v1/integrations/data-products/proposals` | Lists proposals, ordered by table |
| `POST /api/v1/integrations/data-products/proposals/{proposalId}/decision` | Approves or rejects one proposal |
| `POST /api/v1/integrations/data-products/proposals/decisions` | Previews (default) or decides all pending proposals of a filter |

### Who may do what

- A governance administrator (`GovernanceAdmin`) lists and decides proposals, but never one they submitted themselves. A read-only token cannot decide.
- The owner of a table lists its proposals and cannot decide them. A relationship is listed only when the owner owns both tables. Of a changed quality rule an owner sees the severity and a digest; the text of the rule is shown to governance administrators.
- A table the caller does not manage gives the same empty list as a table that does not exist.
- Approving a control needs the same authority as the direct edit. Replacing a global classification or a global masking rule therefore also needs the gateway administrator role.

### List

With `status=APPROVED`, `inForce` says whether the catalog still holds the text this proposal set, and `sourceText` is a different text that a synchronization brought since. `sourceDiffers=true` lists only entries with such a text.

The filters `table` (`source.schema.table`), `sourceDocument` (the `id` of the contract), `runId`, `kind` and `status` can be combined. `status` is `PENDING` (default), `APPROVED`, `REJECTED` or `EXPIRED`. `kind` is a plan field; `assertion` stands for all assertions. The list uses `limit` and `cursor`. A page can hold fewer rows than `limit` before the end, so follow `nextCursor` until it is `null`. It has no total count. On SQL Server a proposal that is being decided at that moment can be missing from a page.

An entry holds the value the proposal was based on, the proposed value, the `justification` of the document (for `table.nonPersonal`), who submitted and decided it, and the repository and commit of the import. `status=APPROVED` with a `table` shows where an approved text came from.

### Decide one proposal

```json
{ "decision": "approve", "reason": "checked with the department" }
```

`decision` is `approve` or `reject`. A rejection needs a `reason` (at most 512 characters on one line). A refused decision writes nothing and answers `409 METADATA_PROPOSAL_CONFLICT` with one of these reasons:

| `reason` | Meaning |
|---|---|
| `STATE_CHANGED` | The catalog holds neither the value the proposal was based on nor the proposed one. Import the document again. |
| `ALREADY_DECIDED` | The proposal is no longer pending |
| `EXPIRED` | The proposal expired, or a later import replaced it with another value or reason |
| `SELF_DECISION` | The caller submitted the proposal |
| `TARGET_NOT_AVAILABLE` | The table, column or contract is not available |
| `NOT_APPLICABLE` | A rule of the direct edit refuses the value |
| `ALREADY_IN_FORCE` | A rejection, but the catalog already holds the proposed value. Approve the proposal, or change the value in the catalog first. |
| `BUSY` | Another decision of the same proposal is running |

A proposal is never stored as approved without its catalog change. When a change was written and the approval could not be stored, the proposal stays pending; approving it again completes it, as long as the catalog still holds exactly the proposed value.

### Decide many proposals

```json
{ "decision": "approve", "filter": { "sourceDocument": "orders" }, "selectionHash": null, "reason": null }
```

`filter` takes `table`, `sourceDocument`, `runId` and `kind`; without a filter all pending proposals are meant. The preview returns the number of proposals, the number per kind and the `selectionHash`. The decision sends the same body with this hash and `dryRun=false`. The hash covers the proposals with their current and proposed values, so any change since the preview answers `409 METADATA_PROPOSAL_SELECTION_CHANGED` and decides nothing.

- An approval covers names, descriptions, search terms, granularity, glossary bindings and relationships. Changes of a control or a contract are approved one by one; `needSingleApproval` counts them. A rejection covers every kind.
- Proposals the caller submitted are left out and counted in `ownProposals`.
- Of several pending proposals for one text the latest one is approved. The older ones stay pending with `STATE_CHANGED`.
- The set is worked through in parts of up to 1,000 proposals and 500 tables. The texts of a part and their approvals are stored together or not at all.
- `complete` is `false` when a proposal could not be decided. `conflictCounts` counts these per reason, `conflicts` lists the first 100. They stay pending. A rejection leaves out proposals whose value is in force and reports them as `ALREADY_IN_FORCE`.
- `503 METADATA_PROPOSALS_INTERRUPTED` means that the run stopped early. `decided` says how many decisions are stored. A new preview covers the rest.
- One filter may match up to 250,000 proposals.

Every table with a decision has an audit entry `METADATA_PROPOSAL_DECIDED` with counts, a hash of the proposal ids and no text. Every run and every preview has one entry `METADATA_PROPOSALS_BULK_DECIDED` with its counts and the `selectionHash`.

### Approved texts and other sources

An approved name, description, list of search terms, granularity or glossary binding stays whatever a synchronization brings: dbt, the HTTP API sync, OpenAPI imports and catalog imports follow the same rule. A different text of a source is not lost, the review shows it as `sourceText`. An empty value changes nothing. Texts nobody approved follow their source as before.

Only a person replaces an approved text: by approving a proposal of a later import, or with a column description in a table definition sent to the catalog API. The description then no longer counts as approved.

A record of approvals that a source brings itself has no effect. In a rolling upgrade, approve proposals only after every replica runs a version with this review: a synchronization on an older replica does not know the approvals and replaces approved texts.

The granularity is stored with the table. The search and the dataset description show it (see [Business glossary](glossary.md#search)).

## Tables and contracts

- `servers[]` needs exactly one entry whose `environment` equals the configured one. Its `schema` setting names the schema of the tables. The entry never creates a connection.
- A table is found by schema and `physicalName` (or `name`). A table that is not in the catalog is reported as `UNKNOWN_TABLE`. A name that several data sources share rejects the import (`AMBIGUOUS_TABLE`), unless `ServerDataSources` maps the server to one of them.
- `ServerDataSources` is read with the `id` of the `servers[]` entry, then its `server` name, then its `database` or `catalog`; the first match counts. A mapped document finds only tables of that data source. Similar names are never guessed.
- Each table has one contract. Several documents may describe different tables of the same schema, in one request or in several.
- A table named twice in a request rejects it (`DUPLICATE_TABLE`), and so does a table that has an active contract from a document with another `id` (`TABLE_HAS_ACTIVE_CONTRACT`). To move tables to another document, first import the old document with `status: deprecated`.
- A table or column that is missing from a document is never removed. Assertions are added and changed, not removed.

## What a field does

| Document field | Plan field | Treatment |
|---|---|---|
| `version`, `status`, `id` | `contract.*` | Applied. `retired` (kept as deprecated) and going back to a draft are proposals. A `retired` document does not create a contract. |
| `quality[]` | `assertion.<id>` | New rules and changes of other rules are applied. Every change of a stored critical rule is a proposal (see below). SQL text is documentation and never executed. |
| `businessName` | `table.displayName`, `column.displayName` | Proposal, at most 200 characters |
| `description` of a table or column | `table.description`, `column.description` | Proposal, at most 2,000 characters |
| `synonyms[]` | `table.searchTerms`, `column.searchTerms` | Proposal, at most 20 terms of 64 characters |
| `dataGranularityDescription` | `table.granularity` | Proposal, at most 2,000 characters |
| `autheris_terms` | `table.terms`, `column.terms` | Proposal: the glossary terms of the table or column |
| `autheris_logicalTable`, `autheris_tableRole`, `autheris_mainTable` | `table.logicalTable`, `table.tableRole`, `table.mainTable` | Proposal: the copies of one logical table |
| `relationships[]` | `table.relation` | Proposal in the shape of a declared relation (see below) |
| `classification` of a column | `column.classification` | Planned: a stricter value is `NOT_APPLIED`, a weaker one a proposal. A classification set by a person wins. |
| `authoritativeDefinitions[]` | none | Must be an absolute `https` link. Reported as `LINK_NOT_STORED`, because the catalog has no place for it. Never fetched. |
| `team`, `roles`, `examples`, `enum`, transformation fields | none | Ignored with a finding |

Texts are untrusted: control and invisible characters are removed and longer texts are cut. Proposals for texts, glossary bindings and relationships never change what a caller may read.

### Quality rules

The id of a rule is its `id`, or else its `name`. For a rule of a column it starts with the column: `amount.not_null`. A rule with neither is named by its definition: `amount.rule-<digest>`. Rules of one column with the same name are told apart by a digest of their definition. The position of a rule does not matter, so other rules can be added or removed without moving results. Letter case does not distinguish ids, here and in reported results. Characters other than ASCII letters, digits, `-`, `_` and `.` become `_`; the rule then also keeps the name as the document writes it.

- The plan shows the severity of a rule and a digest of its definition (type, column, name, description, metric, arguments, query, unit and thresholds). A changed rule therefore changes the `planHash`. The text of a stored rule is not returned.
- A change of a critical rule is a proposal with the reason `CRITICAL_RULE_CHANGED`, or `SEVERITY_LOWERED` when it would no longer be critical. The proposal holds both definitions.
- A stored rule that the document does not name is reported as `RULE_NOT_IN_DOCUMENT` and stays.

### Relationships

A reference is `object.property`, or `/schema/<object>/properties/<property>` with ids or names. An object the document does not describe is looked up as a table of the same schema. The proposal holds the parent table, the child table and the ordered key columns.

The target must be a table of the same request, or a table and column that the caller of the import may discover. Otherwise the item is `RELATION_TARGET_NOT_AVAILABLE`, with the same answer for a hidden and a missing target. References to other files and more than 16 key columns are `RELATION_NOT_SUPPORTED`. A relation the catalog already has is `UNCHANGED`.

## Classification

`classification` of a column takes one value, in any letter case:

| Axis | Values |
|---|---|
| Data category | `PII`, `PII_SPECIAL`, `FINANCIAL`, `CREDENTIALS` |
| Protection class | `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET` |

Any other value rejects the document. A column that has both a category and a class puts the category into `classification` and the class into `autheris_columnProtectionClass`, when it differs from the class of the table:

```yaml
schema:
  - name: customers
    customProperties:
      - { property: autheris_protectionClass, value: internal }
    properties:
      - name: email
        classification: PII
        customProperties:
          - { property: autheris_columnProtectionClass, value: confidential }
```

## Custom properties

An unknown `autheris_` key, a key at the wrong level or a value of the wrong shape rejects the document.

| Key | Level | Value and rule |
|---|---|---|
| `autheris_protectionClass` | table | Protection class. Lowering is a proposal. |
| `autheris_columnProtectionClass` | column | Protection class of a column that differs from its table. Lowering is a proposal. Another class in `classification` rejects the document. |
| `autheris_minGroupSize` | table | 1 to 1,000,000. Lowering is a proposal. |
| `autheris_nonPersonal` | table | `true` or `false`. The `description` with the reason (at most 1,000 characters) is required and shown to the reviewer. Always a proposal. |
| `autheris_requiredFilterColumns` | table | 1 to 64 column names. Removing one is a proposal. |
| `autheris_maskingRule` | column | Name of the masking rule. Replacing one is a proposal. |
| `autheris_enforcement` | contract, table | `WARN` (default) or `BLOCK`. Lowering is a proposal. |
| `autheris_resultMaxAgeMinutes` | contract | 1 to 525,600. Lengthening is a proposal. |
| `autheris_terms`, `autheris_logicalTable`, `autheris_tableRole`, `autheris_mainTable` | table; `autheris_terms` also column | Glossary bindings, without an effect on access. See [Business glossary](glossary.md#bindings). |
| `autheris_objectKind`, `autheris_indexes`, `autheris_hierarchies` | table | Informational |

Keys of other organisations are accepted only when `InformationalCustomProperties` lists the key, or a prefix that ends with `_`, `-` or `.` followed by `*`. They are never interpreted.

## Configuration

Section `Gateway:DataProducts`. A value outside its range stops the start of the gateway.

| Key | Default | Range | Description |
|---|---|---|---|
| `Environment` | empty | 64 characters | The `servers[].environment` to match. While it is empty every import is rejected. |
| `ServerDataSources` | empty | 200 entries, 256 characters | Data source name per contract server, for example `ServerDataSources:erp-prod = erp` |
| `MaxRequestBytes` | 67108864 | `MaxDocumentBytes` to 268435456 | Size of one import request |
| `MaxDocumentsPerRequest` | 50 | 1 to 50 | Documents in one request |
| `MaxDocumentBytes` | 8388608 | 1 to 33554432 | Size of one document |
| `MaxTablesPerDocument` | 2000 | 1 to 10000 | Tables in one contract |
| `MaxYamlNodesPerDocument` | 400000 | 1 to 1600000 | YAML mappings and sequences in one document. It bounds memory and time. |
| `InformationalCustomProperties` | empty | 200 entries | Accepted foreign keys, for example `acme_owner` or `acme_*` |
| `ProposalLifetimeDays` | 14 | 1 to 365 | Days after which a pending proposal expires |

Fixed limits of the YAML reader: nesting depth 24, 32,768 characters per scalar, 2,000,000 parser events, 10,000 entries per mapping or sequence. Anchors, aliases, tags, merge keys, duplicate keys and several documents in one file are refused.

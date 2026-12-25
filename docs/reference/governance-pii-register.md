# Governance Store PII Register

This register lists the columns of the governance database (`governance_base_v3` and its steps, PostgreSQL and SQL Server) that hold personal data or values that identify a person. It is the column-level inventory for data protection reviews, erasure requests and access reviews of the governance database. The architecture test `GovernancePiiRegisterTests` keeps it in sync with the schema: every listed column must exist on both engines, and every column whose name marks a personal identifier (`*_sid`, `*_sid_norm`, `*_by`, `*_by_sid`, `email`, `*_email`, `upn`, `user_key`, `user_name`, `*identifiers_json`, `*justification`) must be listed.

## Categories

| Category | Meaning |
| --- | --- |
| Identity | Direct identifier of a natural person: name, e-mail address, UPN, directory object id, SCIM keys. |
| Principal | SID or reference of a user or group that holds, requests or decides on access. Personal data when it names a user. |
| Actor | The principal that made an administrative change (`created_by`, `updated_by`, `approved_by` and similar). |
| Free text | Justifications, reasons and JSON documents that can contain personal data entered by a user or copied from a token. |

## Erasure behaviour

- **Mutable**: the row is changed or deleted through the owning API (Admin API, SCIM) or a retention sweep. Personal data leaves the store with the row.
- **Append-only**: the row is never updated in place. `AUDIT_LOG_ENTRIES` and `GRANT_RECORDS` are hash-chained and signed, `CONSENT_EVENTS` is an ordered feed, `ACCESS_PROFILE_ASSIGNMENT_DECISIONS` is the decision history of profile assignments (kept when its profile is deleted); database triggers (on PostgreSQL rules for the decision history) reject updates. Editing a row would break the tamper evidence the store exists for, so personal data in these tables is removed only by the retention purge of the whole row. An erasure request does not rewrite them; they are retained for the accountability of access decisions until the retention purge removes them.

Secrets are not personal data in this sense and are stored protected only (`datasource_secrets.ciphertext`, wrapped CDC data keys, protected webhook secrets); no clear-text secret column exists.

## Register

| Table | Columns | Category | Erasure |
| --- | --- | --- | --- |
| `IDENTITY_USERS` | `user_key`, `external_id`, `user_name`, `email`, `display_name`, `object_sid`, `immutable_id`, `upn`, `entra_object_id` | Identity | Mutable |
| `IDENTITY_GROUPS` | `display_name`, `object_sid` | Principal | Mutable |
| `IDENTITY_GROUP_MEMBERS` | `user_key` | Identity | Mutable |
| `IDENTITY_LOCKS` | `user_key` | Identity | Mutable |
| `AUDIT_LOG_ENTRIES` | `actor_sid` | Principal | Append-only |
| `AUDIT_LOG_ENTRIES` | `details_json` | Free text | Append-only |
| `GRANT_RECORDS` | `grantee_ref`, `requested_by` | Principal | Append-only |
| `GRANT_RECORDS` | `decision_json` | Free text | Append-only |
| `CONSENT_EVENTS` | `subject_id` | Principal | Append-only |
| `CONSENT_EVENTS` | `payload_json` | Free text | Append-only |
| `CONSENTS` | `grantee_sid`, `grantee_sid_norm`, `revoked_by_sid` | Principal | Mutable |
| `CONSENTS` | `revoke_reason` | Free text | Mutable |
| `CONSENT_REQUESTS` | `requester_sid`, `requested_grantee_ref`, `decided_by` | Principal | Mutable |
| `CONSENT_REQUESTS` | `business_justification`, `requester_identifiers_json`, `context_json` | Free text | Mutable |
| `APPROVAL_STEPS` | `approver_sid` | Principal | Mutable |
| `APPROVAL_STEPS` | `approver_identifiers_json`, `rejection_reason` | Free text | Mutable |
| `CONSENT_APPROVING_OWNERS` | `owner_sid`, `owner_sid_norm` | Principal | Mutable |
| `PROFILE_ASSIGNMENT_ITEMS` | `owner_sid`, `decided_by` | Principal | Mutable |
| `CATALOG_VISIBILITY_GRANTS` | `grantee_sid`, `grantee_sid_norm`, `granted_by_sid`, `revoked_by_sid` | Principal | Mutable |
| `CATALOG_VISIBILITY_GRANTS` | `revoke_reason` | Free text | Mutable |
| `ACCESS_PROFILES` | `created_by` | Actor | Mutable |
| `ACCESS_PROFILES` | `justification` | Free text | Mutable |
| `ACCESS_PROFILE_ASSIGNMENTS` | `subject`, `subject_norm` | Principal | Mutable |
| `ACCESS_PROFILE_ASSIGNMENTS` | `created_by`, `approved_by`, `rejected_by` | Actor | Mutable |
| `ACCESS_PROFILE_ASSIGNMENTS` | `justification`, `reject_reason`, `deactivated_reason` | Free text | Mutable |
| `ACCESS_PROFILE_ASSIGNMENT_DECISIONS` | `subject_norm` | Principal | Append-only |
| `ACCESS_PROFILE_ASSIGNMENT_DECISIONS` | `decided_by` | Actor | Append-only |
| `ACCESS_PROFILE_ASSIGNMENT_DECISIONS` | `reason` | Free text | Append-only |
| `GOVERNANCE_DEPUTY_RELATIONS` | `principal_ref`, `principal_lookup`, `principal_alt_lookup`, `deputy_ref`, `deputy_lookup`, `deputy_alt_lookup` | Principal | Mutable |
| `GOVERNANCE_DEPUTY_RELATIONS` | `created_by`, `updated_by` | Actor | Mutable |
| `CLOUDEVENT_SUBSCRIPTIONS` | `created_by_sid` | Principal | Mutable |
| `CLOUDEVENT_SUBSCRIPTIONS` | `created_by_groups_json`, `created_by_roles_json` | Free text | Mutable |
| `UC_PROVISIONED_PRIVILEGES` | `principal`, `principal_external_id` | Principal | Mutable |
| `USAGE_DAILY` | `user_key` | Identity | Mutable |
| `USAGE_GROUP_SET` | `group_sid` | Principal | Mutable |
| `LINEAGE_NODES` | `owner_team`, `owner_email` | Identity | Mutable |
| `GOVERNANCE_DOMAINS` | `owner_group_sid` | Principal | Mutable |
| `GOVERNANCE_DOMAINS` | `contact` | Identity | Mutable |
| `GOVERNANCE_DOMAINS` | `created_by` | Actor | Mutable |
| `DATA_PRODUCTS` | `owner_group_sid` | Principal | Mutable |
| `DATA_PRODUCTS` | `created_by`, `managed_by` | Actor | Mutable |
| `VIRTUAL_FILTERS` | `updated_by`, `approved_by_sid` | Actor | Mutable |
| `VIRTUAL_FILTER_ACCESS_PROFILES` | `updated_by` | Actor | Mutable |
| `CALLER_ATTRIBUTES` | `created_by`, `approved_by`, `updated_by` | Actor | Mutable |
| `CALLER_ATTRIBUTE_SERVICE_SETS` | `created_by`, `approved_by` | Actor | Mutable |
| `FUNCTIONAL_RIGHT_MAPPINGS` | `created_by`, `approved_by` | Actor | Mutable |
| `ACCESS_POLICY_SETTINGS` | `updated_by` | Actor | Mutable |
| `CONSENT_WORKFLOW_ROUTES` | `updated_by` | Actor | Mutable |
| `EXTERNAL_WORKFLOW_SYSTEMS` | `created_by` | Actor | Mutable |
| `GOVERNANCE_MANIFEST_PROPOSALS` | `submitted_by`, `decided_by` | Actor | Mutable |
| `GOVERNANCE_DOMAIN_TABLES` | `assigned_by` | Actor | Mutable |
| `DATA_CLASSIFICATIONS` | `updated_by` | Actor | Mutable |
| `CLASSIFICATION_MASK_RULES` | `updated_by` | Actor | Mutable |
| `COLUMN_CLASSIFICATIONS` | `assigned_by` | Actor | Mutable |
| `COLUMN_MASK_OVERRIDES` | `updated_by` | Actor | Mutable |
| `OBJECT_PROTECTION` | `updated_by` | Actor | Mutable |
| `TABLE_WRITE_POLICIES` | `updated_by` | Actor | Mutable |
| `TABLE_CATALOG_SETTINGS` | `updated_by` | Actor | Mutable |
| `COLUMN_CATALOG_SETTINGS` | `updated_by` | Actor | Mutable |
| `TABLE_TAGS` | `created_by` | Actor | Mutable |
| `CATALOG_DISCOVERY_ARTIFACTS` | `uploaded_by` | Actor | Mutable |
| `SEMANTIC_MANIFESTS` | `imported_by` | Actor | Mutable |
| `DOC_LINKS` | `created_by` | Actor | Mutable |
| `USAGE_TARIFF` | `created_by` | Actor | Mutable |
| `AUTHERIS_CDC_WATERMARKS` | `updated_by` | Actor | Mutable |
| `DATA_CONTRACTS` | `updated_by` | Actor | Mutable |
| `DATA_CONTRACT_ASSERTIONS` | `reason_code` | Free text | Mutable |
| `DATA_CONTRACT_EVALUATIONS` | `reported_by` | Actor | Mutable |
| `DATA_CONTRACT_EVALUATIONS` | `reason_code` | Free text | Mutable |
| `METADATA_IMPORT_RUNS` | `submitted_by` | Actor | Mutable |
| `METADATA_PROPOSALS` | `submitted_by`, `decided_by` | Actor | Mutable |
| `METADATA_PROPOSALS` | `reason`, `justification` | Free text | Mutable |
| `DATA_PRODUCT_INTAKE_DECISIONS` | `decided_by` | Actor | Mutable |
| `DATA_PRODUCT_INTAKE_DECISIONS` | `reason` | Free text | Mutable |
| `DATA_PRODUCT_REFRESH_REQUESTS` | `requested_by` | Actor | Mutable |
| `DATA_PRODUCT_REFRESH_REQUESTS` | `reason` | Free text | Mutable |
| `GLOSSARIES` | `updated_by` | Actor | Mutable |

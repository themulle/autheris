-- Governance schema base v3 (PostgreSQL), migration 0001 governance_base_v3.
-- One section per table group; each section is its own batch. Keep a change inside the section of its table group.

-- =====================================================================================================================
-- Section 1: Catalog metadata (platform-wide registry of catalog objects, their columns, keys, relations, overlays and change feed)
-- =====================================================================================================================

CREATE TABLE TABLES (
    id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description TEXT,
    long_description TEXT,
    doc_source TEXT,
    is_active INTEGER NOT NULL,
    data_source_type INTEGER NOT NULL DEFAULT 0,
    http_endpoint_json TEXT,
    plugin_name TEXT,
    required_filter_columns_json TEXT,
    texts_json TEXT,
    min_group_size INTEGER NULL,
    non_personal BOOLEAN NOT NULL DEFAULT FALSE,
    dbt_unique_id VARCHAR(256) NULL,
    object_kind VARCHAR(16) NOT NULL DEFAULT 'table' CONSTRAINT ck_tables_object_kind CHECK (object_kind IN ('table', 'view', 'metric_view', 'procedure', 'semantic_model')),
    metric_view_count_measure VARCHAR(128) NULL,
    source_description TEXT NULL,
    source_meta_json TEXT NULL,
    CONSTRAINT ck_tables_data_source_type CHECK (data_source_type IN (0, 1, 2, 3, 7))
);
-- The catalog is platform-scoped: tenant-scoped objects (products, semantic models) carry their owner in the reserved tenant schema.
-- The natural key is case-insensitive by design: the enforced unique key is the lower-cased triple (lookups use the same expressions).
CREATE UNIQUE INDEX ux_tables_natural_ci
    ON TABLES (LOWER(source_name), LOWER(schema_name), LOWER(table_name));

CREATE TABLE TABLE_COLUMNS (
    id TEXT PRIMARY KEY,
    table_id TEXT NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    column_name TEXT NOT NULL,
    data_type TEXT NOT NULL,
    description TEXT,
    long_description TEXT,
    doc_source TEXT,
    meta_json TEXT,
    display_name TEXT,
    texts_json TEXT,
    "collation" TEXT NULL,
    "length_semantics" TEXT NULL,
    write_protected BOOLEAN NOT NULL DEFAULT FALSE,
    ordinal INTEGER NOT NULL DEFAULT 0,
    column_role VARCHAR(16) NULL CONSTRAINT ck_table_columns_column_role CHECK (column_role IS NULL OR column_role IN ('dimension', 'measure'))
);
CREATE UNIQUE INDEX ux_table_columns_natural_ci
    ON TABLE_COLUMNS (table_id, LOWER(column_name));

CREATE TABLE POLICY_EPOCHS (
    table_id TEXT PRIMARY KEY REFERENCES TABLES (id) ON DELETE CASCADE,
    domain TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    change_version BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX ux_policy_epochs_natural_ci
    ON POLICY_EPOCHS (LOWER(domain), LOWER(schema_name), LOWER(table_name));
CREATE INDEX ix_policy_epochs_change_version
    ON POLICY_EPOCHS (change_version);

CREATE TABLE CATALOG_STATE (
    id BIGINT PRIMARY KEY CHECK (id = 1),
    structure_version BIGINT NOT NULL DEFAULT 1,
    content_version BIGINT NOT NULL DEFAULT 1,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO CATALOG_STATE (id, structure_version, content_version, updated_at)
VALUES (1, 1, 1, '1970-01-01T00:00:00Z'::timestamptz);

-- Both sides restrict (SQL Server allows only one cascade path per table); the catalog delete removes relations explicitly.
CREATE TABLE TABLE_RELATIONS (
    id TEXT PRIMARY KEY,
    parent_table_id TEXT NOT NULL REFERENCES TABLES (id),
    child_table_id TEXT NOT NULL REFERENCES TABLES (id),
    relation_name TEXT NOT NULL,
    cardinality TEXT NOT NULL,
    allow_cross_data_source BOOLEAN NOT NULL DEFAULT FALSE,
    source VARCHAR(16) NOT NULL DEFAULT 'manual' CONSTRAINT ck_table_relations_source CHECK (source IN ('manual', 'dbt')),
    CONSTRAINT ck_table_relations_cardinality CHECK (cardinality IN ('ONE_TO_MANY', 'MANY_TO_ONE', 'ONE_TO_ONE'))
);

-- Issue #151: composite-key relations. One row per ordered key pair; column names are validated on write.
CREATE UNIQUE INDEX ux_table_relations_natural
    ON TABLE_RELATIONS (parent_table_id, child_table_id, relation_name);
CREATE INDEX ix_table_relations_child ON TABLE_RELATIONS (child_table_id);

CREATE TABLE TABLE_RELATION_KEYS (
    relation_id TEXT NOT NULL REFERENCES TABLE_RELATIONS (id) ON DELETE CASCADE,
    key_ordinal INTEGER NOT NULL CHECK (key_ordinal >= 1),
    parent_column TEXT NOT NULL,
    child_column TEXT NOT NULL,
    PRIMARY KEY (relation_id, key_ordinal)
);
CREATE UNIQUE INDEX ux_table_relation_keys_parent ON TABLE_RELATION_KEYS (relation_id, parent_column);
CREATE UNIQUE INDEX ux_table_relation_keys_child ON TABLE_RELATION_KEYS (relation_id, child_column);

-- Issue #94: declared primary keys and indexes (composite, ordered, unique flag); columns referenced by TABLE_COLUMNS.id
-- (no foreign key on table_column_id: the key reader fails closed on an unresolved column, a column replacement never cascades into a key)
CREATE TABLE TABLE_PRIMARY_KEY_COLUMNS (
    table_id TEXT NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    key_ordinal INTEGER NOT NULL CHECK (key_ordinal >= 1),
    table_column_id TEXT NOT NULL,
    is_descending BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (table_id, key_ordinal)
);
CREATE UNIQUE INDEX ux_table_pk_columns_column ON TABLE_PRIMARY_KEY_COLUMNS (table_id, table_column_id);

CREATE TABLE TABLE_INDEXES (
    id TEXT PRIMARY KEY,
    table_id TEXT NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    index_name TEXT NOT NULL,
    is_unique BOOLEAN NOT NULL
);
CREATE UNIQUE INDEX ux_table_indexes_name ON TABLE_INDEXES (table_id, index_name);

CREATE TABLE TABLE_INDEX_COLUMNS (
    index_id TEXT NOT NULL REFERENCES TABLE_INDEXES (id) ON DELETE CASCADE,
    column_ordinal INTEGER NOT NULL CHECK (column_ordinal >= 1),
    table_column_id TEXT NOT NULL,
    is_descending BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (index_id, column_ordinal)
);
CREATE UNIQUE INDEX ux_table_index_columns_column ON TABLE_INDEX_COLUMNS (index_id, table_column_id);

-- Issue #111: dataset catalog tags (admin / dbt source) and visibility tier; separate from TABLES because ingestion upserts rewrite TABLES.
-- No CHECK constraints: validity is enforced on write and re-validated on read. Overlays cascade with the catalog table row.
CREATE TABLE TABLE_TAGS (
    table_id TEXT NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    source TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (table_id, tag)
);

CREATE TABLE TABLE_CATALOG_SETTINGS (
    table_id TEXT PRIMARY KEY REFERENCES TABLES (id) ON DELETE CASCADE,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    min_group_size INTEGER NULL,
    non_personal BOOLEAN NULL,
    discovery_hidden BOOLEAN NOT NULL DEFAULT FALSE,
    samples_disabled BOOLEAN NOT NULL DEFAULT FALSE
);

-- Issue #112: one validated semantic (dbt) manifest per tenant (latest version only); a save replaces the row atomically.
-- No foreign key (tenant registry rows are optional in single-tenant installs). content_hash is the SHA-256 hex of manifest_json.
CREATE TABLE SEMANTIC_MANIFESTS (
    tenant_id TEXT NOT NULL PRIMARY KEY,
    manifest_version TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    format_version INTEGER NOT NULL,
    models_count INTEGER NOT NULL,
    metrics_count INTEGER NOT NULL,
    manifest_json TEXT NOT NULL,
    imported_by TEXT NOT NULL,
    imported_at TIMESTAMPTZ NOT NULL
);

-- 0014, 0040: authorized data discovery
CREATE TABLE COLUMN_CATALOG_SETTINGS (
    table_id TEXT NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    column_name CHARACTER VARYING(256) NOT NULL,
    discovery_hidden BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (table_id, column_name)
);

-- One artifact per table and provenance, owned by the tenant that owns the table (tenant_id is never relabelled by a later upload).
CREATE TABLE CATALOG_DISCOVERY_ARTIFACTS (
    table_id TEXT NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    samples_json TEXT NULL,
    statistics_json TEXT NULL,
    content_sha256 CHARACTER(64) NOT NULL,
    uploaded_by TEXT NOT NULL,
    uploaded_at TIMESTAMPTZ NOT NULL,
    schema_version INTEGER NOT NULL,
    provenance VARCHAR(16) NOT NULL DEFAULT 'UNKNOWN',
    CONSTRAINT pk_catalog_discovery_artifacts PRIMARY KEY (table_id, provenance),
    CONSTRAINT ck_catalog_discovery_artifacts_import_no_stats CHECK (provenance <> 'IMPORT' OR statistics_json IS NULL),
    CONSTRAINT ck_catalog_discovery_artifacts_provenance CHECK (provenance IN ('UNKNOWN', 'IMPORT', 'UPLOAD'))
);

CREATE TABLE CATALOG_OBJECT_VERSIONS (
    tenant_id VARCHAR(128) NOT NULL,
    object_id VARCHAR(512) NOT NULL,
    content_hash CHAR(64) NOT NULL,
    seq BIGINT NOT NULL,
    removed BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (tenant_id, object_id)
);

CREATE TABLE CATALOG_CHANGES (
    tenant_id VARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    object_id VARCHAR(512) NOT NULL,
    kind VARCHAR(16) NOT NULL,
    changed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    CONSTRAINT ck_catalog_changes_kind CHECK (kind IN ('UPSERT', 'REMOVED'))
);
-- Retention purge predicate (the purge keeps the newest change of every tenant).
CREATE INDEX ix_catalog_changes_changed ON CATALOG_CHANGES (changed_at);

-- 0025: golden queries
CREATE TABLE golden_queries (
    id             VARCHAR(36)   NOT NULL,
    tenant_id      VARCHAR(128)  NOT NULL,
    table_id       TEXT          NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    source         VARCHAR(16)   NOT NULL,
    source_key     VARCHAR(256)  NOT NULL,
    title          VARCHAR(256)  NOT NULL,
    description    VARCHAR(2048) NULL,
    query_text     TEXT          NOT NULL,
    variables_json TEXT          NULL,
    content_hash   CHAR(64)      NOT NULL,
    updated_at     TIMESTAMPTZ   NOT NULL,
    CONSTRAINT pk_golden_queries PRIMARY KEY (id),
    CONSTRAINT ck_golden_queries_source CHECK (source IN ('DBT', 'CONFIG'))
);
CREATE UNIQUE INDEX ux_golden_queries_key
    ON golden_queries (tenant_id, table_id, source, source_key);

-- batch

-- =====================================================================================================================
-- Section 2: Documentation store (official and tenant documents, quotas, document links)
-- =====================================================================================================================

-- 0022, 0026: universal documentation store
CREATE TABLE doc_official_documents (
    app_id          VARCHAR(64)  NOT NULL,
    category        VARCHAR(32)  NOT NULL,
    doc_id          VARCHAR(128) NOT NULL,
    title           VARCHAR(200) NOT NULL,
    content         TEXT         NOT NULL,
    content_sha256  VARCHAR(64)  NOT NULL,
    byte_count      INTEGER      NOT NULL,
    metadata_json   TEXT         NULL,
    version         BIGINT       NOT NULL,
    updated_at      TIMESTAMPTZ  NOT NULL,
    deleted_at      TIMESTAMPTZ  NULL,
    discovery_hidden BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (app_id, category, doc_id),
    CONSTRAINT ck_doc_official_documents_category CHECK (category IN ('RUNBOOK', 'ARCHITECTURE', 'ADR', 'API_ENDPOINT', 'ERROR_CODE', 'CONFIGURATION', 'GUIDE'))
);
CREATE INDEX idx_doc_official_updated
    ON doc_official_documents (updated_at);

CREATE TABLE doc_tenant_documents (
    tenant_id       VARCHAR(128) NOT NULL,
    app_id          VARCHAR(64)  NOT NULL,
    category        VARCHAR(32)  NOT NULL,
    doc_id          VARCHAR(128) NOT NULL,
    title           VARCHAR(200) NOT NULL,
    content         TEXT         NOT NULL,
    content_sha256  VARCHAR(64)  NOT NULL,
    byte_count      INTEGER      NOT NULL,
    metadata_json   TEXT         NULL,
    version         BIGINT       NOT NULL,
    updated_at      TIMESTAMPTZ  NOT NULL,
    deleted_at      TIMESTAMPTZ  NULL,
    discovery_hidden BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (tenant_id, app_id, category, doc_id),
    CONSTRAINT ck_doc_tenant_documents_category CHECK (category IN ('RUNBOOK', 'ARCHITECTURE', 'ADR', 'API_ENDPOINT', 'ERROR_CODE', 'CONFIGURATION', 'GUIDE'))
);
CREATE INDEX idx_doc_tenant_updated
    ON doc_tenant_documents (updated_at);

CREATE TABLE doc_tenant_usage (
    tenant_id   VARCHAR(128) NOT NULL PRIMARY KEY,
    doc_count   INTEGER      NOT NULL,
    total_bytes BIGINT       NOT NULL,
    updated_at  TIMESTAMPTZ  NOT NULL
);

CREATE TABLE doc_links (
    tenant_id      VARCHAR(128) NOT NULL,
    link_id        UUID         NOT NULL,
    source_kind    VARCHAR(16)  NOT NULL,
    app_id         VARCHAR(64)  NOT NULL,
    category       VARCHAR(32)  NOT NULL,
    doc_id         VARCHAR(128) NOT NULL,
    doc_tenant_id  VARCHAR(128) NOT NULL,
    target_kind    VARCHAR(16)  NOT NULL,
    target_domain  VARCHAR(256) NOT NULL,
    target_schema  VARCHAR(256) NOT NULL,
    target_name    VARCHAR(256) NOT NULL,
    target_column  VARCHAR(256) NOT NULL,
    link_digest  BYTEA        NOT NULL,
    created_by     VARCHAR(256) NOT NULL,
    created_at_utc TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (link_id),
    CONSTRAINT ck_doc_links_source_kind CHECK (source_kind IN ('DOCUMENT', 'APPLICATION')),
    CONSTRAINT ck_doc_links_category CHECK (category IN ('RUNBOOK', 'ARCHITECTURE', 'ADR', 'API_ENDPOINT', 'ERROR_CODE', 'CONFIGURATION', 'GUIDE', '')),
    CONSTRAINT ck_doc_links_target_kind CHECK (target_kind IN ('TABLE', 'VIEW', 'PROCEDURE', 'COLUMN'))
);
CREATE UNIQUE INDEX ux_doc_links_source_target
    ON doc_links (tenant_id, link_digest);
CREATE INDEX idx_doc_links_source
    ON doc_links (tenant_id, source_kind, app_id, category, doc_id);
CREATE INDEX idx_doc_links_target
    ON doc_links (tenant_id, target_domain, target_schema);

-- batch

-- =====================================================================================================================
-- Section 3: Grants, permission requests and workflow
-- =====================================================================================================================

-- Grants and requests restrict the delete of their catalog table (retire flow: revoke or remove them first); their children cascade.
CREATE TABLE CONSENTS (
    id TEXT PRIMARY KEY,
    table_id TEXT REFERENCES TABLES (id),
    consent_request_id TEXT,
    effect TEXT NOT NULL,
    grantee_type TEXT NOT NULL,
    grantee_sid TEXT,
    grantee_sid_norm TEXT,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_to TIMESTAMPTZ NOT NULL,
    is_revoked INTEGER NOT NULL,
    revoked_by_sid TEXT,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT,
    tenant_id TEXT NOT NULL,
    renewal_count INTEGER NOT NULL DEFAULT 0,
    description TEXT CHECK (description IS NULL OR char_length(description) <= 2000),
    grant_record_seq BIGINT NOT NULL DEFAULT 0,
    grant_source VARCHAR(24) NOT NULL DEFAULT 'CONSENT_REQUEST',
    profile_assignment_id VARCHAR(36) NULL,
    object_pattern VARCHAR(512) NULL,
    data_source VARCHAR(128) NULL,
    column_set_mode VARCHAR(16) NOT NULL DEFAULT 'EXPLICIT',
    workflow_mode VARCHAR(16) NOT NULL DEFAULT 'INTERNAL',
    profile_item_no INTEGER NULL,
    grant_kind VARCHAR(24) NOT NULL DEFAULT 'DATA',
    approver_capacity VARCHAR(32) NULL,
    self_grant BOOLEAN NOT NULL DEFAULT FALSE,
    target_columns TEXT NULL,
    expiry_notice_stage INT NOT NULL DEFAULT 0,
    CONSTRAINT ck_consents_target CHECK ((table_id IS NOT NULL AND object_pattern IS NULL) OR (table_id IS NULL AND object_pattern IS NOT NULL)),
    CONSTRAINT ck_consents_pattern_source CHECK (object_pattern IS NULL OR data_source IS NOT NULL),
    CONSTRAINT ck_consents_column_set_mode CHECK (column_set_mode IN ('EXPLICIT', 'ALL_NON_HIDDEN')),
    CONSTRAINT ck_consents_workflow_mode CHECK (workflow_mode IN ('INTERNAL', 'EXTERNAL')),
    CONSTRAINT ck_consents_effect CHECK (effect IN ('ALLOW', 'DENY')),
    CONSTRAINT ck_consents_grantee_type CHECK (grantee_type IN ('USER', 'GROUP', 'SERVICE_PRINCIPAL')),
    CONSTRAINT ck_consents_grant_source CHECK (grant_source IN ('CONSENT_REQUEST', 'ACCESS_PROFILE', 'OWNER', 'BULK', 'DECLARATIVE', 'ACCESS_PLAN', 'SELF_GRANT')),
    CONSTRAINT ck_consents_grant_kind CHECK (grant_kind IN ('DATA', 'UNMASK', 'CATALOG')),
    CONSTRAINT ck_consents_approver_capacity CHECK (approver_capacity IS NULL OR approver_capacity IN ('DATA_OWNER', 'GOVERNANCE', 'IT_ADMIN', 'SELF_GRANT'))
);

-- indexes of the consent query. grantee_sid_norm is the upper-invariant grantee SID written by the repository
-- (case-insensitive subject match); rows without it (NULL) are always candidates, the C# filter stays authoritative.
CREATE INDEX ix_consents_tenant_table ON CONSENTS (tenant_id, table_id, is_revoked);
CREATE INDEX ix_consents_tenant_grantee ON CONSENTS (tenant_id, grantee_sid_norm, is_revoked);
-- #1790: request activation checks look up the consents of one request by equality (the partial indexes below cannot serve it).
CREATE INDEX ix_consents_request ON CONSENTS (tenant_id, consent_request_id);

-- 0051: a consent request is activated at most once per profile item and renewal generation.
-- (The OpenMetadata sync marker is shared by many sync consents and is therefore excluded.)
CREATE UNIQUE INDEX ux_consents_request_generation
    ON CONSENTS (consent_request_id, renewal_count)
    WHERE consent_request_id IS NOT NULL AND consent_request_id <> '0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19' AND profile_item_no IS NULL;
CREATE UNIQUE INDEX ux_consents_request_item_generation
    ON CONSENTS (consent_request_id, profile_item_no, renewal_count)
    WHERE consent_request_id IS NOT NULL AND consent_request_id <> '0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19' AND profile_item_no IS NOT NULL;
CREATE INDEX ix_consents_tenant_grant_source
    ON CONSENTS (tenant_id, grant_source);
CREATE INDEX ix_consents_pattern
    ON CONSENTS (tenant_id, data_source)
    WHERE object_pattern IS NOT NULL;
CREATE INDEX ix_consents_grant_kind
    ON CONSENTS (tenant_id, grant_kind, is_revoked);
-- Expiry and reminder sweeps (all tenants): only unrevoked consents are candidates.
CREATE INDEX ix_consents_expiry
    ON CONSENTS (valid_to)
    WHERE is_revoked = 0;
-- Tenant-scoped keyset paging (ORDER BY id, id > @after).
CREATE INDEX ix_consents_tenant_id
    ON CONSENTS (tenant_id, id);

CREATE TABLE CONSENT_COLUMN_RULES (
    id TEXT PRIMARY KEY,
    consent_id TEXT NOT NULL REFERENCES CONSENTS (id) ON DELETE CASCADE,
    table_column_id TEXT NOT NULL,
    column_name TEXT NOT NULL,
    access_level INTEGER NOT NULL,
    applicable_scopes TEXT NOT NULL DEFAULT '',
    CONSTRAINT ck_consent_column_rules_access_level CHECK (access_level IN (0, 1, 2, 3))
);
CREATE INDEX ix_consent_column_rules_consent ON CONSENT_COLUMN_RULES (consent_id);

CREATE TABLE CONSENT_ROW_FILTERS (
    id TEXT PRIMARY KEY,
    consent_id TEXT NOT NULL REFERENCES CONSENTS (id) ON DELETE CASCADE,
    filter_group INTEGER NOT NULL,
    table_column_id TEXT NOT NULL,
    column_name TEXT NOT NULL,
    operator TEXT NOT NULL,
    value_type TEXT NOT NULL,
    value_json TEXT NOT NULL,
    value_source TEXT NOT NULL,
    user_attribute TEXT,
    filter_type INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT ck_consent_row_filters_filter_type CHECK (filter_type IN (0, 2))
);
CREATE INDEX ix_consent_row_filters_consent ON CONSENT_ROW_FILTERS (consent_id);

-- table_id is NULL only for profile-assignment and catalog requests without a table target.
CREATE TABLE CONSENT_REQUESTS (
    id TEXT PRIMARY KEY,
    table_id TEXT NULL REFERENCES TABLES (id),
    requester_sid TEXT NOT NULL,
    requested_grantee_type TEXT NOT NULL,
    requested_grantee_ref TEXT NOT NULL,
    business_justification TEXT NOT NULL,
    status TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    requested_valid_to TIMESTAMPTZ NOT NULL,
    tenant_id TEXT NOT NULL,
    requester_identifiers_json TEXT,
    context_json TEXT,
    requested_write_rules_json TEXT NULL,
    requested_columns_json TEXT NULL,
    version INT NOT NULL DEFAULT 1,
    workflow_mode VARCHAR(16) NOT NULL DEFAULT 'INTERNAL',
    external_system_id VARCHAR(36) NULL,
    external_reference VARCHAR(256) NULL,
    requested_valid_from TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    request_kind VARCHAR(24) NOT NULL DEFAULT 'DATA',
    profile_id VARCHAR(36) NULL,
    grant_kind VARCHAR(24) NOT NULL DEFAULT 'DATA',
    target_columns TEXT NULL,
    container_kind VARCHAR(24) NULL,
    container_id VARCHAR(36) NULL,
    approver_capacity VARCHAR(32) NULL,
    self_grant BOOLEAN NOT NULL DEFAULT FALSE,
    bundle_id VARCHAR(36) NULL,
    decided_by VARCHAR(256) NULL,
    decided_at TIMESTAMPTZ NULL,
    CONSTRAINT ck_consent_requests_table CHECK (table_id IS NOT NULL OR request_kind IN ('PROFILE_ASSIGNMENT', 'CATALOG')),
    CONSTRAINT ck_consent_requests_requested_grantee_type CHECK (requested_grantee_type IN ('USER', 'GROUP', 'SERVICE_PRINCIPAL')),
    CONSTRAINT ck_consent_requests_status CHECK (status IN ('PENDING', 'PENDING_SECOND_APPROVAL', 'PENDING_EXTERNAL_APPROVAL', 'APPROVED', 'REJECTED', 'WITHDRAWN', 'EXPIRED')),
    CONSTRAINT ck_consent_requests_workflow_mode CHECK (workflow_mode IN ('INTERNAL', 'EXTERNAL')),
    CONSTRAINT ck_consent_requests_request_kind CHECK (request_kind IN ('DATA', 'PROFILE_ASSIGNMENT', 'UNMASK', 'CATALOG')),
    CONSTRAINT ck_consent_requests_grant_kind CHECK (grant_kind IN ('DATA', 'UNMASK', 'CATALOG')),
    CONSTRAINT ck_consent_requests_container_kind CHECK (container_kind IS NULL OR container_kind IN ('DOMAIN', 'DATA_PRODUCT')),
    CONSTRAINT ck_consent_requests_approver_capacity CHECK (approver_capacity IS NULL OR approver_capacity IN ('DATA_OWNER', 'GOVERNANCE', 'IT_ADMIN', 'SELF_GRANT'))
);

-- 0015, 0041, 0019
CREATE INDEX ix_consent_requests_tenant_updated
    ON CONSENT_REQUESTS (tenant_id, updated_at, id);
CREATE INDEX ix_consent_requests_requester_status
    ON CONSENT_REQUESTS (tenant_id, requester_sid, status);
CREATE INDEX ix_consent_requests_bundle
    ON CONSENT_REQUESTS (tenant_id, bundle_id);
-- Status first: serves the cross-tenant timeout sweep (status IN (...)) and the tenant inbox (status IN (...) AND tenant_id = @t).
CREATE INDEX ix_consent_requests_status
    ON CONSENT_REQUESTS (status, tenant_id);
-- #1790: an external reference names one request per tenant and external system (a retried create cannot add a second one).
CREATE UNIQUE INDEX ux_consent_requests_external_ref
    ON CONSENT_REQUESTS (tenant_id, external_system_id, external_reference)
    WHERE external_reference IS NOT NULL;

CREATE TABLE APPROVAL_STEPS (
    id TEXT PRIMARY KEY,
    consent_request_id TEXT NOT NULL REFERENCES CONSENT_REQUESTS (id) ON DELETE CASCADE,
    step_number INTEGER NOT NULL,
    approver_sid TEXT NOT NULL,
    decision TEXT NOT NULL,
    rejection_reason TEXT,
    decided_at TIMESTAMPTZ,
    approver_identifiers_json TEXT NULL,
    CONSTRAINT ck_approval_steps_decision CHECK (decision IN ('APPROVED', 'REJECTED'))
);
CREATE UNIQUE INDEX ux_approval_steps_req_step
    ON APPROVAL_STEPS (consent_request_id, step_number);

-- 0009: governed write access
CREATE TABLE CONSENT_WRITE_RULES (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    consent_id TEXT NOT NULL REFERENCES CONSENTS (id) ON DELETE CASCADE,
    operation INTEGER NOT NULL,
    row_scope INTEGER NOT NULL,
    row_filter_json TEXT NULL,
    max_rows_per_statement BIGINT NULL,
    columns_json TEXT NOT NULL,
    CONSTRAINT ck_consent_write_rules_operation CHECK (operation IN (1, 2, 3, 4))
);

-- 0015, 0050: external consent API and workflow foundation
CREATE TABLE PROFILE_ASSIGNMENT_ITEMS (
    tenant_id VARCHAR(128) NOT NULL,
    request_id VARCHAR(36) NOT NULL,
    item_no INT NOT NULL,
    object_ref VARCHAR(512) NOT NULL,
    owner_sid VARCHAR(256) NOT NULL,
    owner_decision VARCHAR(24) NOT NULL,
    decided_by VARCHAR(256) NULL,
    decided_at TIMESTAMPTZ NULL,
    PRIMARY KEY (tenant_id, request_id, item_no, owner_sid),
    CONSTRAINT ck_profile_assignment_items_owner_decision CHECK (owner_decision IN ('PENDING', 'APPROVED', 'REJECTED'))
);

CREATE TABLE CONSENT_WORKFLOW_ROUTES (
    tenant_id VARCHAR(128) NOT NULL,
    scope_kind VARCHAR(24) NOT NULL,
    scope_ref VARCHAR(256) NOT NULL,
    mode VARCHAR(16) NOT NULL,
    external_system_id VARCHAR(36) NULL,
    max_duration_days INT NOT NULL,
    request_timeout_days INT NOT NULL DEFAULT 30,
    require_resolvable_approver BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    row_version BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, scope_kind, scope_ref),
    CONSTRAINT ck_consent_workflow_routes_scope_kind CHECK (scope_kind IN ('TENANT', 'DOMAIN')),
    CONSTRAINT ck_consent_workflow_routes_mode CHECK (mode IN ('INTERNAL', 'EXTERNAL'))
);

CREATE TABLE EXTERNAL_WORKFLOW_SYSTEMS (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    name VARCHAR(256) NOT NULL,
    client_id VARCHAR(256) NOT NULL,
    webhook_url VARCHAR(2048) NOT NULL,
    webhook_secret_protected TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by VARCHAR(256) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    disabled_at TIMESTAMPTZ NULL,
    system_role VARCHAR(16) NOT NULL DEFAULT 'WORKFLOW',
    row_version BIGINT NOT NULL DEFAULT 1,
    CONSTRAINT ck_external_workflow_systems_system_role CHECK (system_role IN ('WORKFLOW', 'OBSERVER'))
);
CREATE UNIQUE INDEX ux_external_workflow_systems_tenant_client
    ON EXTERNAL_WORKFLOW_SYSTEMS (tenant_id, client_id);
CREATE INDEX ix_external_workflow_systems_tenant_role
    ON EXTERNAL_WORKFLOW_SYSTEMS (tenant_id, system_role, enabled);

-- 0018: grant row-scope entries
CREATE TABLE CONSENT_ROW_SCOPES (
    tenant_id VARCHAR(128) NOT NULL,
    consent_id TEXT NOT NULL REFERENCES CONSENTS (id) ON DELETE CASCADE,
    entry_no INTEGER NOT NULL,
    policy_name VARCHAR(256) NOT NULL,
    parameters_json TEXT NOT NULL,
    column_map_json TEXT NULL,
    uncovered VARCHAR(16) NOT NULL DEFAULT 'DENY',
    PRIMARY KEY (tenant_id, consent_id, entry_no),
    CONSTRAINT ck_consent_row_scopes_uncovered CHECK (uncovered IN ('DENY', 'SKIP'))
);
CREATE INDEX ix_consent_row_scopes_tenant_policy
    ON CONSENT_ROW_SCOPES (tenant_id, policy_name);

-- 0019: pattern grants
CREATE TABLE consent_approving_owners (
    tenant_id VARCHAR(128) NOT NULL,
    consent_id VARCHAR(128) NOT NULL REFERENCES consents(id) ON DELETE CASCADE,
    owner_sid VARCHAR(256) NOT NULL,
    owner_sid_norm VARCHAR(256) NOT NULL,
    CONSTRAINT pk_consent_approving_owners PRIMARY KEY (tenant_id, consent_id, owner_sid_norm)
);

-- 0041: unified permission requests, catalog visibility grants, purge archive and report
CREATE TABLE catalog_visibility_grants (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    container_kind VARCHAR(24) NOT NULL,
    container_id VARCHAR(36) NOT NULL,
    grantee_type VARCHAR(32) NOT NULL,
    grantee_sid VARCHAR(256) NOT NULL,
    grantee_sid_norm VARCHAR(256) NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_to TIMESTAMPTZ NULL,
    granted_by_sid VARCHAR(256) NOT NULL,
    approver_capacity VARCHAR(32) NOT NULL,
    request_id VARCHAR(36) NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_by_sid VARCHAR(256) NULL,
    revoked_at TIMESTAMPTZ NULL,
    revoke_reason VARCHAR(512) NULL,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_catalog_visibility_grants_container_kind CHECK (container_kind IN ('DOMAIN', 'DATA_PRODUCT')),
    CONSTRAINT ck_catalog_visibility_grants_grantee_type CHECK (grantee_type IN ('USER', 'GROUP', 'SERVICE_PRINCIPAL')),
    CONSTRAINT ck_catalog_visibility_grants_approver_capacity CHECK (approver_capacity IN ('DATA_OWNER', 'GOVERNANCE', 'IT_ADMIN', 'SELF_GRANT'))
);
CREATE INDEX ix_catalog_visibility_grants_grantee
    ON catalog_visibility_grants (tenant_id, grantee_sid_norm, is_revoked);
CREATE INDEX ix_catalog_visibility_grants_container
    ON catalog_visibility_grants (tenant_id, container_kind, container_id, is_revoked);

-- batch

-- =====================================================================================================================
-- Section 4: Consent event feed (per-tenant monotonic sequence, deliveries, sequence heads)
-- =====================================================================================================================

CREATE TABLE CONSENT_EVENTS (
    tenant_id VARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    id VARCHAR(36) NOT NULL,
    type VARCHAR(64) NOT NULL,
    subject_id VARCHAR(256) NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, seq)
);
-- The delivery claim joins events by id; the retention purge filters by created_at.
CREATE UNIQUE INDEX ux_consent_events_id ON CONSENT_EVENTS (id);
CREATE INDEX ix_consent_events_created ON CONSENT_EVENTS (created_at);

CREATE TABLE CONSENT_EVENT_DELIVERIES (
    event_id VARCHAR(36) NOT NULL,
    external_system_id VARCHAR(36) NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    delivered_at TIMESTAMPTZ NULL,
    dead_lettered_at TIMESTAMPTZ NULL,
    lease_owner VARCHAR(128) NULL,
    lease_until TIMESTAMPTZ NULL,
    PRIMARY KEY (event_id, external_system_id)
);
-- The dispatcher claim: open deliveries ordered by next_attempt_at.
CREATE INDEX ix_consent_event_deliveries_due
    ON CONSENT_EVENT_DELIVERIES (next_attempt_at)
    WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;

-- The per-tenant sequence head of CONSENT_EVENTS: the next event takes last_seq + 1, so the sequence never restarts after the retention
-- purge removed every event of a tenant. Keep the row when a tenant's events are deleted, so a reused tenant id continues the sequence.
CREATE TABLE consent_event_heads (
    tenant_id VARCHAR(128) NOT NULL PRIMARY KEY,
    last_seq BIGINT NOT NULL CHECK (last_seq >= 0),
    updated_at TIMESTAMPTZ NOT NULL
);

-- batch

-- =====================================================================================================================
-- Section 5: Grant ledger (signed, hash-chained per-tenant grant records), purge archive and report
-- =====================================================================================================================

CREATE TABLE GRANT_RECORDS (
    tenant_id VARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    id VARCHAR(36) NOT NULL,
    record_type VARCHAR(24) NOT NULL,
    consent_id VARCHAR(36) NULL,
    request_id VARCHAR(36) NULL,
    grant_source VARCHAR(24) NOT NULL,
    profile_assignment_id VARCHAR(36) NULL,
    grantee_type VARCHAR(32) NOT NULL,
    grantee_ref VARCHAR(256) NOT NULL,
    object_id VARCHAR(512) NOT NULL,
    scope_json TEXT NOT NULL,
    valid_from TIMESTAMPTZ NULL,
    valid_until TIMESTAMPTZ NULL,
    requested_by VARCHAR(256) NOT NULL,
    decision_json TEXT NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    record_hash CHAR(64) NOT NULL,
    signature TEXT NOT NULL,
    key_id VARCHAR(64) NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    CONSTRAINT ck_grant_records_record_type CHECK (record_type IN ('ISSUED', 'RENEWED', 'REVOKED', 'EXPIRED', 'REJECTED', 'REQUEST_EXPIRED')),
    CONSTRAINT ck_grant_records_grant_source CHECK (grant_source IN ('CONSENT_REQUEST', 'ACCESS_PROFILE', 'OWNER', 'BULK', 'DECLARATIVE', 'ACCESS_PLAN', 'SELF_GRANT'))
);
-- Per-consent chain reads and the "expired without EXPIRED record" anti-join of the expiry sweep.
CREATE INDEX ix_grant_records_consent ON GRANT_RECORDS (tenant_id, consent_id, record_type);

CREATE TABLE GRANT_RECORD_HEADS (
    tenant_id VARCHAR(128) NOT NULL PRIMARY KEY,
    last_seq BIGINT NOT NULL,
    last_hash CHAR(64) NOT NULL
);

CREATE TABLE migration_purge_report (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    step VARCHAR(64) NOT NULL,
    table_name VARCHAR(128) NOT NULL,
    row_count BIGINT NOT NULL,
    ledger_head_hash VARCHAR(128) NULL,
    purged_at TIMESTAMPTZ NOT NULL,
    audited_at TIMESTAMPTZ NULL
);
CREATE INDEX ix_migration_purge_report_step
    ON migration_purge_report (step, audited_at);

CREATE TABLE grant_record_heads_archive (
    tenant_id VARCHAR(128) NOT NULL,
    last_seq BIGINT NOT NULL,
    last_hash CHAR(64) NOT NULL,
    archived_at TIMESTAMPTZ NOT NULL,
    step VARCHAR(64) NOT NULL,
    PRIMARY KEY (step, tenant_id)
);

-- batch

-- =====================================================================================================================
-- Section 6: Access profiles, row policies, caller attributes, access policy settings and functional rights
-- =====================================================================================================================

-- Virtual filters (docs/plans/2026-10-08-umsetzungsplan-virtuelle-filter.md, phase 2)
CREATE TABLE VIRTUAL_FILTERS (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    source TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    managed_path TEXT,
    managed_commit TEXT,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL,
    parameters_json TEXT NULL,
    evaluation_mode VARCHAR(32) NOT NULL DEFAULT 'LIVE',
    key_set_max_age_seconds INTEGER NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    approved_by_sid VARCHAR(256) NULL,
    approved_at TIMESTAMPTZ NULL,
    key_set_max_keys INTEGER NULL,
    UNIQUE (tenant_id, name),
    CONSTRAINT ck_virtual_filters_evaluation_mode CHECK (evaluation_mode IN ('LIVE', 'KEY_SET')),
    CONSTRAINT ck_virtual_filters_status CHECK (status IN ('ACTIVE', 'REJECTED'))
);

CREATE TABLE VIRTUAL_FILTER_ACCESS_PROFILES (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    managed_path TEXT,
    managed_commit TEXT,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE access_profiles (
    profile_id VARCHAR(128) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    name VARCHAR(256) NOT NULL,
    justification TEXT NULL,
    created_by VARCHAR(256) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    valid_to TIMESTAMPTZ NULL,
    row_scope_json TEXT NULL,
    CONSTRAINT pk_access_profiles PRIMARY KEY (tenant_id, profile_id)
);

CREATE TABLE access_profile_assignments (
    profile_id VARCHAR(128) NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    subject VARCHAR(256) NOT NULL,
    subject_type VARCHAR(32) NOT NULL DEFAULT 'USER',
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NULL,
    subject_norm VARCHAR(256) NOT NULL,
    created_by VARCHAR(256) NULL,
    approved_by VARCHAR(256) NULL,
    approved_at TIMESTAMPTZ NULL,
    justification TEXT NULL,
    kind VARCHAR(32) NOT NULL DEFAULT 'STANDARD',
    renewal_count INTEGER NOT NULL DEFAULT 0,
    deactivated_reason VARCHAR(64) NULL,
    assignment_id UUID NOT NULL,
    status VARCHAR(16) NOT NULL,
    rejected_by VARCHAR(256) NULL,
    rejected_at TIMESTAMPTZ NULL,
    reject_reason VARCHAR(512) NULL,
    CONSTRAINT pk_access_profile_assignments PRIMARY KEY (tenant_id, profile_id, subject_type, subject_norm),
    CONSTRAINT fk_profile_assignments_profile FOREIGN KEY (tenant_id, profile_id)
        REFERENCES access_profiles (tenant_id, profile_id) ON DELETE CASCADE,
    CONSTRAINT ck_access_profile_assignments_status CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
    CONSTRAINT ck_access_profile_assignments_subject_type CHECK (subject_type IN ('USER', 'GROUP', 'ROLE')),
    CONSTRAINT ck_access_profile_assignments_kind CHECK (kind IN ('STANDARD'))
);
CREATE INDEX ix_access_profile_assignments_subject
    ON access_profile_assignments(tenant_id, subject_type, subject_norm);
CREATE INDEX ix_access_profile_assignments_status ON access_profile_assignments (tenant_id, status);
CREATE UNIQUE INDEX ux_access_profile_assignments_id ON access_profile_assignments (tenant_id, assignment_id);

-- #1790: append-only history of assignment decisions (approve, reject, renew), written in the decision transaction, so a decision
-- survives a re-request that replaces the assignment row.
CREATE TABLE access_profile_assignment_decisions (
    decision_id UUID NOT NULL,
    tenant_id VARCHAR(64) NOT NULL,
    assignment_id UUID NOT NULL,
    profile_id VARCHAR(128) NOT NULL,
    subject_type VARCHAR(32) NOT NULL,
    subject_norm VARCHAR(256) NOT NULL,
    decision VARCHAR(16) NOT NULL,
    decided_by VARCHAR(256) NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL,
    reason VARCHAR(512) NULL,
    CONSTRAINT pk_access_profile_assignment_decisions PRIMARY KEY (tenant_id, decision_id),
    CONSTRAINT fk_profile_assignment_decisions_profile FOREIGN KEY (tenant_id, profile_id)
        REFERENCES access_profiles (tenant_id, profile_id) ON DELETE CASCADE,
    CONSTRAINT ck_access_profile_assignment_decisions_decision CHECK (decision IN ('APPROVED', 'REJECTED', 'RENEWED')),
    CONSTRAINT ck_access_profile_assignment_decisions_subject_type CHECK (subject_type IN ('USER', 'GROUP', 'ROLE'))
);
CREATE INDEX ix_access_profile_assignment_decisions_assignment
    ON access_profile_assignment_decisions (tenant_id, assignment_id, decided_at);

CREATE TABLE VIRTUAL_FILTER_GENERATION (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation BIGINT NOT NULL
);
INSERT INTO VIRTUAL_FILTER_GENERATION (id, generation) VALUES (1, 1);

-- Issue #129: caller attribute registry (four-eyes, draft beside the active row), service sets and one generation counter
CREATE TABLE CALLER_ATTRIBUTES (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    name TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    status INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    updated_by TEXT,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE CALLER_ATTRIBUTE_SERVICE_SETS (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    application_id TEXT NOT NULL,
    attribute_name TEXT NOT NULL,
    values_json TEXT NOT NULL,
    values_hash TEXT NOT NULL,
    status INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    approved_by TEXT,
    approved_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, application_id, attribute_name)
);

CREATE TABLE CALLER_ATTRIBUTE_GENERATION (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation BIGINT NOT NULL
);
INSERT INTO CALLER_ATTRIBUTE_GENERATION (id, generation) VALUES (1, 1);

CREATE TABLE FUNCTIONAL_RIGHT_MAPPINGS (
    tenant_id VARCHAR(64) NOT NULL,
    realm_id VARCHAR(64) NOT NULL,
    group_or_role VARCHAR(128) NOT NULL,
    functional_right VARCHAR(64) NOT NULL,
    approved_by VARCHAR(128) NULL,
    approved_at TIMESTAMP WITH TIME ZONE NULL,
    recert_class VARCHAR(32) NOT NULL DEFAULT 'Standard',
    created_by VARCHAR(128) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, group_or_role, functional_right)
);

-- 0031: access profile items and classification access
CREATE TABLE access_profile_items (
    tenant_id VARCHAR(64) NOT NULL,
    profile_id VARCHAR(128) NOT NULL,
    item_no INTEGER NOT NULL,
    object_ref VARCHAR(512) NOT NULL,
    CONSTRAINT pk_access_profile_items PRIMARY KEY (tenant_id, profile_id, item_no),
    CONSTRAINT fk_access_profile_items_profile FOREIGN KEY (tenant_id, profile_id)
        REFERENCES access_profiles (tenant_id, profile_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ux_access_profile_items_ref
    ON access_profile_items (tenant_id, profile_id, object_ref);

CREATE TABLE access_profile_classification_access (
    tenant_id VARCHAR(64) NOT NULL,
    profile_id VARCHAR(128) NOT NULL,
    code VARCHAR(64) NOT NULL,
    access_level SMALLINT NOT NULL,
    CONSTRAINT pk_access_profile_classification_access PRIMARY KEY (tenant_id, profile_id, code),
    CONSTRAINT fk_access_profile_classification_access_profile FOREIGN KEY (tenant_id, profile_id)
        REFERENCES access_profiles (tenant_id, profile_id) ON DELETE CASCADE,
    CONSTRAINT ck_access_profile_classification_access_level CHECK (access_level IN (0, 1, 2))
);

CREATE TABLE access_policy_settings (
    tenant_id VARCHAR(128) NOT NULL,
    settings_json TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_access_policy_settings PRIMARY KEY (tenant_id)
);

CREATE TABLE governance_epochs (
    tenant_id VARCHAR(128) NOT NULL,
    epoch BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_governance_epochs PRIMARY KEY (tenant_id)
);

-- 0049: table-level write policies
CREATE TABLE table_write_policies (
    tenant_id VARCHAR(128) NOT NULL,
    table_id VARCHAR(128) NOT NULL REFERENCES TABLES (id),
    mode VARCHAR(32) NOT NULL,
    allowed_operations_json TEXT NOT NULL,
    writable_columns_json TEXT NULL,
    require_pk_predicate BOOLEAN NOT NULL,
    require_row_filter BOOLEAN NOT NULL,
    max_rows_per_statement BIGINT NULL,
    server_stamped_columns_json TEXT NULL,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, table_id),
    CONSTRAINT ck_table_write_policies_mode CHECK (mode IN ('READ_ONLY', 'BOUNDED_SINGLE_TABLE', 'FULL'))
);
CREATE INDEX ix_table_write_policies_tenant_mode
    ON table_write_policies (tenant_id, mode);

-- batch

-- =====================================================================================================================
-- Section 7: Classification, masking, governance domains and object protection
-- =====================================================================================================================

-- 0020, 0044: data classifications and masking
CREATE TABLE data_classifications (
    scope VARCHAR(64) NOT NULL,
    code VARCHAR(64) NOT NULL,
    display_name VARCHAR(256) NOT NULL,
    description VARCHAR(1024) NULL,
    parent_code VARCHAR(64) NULL,
    restriction_rank SMALLINT NOT NULL,
    is_active BOOLEAN NOT NULL,
    version INTEGER NOT NULL,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_data_classifications PRIMARY KEY (scope, code),
    CONSTRAINT ck_data_classifications_rank CHECK (restriction_rank >= 0 AND restriction_rank <= 100)
);
INSERT INTO data_classifications (scope, code, display_name, description, parent_code, restriction_rank, is_active, version, updated_by, updated_at)
VALUES
    ('*', 'PUBLIC', 'Public', 'Public non-sensitive data', NULL, 0, TRUE, 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'CONFIDENTIAL', 'Confidential', 'Internal confidential business data', NULL, 20, TRUE, 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'FINANCIAL', 'Financial', 'Financial and payment information', NULL, 30, TRUE, 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'PII', 'Personal Data (PII)', 'Personally identifiable information', NULL, 40, TRUE, 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'PII_SPECIAL', 'Special Category PII', 'Special category personal data requiring four-eyes approval', 'PII', 60, TRUE, 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'CREDENTIALS', 'Credentials & Secrets', 'Authentication secrets, keys, and tokens (never clearable)', NULL, 90, TRUE, 1, 'system:migration-0020', CURRENT_TIMESTAMP);

CREATE TABLE classification_mask_rules (
    scope VARCHAR(64) NOT NULL,
    code VARCHAR(64) NOT NULL,
    mask_function VARCHAR(32) NOT NULL,
    params_json TEXT NULL,
    key_ref VARCHAR(128) NULL,
    catalog_text VARCHAR(8) NOT NULL DEFAULT 'VISIBLE',
    version INTEGER NOT NULL,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_classification_mask_rules PRIMARY KEY (scope, code),
    CONSTRAINT ck_classification_mask_rules_catalog_text CHECK (catalog_text IN ('VISIBLE', 'HIDDEN'))
);
INSERT INTO classification_mask_rules (scope, code, mask_function, params_json, key_ref, catalog_text, version, updated_by, updated_at)
VALUES
    ('*', 'CONFIDENTIAL', 'TYPE_SAFE_REDACT', '{"constant":"***"}', NULL, 'VISIBLE', 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'FINANCIAL', 'TYPE_SAFE_REDACT', '{"constant":"***"}', NULL, 'VISIBLE', 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'PII', 'TYPE_SAFE_REDACT', '{"constant":"***"}', NULL, 'VISIBLE', 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'PII_SPECIAL', 'TYPE_SAFE_REDACT', '{"constant":"***"}', NULL, 'VISIBLE', 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', 'CREDENTIALS', 'TYPE_SAFE_REDACT', '{"constant":"***"}', NULL, 'VISIBLE', 1, 'system:migration-0020', CURRENT_TIMESTAMP),
    ('*', '_DEFAULT', 'TYPE_SAFE_REDACT', '{"constant":"***"}', NULL, 'VISIBLE', 1, 'system:migration-0020', CURRENT_TIMESTAMP);

CREATE TABLE column_classifications (
    scope VARCHAR(64) NOT NULL,
    table_column_id TEXT NOT NULL REFERENCES table_columns(id) ON DELETE CASCADE,
    code VARCHAR(64) NOT NULL,
    source VARCHAR(16) NOT NULL,
    assigned_by VARCHAR(256) NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_column_classifications PRIMARY KEY (scope, table_column_id, code),
    CONSTRAINT ck_column_classifications_source CHECK (source IN ('ADMIN', 'OWNER', 'PROPOSAL', 'INGESTION'))
);
CREATE INDEX ix_column_classifications_col
    ON column_classifications (table_column_id);

CREATE TABLE column_mask_overrides (
    id UUID NOT NULL,
    scope VARCHAR(64) NOT NULL,
    table_column_id TEXT NOT NULL REFERENCES table_columns(id) ON DELETE CASCADE,
    code VARCHAR(64) NULL,
    mask_function VARCHAR(32) NOT NULL,
    params_json TEXT NULL,
    key_ref VARCHAR(128) NULL,
    catalog_text VARCHAR(8) NOT NULL DEFAULT 'VISIBLE',
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_column_mask_overrides PRIMARY KEY (id),
    CONSTRAINT ck_column_mask_overrides_catalog_text CHECK (catalog_text IN ('VISIBLE', 'HIDDEN'))
);
CREATE UNIQUE INDEX ux_column_mask_overrides_code
    ON column_mask_overrides (scope, table_column_id, code)
    WHERE code IS NOT NULL;
CREATE UNIQUE INDEX ux_column_mask_overrides_all
    ON column_mask_overrides (scope, table_column_id)
    WHERE code IS NULL;

-- 0036: governance domains and object protection
CREATE TABLE governance_domains (
    tenant_id VARCHAR(128) NOT NULL,
    id VARCHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description VARCHAR(1024) NULL,
    contact VARCHAR(256) NULL,
    owner_group_sid VARCHAR(184) NULL,
    default_class VARCHAR(16) NULL,
    visibility VARCHAR(16) NOT NULL,
    is_system BOOLEAN NOT NULL,
    version INTEGER NOT NULL,
    created_by VARCHAR(256) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_governance_domains PRIMARY KEY (tenant_id, id),
    CONSTRAINT ck_governance_domains_default_class CHECK (default_class IS NULL OR default_class IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET')),
    CONSTRAINT ck_governance_domains_visibility CHECK (visibility IN ('OPEN', 'ON_REQUEST'))
);
CREATE UNIQUE INDEX ux_governance_domains_name
    ON governance_domains (tenant_id, name);

CREATE TABLE governance_domain_tables (
    tenant_id VARCHAR(128) NOT NULL,
    table_id VARCHAR(128) NOT NULL REFERENCES TABLES (id) ON DELETE CASCADE,
    domain_id VARCHAR(36) NOT NULL,
    assigned_by VARCHAR(256) NOT NULL,
    assigned_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_governance_domain_tables PRIMARY KEY (tenant_id, table_id),
    CONSTRAINT fk_governance_domain_tables_domain FOREIGN KEY (tenant_id, domain_id)
        REFERENCES governance_domains (tenant_id, id)
);
CREATE INDEX ix_governance_domain_tables_domain
    ON governance_domain_tables (tenant_id, domain_id);

CREATE TABLE object_protection (
    tenant_id VARCHAR(128) NOT NULL,
    table_id VARCHAR(128) NOT NULL REFERENCES TABLES (id),
    column_name VARCHAR(256) NOT NULL,
    protection_class VARCHAR(16) NULL,
    mask_category VARCHAR(64) NULL,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    source VARCHAR(16) NOT NULL DEFAULT 'ADMIN',
    CONSTRAINT pk_object_protection PRIMARY KEY (tenant_id, table_id, column_name),
    CONSTRAINT ck_object_protection_class CHECK (protection_class IS NULL OR protection_class IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET')),
    CONSTRAINT ck_object_protection_mask_category CHECK (mask_category IS NULL OR UPPER(mask_category) <> 'PUBLIC'),
    CONSTRAINT ck_object_protection_source CHECK (source IN ('ADMIN', 'OWNER', 'PROPOSAL', 'INGESTION'))
);

-- batch

-- =====================================================================================================================
-- Section 8: Data products, procedures, deputy relations and manifest proposals
-- =====================================================================================================================

-- 0028, 0039, 0059: data products
CREATE TABLE data_products (
    tenant_id          VARCHAR(128)   NOT NULL,
    product_schema     VARCHAR(64)    NOT NULL,
    product_name       VARCHAR(64)    NOT NULL,
    id                 VARCHAR(36)    NOT NULL,
    kind               VARCHAR(16)    NOT NULL,
    definition         TEXT           NOT NULL,
    definition_hash    VARCHAR(64)    NOT NULL,
    base_objects_json  TEXT           NOT NULL,
    columns_json       TEXT           NOT NULL,
    created_by         VARCHAR(256)   NOT NULL,
    authority          VARCHAR(32)    NOT NULL,
    status             VARCHAR(16)    NOT NULL,
    managed_by         VARCHAR(64)    NULL,
    load_json          TEXT           NOT NULL,
    limits_json        TEXT           NOT NULL,
    description        VARCHAR(1000)  NULL,
    version            INTEGER        NOT NULL,
    created_at         TIMESTAMPTZ    NOT NULL,
    updated_at         TIMESTAMPTZ    NOT NULL,
    owner_group_sid    VARCHAR(184)   NULL,
    default_class      VARCHAR(16)    NULL,
    visibility         VARCHAR(16)    NOT NULL DEFAULT 'ON_REQUEST',
    source_meta_json   TEXT           NULL,
    PRIMARY KEY (tenant_id, product_schema, product_name),
    CONSTRAINT ck_data_products_kind CHECK (kind IN ('VIEW', 'PROCEDURE', 'SEMANTIC_MODEL')),
    CONSTRAINT ck_data_products_authority CHECK (authority IN ('BASE_OWNER', 'DATA_PRODUCT_ADMIN', 'GIT_SYNC')),
    CONSTRAINT ck_data_products_status CHECK (status IN ('ACTIVE', 'STALE', 'INVALID', 'RETIRED')),
    CONSTRAINT ck_data_products_default_class CHECK (default_class IS NULL OR default_class IN ('PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'SECRET')),
    CONSTRAINT ck_data_products_visibility CHECK (visibility IN ('OPEN', 'ON_REQUEST'))
);
CREATE UNIQUE INDEX uq_data_products_tenant_id
    ON data_products (tenant_id, id);

CREATE TABLE data_product_versions (
    tenant_id          VARCHAR(128)   NOT NULL,
    product_id         VARCHAR(36)    NOT NULL,
    version            INTEGER        NOT NULL,
    definition_hash    VARCHAR(64)    NOT NULL,
    definition         TEXT           NOT NULL,
    author             VARCHAR(256)   NOT NULL,
    authority          VARCHAR(32)    NOT NULL,
    created_at         TIMESTAMPTZ    NOT NULL,
    PRIMARY KEY (tenant_id, product_id, version),
    CONSTRAINT ck_data_product_versions_authority CHECK (authority IN ('BASE_OWNER', 'DATA_PRODUCT_ADMIN', 'GIT_SYNC'))
);

-- 0046: declarative manifest proposals
CREATE TABLE governance_manifest_proposals (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    scope_name VARCHAR(128) NOT NULL,
    submitted_by VARCHAR(256) NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL,
    manifest_json TEXT NOT NULL,
    diff_json TEXT NOT NULL,
    state_hash VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL,
    decided_by VARCHAR(256) NULL,
    decided_at TIMESTAMPTZ NULL,
    reject_reason VARCHAR(512) NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_governance_manifest_proposals_status CHECK (status IN ('PENDING', 'CONFIRMED', 'REJECTED', 'EXPIRED', 'SUPERSEDED'))
);
CREATE INDEX ix_governance_manifest_proposals_scope
    ON governance_manifest_proposals (tenant_id, scope_name, status);
CREATE INDEX ix_governance_manifest_proposals_expiry
    ON governance_manifest_proposals (status, expires_at);
-- Retention purge predicate (every status).
CREATE INDEX ix_governance_manifest_proposals_expires
    ON governance_manifest_proposals (expires_at);

-- 0048: externally sourced deputy relations
CREATE TABLE governance_deputy_relations (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id VARCHAR(128) NOT NULL,
    source VARCHAR(64) NOT NULL,
    external_id VARCHAR(256) NOT NULL,
    principal_ref VARCHAR(256) NOT NULL,
    principal_lookup VARCHAR(256) NOT NULL,
    principal_alt_lookup VARCHAR(256) NULL,
    deputy_ref VARCHAR(256) NOT NULL,
    deputy_lookup VARCHAR(256) NOT NULL,
    deputy_alt_lookup VARCHAR(256) NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_to TIMESTAMPTZ NOT NULL,
    created_by VARCHAR(256) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_by VARCHAR(256) NULL,
    updated_at TIMESTAMPTZ NULL
);
CREATE UNIQUE INDEX ux_governance_deputy_relations_external
    ON governance_deputy_relations (tenant_id, source, external_id);
CREATE INDEX ix_governance_deputy_relations_deputy
    ON governance_deputy_relations (tenant_id, deputy_lookup, valid_to);
CREATE INDEX ix_governance_deputy_relations_deputy_alt
    ON governance_deputy_relations (tenant_id, deputy_alt_lookup, valid_to);
CREATE INDEX ix_governance_deputy_relations_principal
    ON governance_deputy_relations (tenant_id, principal_lookup);

-- 0055: Git-synced procedure declarations
CREATE TABLE procedure_definitions (
    tenant_id VARCHAR(128) NOT NULL,
    name VARCHAR(128) NOT NULL,
    yaml_content TEXT NOT NULL,
    yaml_hash VARCHAR(64) NOT NULL,
    ddl_hash VARCHAR(128) NULL,
    product_schema VARCHAR(128) NOT NULL,
    product_name VARCHAR(128) NOT NULL,
    procedure_name VARCHAR(256) NOT NULL,
    data_source VARCHAR(128) NOT NULL,
    origin VARCHAR(32) NOT NULL,
    state VARCHAR(32) NOT NULL,
    commit_sha VARCHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, name),
    CONSTRAINT ck_procedure_definitions_origin CHECK (origin IN ('GIT')),
    CONSTRAINT ck_procedure_definitions_state CHECK (state IN ('ACTIVE', 'RETIRED'))
);
CREATE INDEX ix_procedure_definitions_state
    ON procedure_definitions (state, updated_at);
CREATE INDEX ix_procedure_definitions_product
    ON procedure_definitions (tenant_id, product_schema, product_name);

-- batch

-- =====================================================================================================================
-- Section 9: Identity (SCIM users, groups, memberships, locks, realm sync) and tenant registry
-- =====================================================================================================================

-- CR-ADG-31: tenant registry (grouped by NFKC + upper-case key; collided = 1 denies every spelling of the group)
CREATE TABLE TENANT_REGISTRY (
    normalized_key TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    collided INTEGER NOT NULL DEFAULT 0,
    first_seen_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IDENTITY_USERS (
    tenant_id VARCHAR(64) NOT NULL,
    realm_id VARCHAR(64) NOT NULL,
    user_key VARCHAR(128) NOT NULL,
    external_id VARCHAR(128) NOT NULL,
    user_name VARCHAR(256) NOT NULL,
    email VARCHAR(256),
    display_name VARCHAR(256),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    deactivated_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    object_sid VARCHAR(184) NULL,
    immutable_id VARCHAR(128) NULL,
    upn VARCHAR(256) NULL,
    entra_object_id VARCHAR(64) NULL,
    PRIMARY KEY (tenant_id, realm_id, user_key)
);
CREATE UNIQUE INDEX UX_IDENTITY_USERS_EXT ON IDENTITY_USERS (tenant_id, realm_id, external_id);
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_object_sid
    ON IDENTITY_USERS (tenant_id, realm_id, object_sid)
    WHERE object_sid IS NOT NULL;
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_immutable_id
    ON IDENTITY_USERS (tenant_id, realm_id, immutable_id)
    WHERE immutable_id IS NOT NULL;
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_entra_oid
    ON IDENTITY_USERS (tenant_id, realm_id, entra_object_id)
    WHERE entra_object_id IS NOT NULL;
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_upn
    ON IDENTITY_USERS (tenant_id, realm_id, upn)
    WHERE upn IS NOT NULL;

CREATE TABLE IDENTITY_GROUPS (
    tenant_id VARCHAR(64) NOT NULL,
    realm_id VARCHAR(64) NOT NULL,
    group_id VARCHAR(128) NOT NULL,
    external_id VARCHAR(128) NOT NULL,
    display_name VARCHAR(256) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
    object_sid VARCHAR(184) NULL,
    PRIMARY KEY (tenant_id, realm_id, group_id)
);
CREATE UNIQUE INDEX UX_IDENTITY_GROUPS_EXT ON IDENTITY_GROUPS (tenant_id, realm_id, external_id);
CREATE UNIQUE INDEX ix_identity_groups_tenant_realm_object_sid
    ON IDENTITY_GROUPS (tenant_id, realm_id, object_sid)
    WHERE object_sid IS NOT NULL;

CREATE TABLE IDENTITY_GROUP_MEMBERS (
    tenant_id VARCHAR(64) NOT NULL,
    realm_id VARCHAR(64) NOT NULL,
    group_id VARCHAR(128) NOT NULL,
    user_key VARCHAR(128) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, group_id, user_key)
);
CREATE INDEX IX_IDENTITY_GROUP_MEMBERS_USER ON IDENTITY_GROUP_MEMBERS (tenant_id, realm_id, user_key);

CREATE TABLE IDENTITY_LOCKS (
    tenant_id VARCHAR(64) NOT NULL,
    realm_id VARCHAR(64) NOT NULL,
    user_key VARCHAR(128) NOT NULL,
    reason VARCHAR(256) NOT NULL,
    source VARCHAR(64) NOT NULL,
    locked_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, user_key)
);

-- 0013: hybrid AD / Entra correlation
CREATE TABLE IDENTITY_GROUP_NESTING (
    tenant_id VARCHAR(128) NOT NULL,
    realm_id VARCHAR(128) NOT NULL,
    parent_group_id VARCHAR(128) NOT NULL,
    child_group_id VARCHAR(128) NOT NULL,
    PRIMARY KEY (tenant_id, realm_id, parent_group_id, child_group_id)
);
CREATE INDEX ix_identity_group_nesting_child
    ON IDENTITY_GROUP_NESTING (tenant_id, realm_id, child_group_id);

CREATE TABLE SCIM_REALM_SYNC_STATE (
    tenant_id VARCHAR(128) NOT NULL,
    realm_id VARCHAR(128) NOT NULL,
    last_contact_at TIMESTAMPTZ NULL,
    last_write_at TIMESTAMPTZ NULL,
    deprovision_epoch BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, realm_id)
);

-- batch

-- =====================================================================================================================
-- Section 10: Events: webhook outbox, CloudEvent subscriptions and CDC streams
-- =====================================================================================================================

-- durable webhook outbox (all times are Unix milliseconds)
CREATE TABLE WEBHOOK_OUTBOX (
    id TEXT PRIMARY KEY,
    source INTEGER NOT NULL,
    subscription_id TEXT NOT NULL,
    owner_tenant_id TEXT NULL,
    event_tenant_id TEXT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    event_source TEXT NOT NULL,
    event_time_ms BIGINT NOT NULL,
    payload_json TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    max_attempts INTEGER NOT NULL,
    state INTEGER NOT NULL,
    next_attempt_ms BIGINT NOT NULL,
    lease_until_ms BIGINT NULL,
    lease_owner TEXT NULL,
    last_status_code INTEGER NULL,
    last_error_code TEXT NULL,
    created_ms BIGINT NOT NULL,
    updated_ms BIGINT NOT NULL,
    CONSTRAINT ck_webhook_outbox_source CHECK (source IN (0, 1)),
    CONSTRAINT ck_webhook_outbox_state CHECK (state IN (0, 1, 2, 3))
);
CREATE UNIQUE INDEX ux_webhook_outbox_dedupe ON WEBHOOK_OUTBOX (source, subscription_id, event_id);
CREATE INDEX ix_webhook_outbox_due ON WEBHOOK_OUTBOX (state, next_attempt_ms);
CREATE INDEX ix_webhook_outbox_lease ON WEBHOOK_OUTBOX (state, lease_until_ms);
CREATE INDEX ix_webhook_outbox_owner ON WEBHOOK_OUTBOX (owner_tenant_id, state);
CREATE INDEX ix_webhook_outbox_purge ON WEBHOOK_OUTBOX (state, updated_ms);

-- durable, fenced CDC watermarks
CREATE TABLE autheris_cdc_watermarks (
    source TEXT NOT NULL,
    domain_name TEXT NOT NULL,
    schema_name TEXT NOT NULL,
    table_name TEXT NOT NULL,
    watermark BIGINT NOT NULL,
    fencing_token BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    updated_by TEXT NOT NULL,
    watermark_state TEXT NULL,
    PRIMARY KEY (source, domain_name, schema_name, table_name)
);

-- Issue #99 (I1): governed CDC stream (durable, encrypted, fenced append; see PLAN-CDC-99)
CREATE TABLE autheris_cdc_streams (
    stream_id VARCHAR(32) NOT NULL,
    source VARCHAR(32) NOT NULL,
    domain_name VARCHAR(128) NOT NULL,
    schema_name VARCHAR(128) NOT NULL,
    table_name VARCHAR(128) NOT NULL,
    status INTEGER NOT NULL,
    activation_code VARCHAR(64) NULL,
    head_offset BIGINT NOT NULL,
    tail_offset BIGINT NOT NULL,
    producer_fencing_token BIGINT NOT NULL,
    retention_fencing_token BIGINT NOT NULL,
    last_polled_ms BIGINT NULL,
    created_ms BIGINT NOT NULL,
    updated_ms BIGINT NOT NULL,
    PRIMARY KEY (stream_id),
    CONSTRAINT ck_autheris_cdc_streams_status CHECK (status IN (1, 2, 3, 4))
);
CREATE UNIQUE INDEX ux_cdc_streams_table ON autheris_cdc_streams (source, domain_name, schema_name, table_name);

CREATE TABLE autheris_cdc_stream_events (
    stream_id VARCHAR(32) NOT NULL,
    event_offset BIGINT NOT NULL,
    change_version BIGINT NOT NULL,
    kind INTEGER NOT NULL,
    operation INTEGER NULL,
    tenant_scope INTEGER NOT NULL,
    tenant_id VARCHAR(128) NULL,
    prior_tenant_id VARCHAR(128) NULL,
    dek_id VARCHAR(32) NOT NULL,
    payload BYTEA NOT NULL,
    produced_ms BIGINT NOT NULL,
    PRIMARY KEY (stream_id, event_offset),
    CONSTRAINT ck_autheris_cdc_stream_events_kind CHECK (kind IN (1, 2, 3, 4)),
    CONSTRAINT ck_autheris_cdc_stream_events_operation CHECK (operation IS NULL OR operation IN (1, 2, 3, 4))
);
CREATE INDEX ix_cdc_stream_events_produced ON autheris_cdc_stream_events (stream_id, produced_ms);
CREATE INDEX ix_cdc_stream_events_dek ON autheris_cdc_stream_events (stream_id, dek_id);

CREATE TABLE autheris_cdc_row_images (
    stream_id VARCHAR(32) NOT NULL,
    key_fingerprint BYTEA NOT NULL,
    tenant_scope INTEGER NOT NULL,
    tenant_id VARCHAR(128) NULL,
    dek_id VARCHAR(32) NOT NULL,
    image BYTEA NOT NULL,
    event_offset BIGINT NOT NULL,
    updated_ms BIGINT NOT NULL,
    PRIMARY KEY (stream_id, key_fingerprint)
);
-- Crypto-shred of a retired data key: DELETE ... WHERE stream_id = @sid AND dek_id IN (...).
CREATE INDEX ix_cdc_row_images_dek ON autheris_cdc_row_images (stream_id, dek_id);

CREATE TABLE autheris_cdc_stream_keys (
    stream_id VARCHAR(32) NOT NULL,
    dek_id VARCHAR(32) NOT NULL,
    purpose INTEGER NOT NULL,
    kek_id VARCHAR(64) NOT NULL,
    wrapped_key BYTEA NOT NULL,
    created_ms BIGINT NOT NULL,
    retired_ms BIGINT NULL,
    PRIMARY KEY (stream_id, dek_id)
);
CREATE INDEX ix_cdc_stream_keys_kek ON autheris_cdc_stream_keys (kek_id);

-- durable CDC webhook (CloudEvent) subscriptions
CREATE TABLE CLOUDEVENT_SUBSCRIPTIONS (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    target_url TEXT NOT NULL,
    filter_table TEXT NOT NULL,
    filter_operations TEXT NULL,
    hmac_secret_protected TEXT NULL,
    is_enabled BOOLEAN NOT NULL,
    custom_headers_json TEXT NULL,
    created_by_sid TEXT NULL,
    created_by_groups_json TEXT NULL,
    created_by_roles_json TEXT NULL,
    created_ms BIGINT NOT NULL
);
CREATE INDEX ix_cloudevent_subs_tenant ON CLOUDEVENT_SUBSCRIPTIONS (tenant_id, is_enabled);

-- batch

-- =====================================================================================================================
-- Section 11: Usage accounting
-- =====================================================================================================================

CREATE TABLE CONSUMER_APP_QUERYNAME_DAILY (
    tenant_id TEXT NOT NULL,
    table_id TEXT NOT NULL,
    day DATE NOT NULL,
    application TEXT NOT NULL,
    query_name TEXT NOT NULL,
    calls BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, table_id, day, application, query_name)
);

-- 0017: usage accounting
CREATE TABLE USAGE_DAILY (
    day DATE NOT NULL,
    series_hash BYTEA NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    user_key VARCHAR(184) NOT NULL,
    group_set_id CHAR(32) NOT NULL,
    billing_group VARCHAR(184) NOT NULL,
    transport SMALLINT NOT NULL,
    application VARCHAR(64) NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    data_source VARCHAR(128) NOT NULL,
    table_id VARCHAR(128) NOT NULL,
    requests BIGINT NOT NULL DEFAULT 0,
    queries BIGINT NOT NULL DEFAULT 0,
    rows_returned BIGINT NOT NULL DEFAULT 0,
    rows_measured BIGINT NOT NULL DEFAULT 0,
    bytes BIGINT NOT NULL DEFAULT 0,
    duration_ms BIGINT NOT NULL DEFAULT 0,
    analysis_cost BIGINT NOT NULL DEFAULT 0,
    source_compute_ms BIGINT NOT NULL DEFAULT 0,
    source_compute_measured BIGINT NOT NULL DEFAULT 0,
    source_cost_micros BIGINT NOT NULL DEFAULT 0,
    source_cost_measured BIGINT NOT NULL DEFAULT 0,
    allow_count BIGINT NOT NULL DEFAULT 0,
    deny_access BIGINT NOT NULL DEFAULT 0,
    deny_rate_limit BIGINT NOT NULL DEFAULT 0,
    deny_cost BIGINT NOT NULL DEFAULT 0,
    deny_quota BIGINT NOT NULL DEFAULT 0,
    deny_other BIGINT NOT NULL DEFAULT 0,
    errors BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (day, series_hash)
);
CREATE INDEX ix_usage_daily_tenant_day
    ON USAGE_DAILY (tenant_id, day);
CREATE INDEX ix_usage_daily_tenant_user_day
    ON USAGE_DAILY (tenant_id, user_key, day);
CREATE INDEX ix_usage_daily_tenant_table_day
    ON USAGE_DAILY (tenant_id, table_id, day);
CREATE INDEX ix_usage_daily_tenant_source_day
    ON USAGE_DAILY (tenant_id, data_source, day);
CREATE INDEX ix_usage_daily_tenant_group_set_day
    ON USAGE_DAILY (tenant_id, group_set_id, day);

CREATE TABLE USAGE_GRANT_DAILY (
    day DATE NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    grant_id VARCHAR(128) NOT NULL,
    data_source VARCHAR(128) NOT NULL,
    table_id VARCHAR(128) NOT NULL,
    accesses BIGINT NOT NULL DEFAULT 0,
    queries BIGINT NOT NULL DEFAULT 0,
    rows_returned BIGINT NOT NULL DEFAULT 0,
    bytes BIGINT NOT NULL DEFAULT 0,
    analysis_cost BIGINT NOT NULL DEFAULT 0,
    source_compute_ms BIGINT NOT NULL DEFAULT 0,
    source_cost_micros BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (day, tenant_id, grant_id, data_source, table_id)
);
CREATE INDEX ix_usage_grant_daily_tenant_grant_day
    ON USAGE_GRANT_DAILY (tenant_id, grant_id, day);

CREATE TABLE USAGE_GROUP_SET (
    tenant_id VARCHAR(128) NOT NULL,
    group_set_id CHAR(32) NOT NULL,
    group_sid VARCHAR(184) NOT NULL,
    first_seen DATE NOT NULL,
    PRIMARY KEY (tenant_id, group_set_id, group_sid)
);
CREATE INDEX ix_usage_group_set_tenant_sid
    ON USAGE_GROUP_SET (tenant_id, group_sid);

CREATE TABLE USAGE_GRANT_REF (
    tenant_id VARCHAR(128) NOT NULL,
    grant_id VARCHAR(128) NOT NULL,
    valid_from TIMESTAMPTZ NULL,
    valid_until TIMESTAMPTZ NULL,
    first_seen DATE NOT NULL,
    last_seen DATE NOT NULL,
    PRIMARY KEY (tenant_id, grant_id)
);

CREATE TABLE USAGE_TARIFF (
    tenant_id VARCHAR(128) NOT NULL,
    data_source VARCHAR(128) NOT NULL,
    version INT NOT NULL,
    valid_from DATE NOT NULL,
    valid_until DATE NULL,
    base_per_query DECIMAL(19,9) NOT NULL DEFAULT 0,
    per_row DECIMAL(19,9) NOT NULL DEFAULT 0,
    per_mib DECIMAL(19,9) NOT NULL DEFAULT 0,
    per_compute_second DECIMAL(19,9) NOT NULL DEFAULT 0,
    per_analysis_cost DECIMAL(19,9) NOT NULL DEFAULT 0,
    source_cost_factor DECIMAL(19,9) NOT NULL DEFAULT 0,
    source_cost_unit VARCHAR(32) NULL,
    unit_label VARCHAR(32) NOT NULL,
    compute_basis SMALLINT NOT NULL DEFAULT 0,
    created_by VARCHAR(184) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    reason VARCHAR(512) NOT NULL,
    PRIMARY KEY (tenant_id, data_source, version)
);

-- batch

-- =====================================================================================================================
-- Section 12: Trusted documents, Unity Catalog provisioning and datasource secrets
-- =====================================================================================================================

-- Issue #281: runtime-managed, app-scoped trusted GraphQL documents (the runtime role never runs DDL)
CREATE TABLE TRUSTED_DOCUMENT_APPS (
    app_id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE TRUSTED_DOCUMENT_APP_ORIGINS (
    app_id TEXT NOT NULL REFERENCES TRUSTED_DOCUMENT_APPS (app_id),
    origin TEXT NOT NULL,
    PRIMARY KEY (app_id, origin)
);

CREATE TABLE TRUSTED_DOCUMENT_APP_VERSIONS (
    app_id TEXT NOT NULL REFERENCES TRUSTED_DOCUMENT_APPS (app_id),
    version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'retired')),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ,
    PRIMARY KEY (app_id, version)
);

CREATE TABLE TRUSTED_DOCUMENT_HASHES (
    app_id TEXT NOT NULL,
    version TEXT NOT NULL,
    hash TEXT NOT NULL CHECK (length(hash) = 64),
    PRIMARY KEY (app_id, version, hash),
    FOREIGN KEY (app_id, version) REFERENCES TRUSTED_DOCUMENT_APP_VERSIONS (app_id, version)
);

CREATE TABLE TRUSTED_DOCUMENT_GENERATION (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation BIGINT NOT NULL
);
INSERT INTO TRUSTED_DOCUMENT_GENERATION (id, generation) VALUES (1, 0);

-- 0052: Unity Catalog provisioning ledger, feedback and fences
CREATE TABLE uc_provisioned_privileges (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    data_source VARCHAR(128) NOT NULL,
    securable_type VARCHAR(16) NOT NULL,
    full_name VARCHAR(400) NOT NULL,
    principal VARCHAR(256) NOT NULL,
    principal_external_id VARCHAR(64) NOT NULL,
    privilege VARCHAR(32) NOT NULL,
    state VARCHAR(16) NOT NULL,
    attempts INTEGER NOT NULL,
    next_attempt_at TIMESTAMPTZ NULL,
    last_error_code VARCHAR(64) NULL,
    applied_at TIMESTAMPTZ NULL,
    verified_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_uc_provisioned_privileges_securable_type CHECK (securable_type IN ('CATALOG', 'SCHEMA', 'TABLE')),
    CONSTRAINT ck_uc_provisioned_privileges_state CHECK (state IN ('PENDING', 'APPLIED', 'REVOKE_PENDING', 'FAILED'))
);
CREATE UNIQUE INDEX ux_uc_provisioned_privileges_key
    ON uc_provisioned_privileges (data_source, securable_type, full_name, principal_external_id, privilege);

CREATE TABLE uc_grant_provisioning (
    tenant_id VARCHAR(128) NOT NULL,
    consent_id VARCHAR(36) NOT NULL,
    data_source VARCHAR(128) NOT NULL,
    state VARCHAR(16) NOT NULL,
    reason_code VARCHAR(64) NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ NULL,
    PRIMARY KEY (tenant_id, consent_id),
    CONSTRAINT ck_uc_grant_provisioning_state CHECK (state IN ('PENDING', 'PROVISIONED', 'UNSUPPORTED', 'FAILED', 'REVOKED'))
);
CREATE INDEX ix_uc_grant_provisioning_source
    ON uc_grant_provisioning (tenant_id, data_source, state);

CREATE TABLE uc_provisioning_fences (
    data_source VARCHAR(128) NOT NULL PRIMARY KEY,
    fencing_token BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

-- 0053: open drift-revert intents
CREATE TABLE uc_drift_revert_intents (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    data_source VARCHAR(128) NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    full_name VARCHAR(400) NOT NULL,
    pairs_json TEXT NOT NULL,
    fencing_token BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX ix_uc_drift_revert_intents_source
    ON uc_drift_revert_intents (data_source, created_at);

-- 0060: encrypted server-managed datasource secrets (ciphertext only)
CREATE TABLE datasource_secrets (
    secret_ref VARCHAR(450) NOT NULL,
    domain     VARCHAR(64)  NOT NULL,
    kek_id     VARCHAR(32)  NOT NULL,
    ciphertext BYTEA        NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL,
    CONSTRAINT pk_datasource_secrets PRIMARY KEY (secret_ref)
);

-- batch

-- =====================================================================================================================
-- Section 13: Lineage graph (persisted dbt lineage per tenant group)
-- =====================================================================================================================

-- One row per lineage node and tenant group. tenant_key is the lower-cased tenant id ('' for untenanted nodes); a write replaces the whole
-- group in one transaction. downstream_ids_json is a JSON array of node ids. The graph is held in memory; this is its durable copy.
CREATE TABLE lineage_nodes (
    tenant_key VARCHAR(128) NOT NULL,
    node_id VARCHAR(512) NOT NULL,
    name VARCHAR(512) NOT NULL,
    node_type VARCHAR(24) NOT NULL,
    downstream_ids_json TEXT NOT NULL,
    owner_team VARCHAR(256) NULL,
    owner_email VARCHAR(320) NULL,
    tenant_id VARCHAR(128) NULL,
    source VARCHAR(16) NOT NULL DEFAULT 'DBT',
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_lineage_nodes PRIMARY KEY (tenant_key, node_id),
    CONSTRAINT ck_lineage_nodes_source CHECK (source IN ('DBT')),
    CONSTRAINT ck_lineage_nodes_node_type CHECK (node_type IN ('TABLE', 'COLUMN', 'DASHBOARD', 'PIPELINE', 'EXTERNAL_SERVICE'))
);

-- Version of each tenant group's persisted graph (incremented by every replace).
CREATE TABLE lineage_graph_state (
    tenant_key VARCHAR(128) NOT NULL,
    version BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_lineage_graph_state PRIMARY KEY (tenant_key),
    CONSTRAINT ck_lineage_graph_state_version CHECK (version >= 0)
);

-- batch

-- =====================================================================================================================
-- Section 14: Audit log (append-only hash chain), dead letters and purge checkpoints
-- =====================================================================================================================

CREATE TABLE AUDIT_LOG_ENTRIES (
    rowid BIGSERIAL PRIMARY KEY,
    id TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_sid TEXT NOT NULL,
    target_table TEXT NOT NULL,
    target_column TEXT,
    decision TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    details_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    seq BIGINT NOT NULL
);
CREATE INDEX idx_audit_actor_sid ON AUDIT_LOG_ENTRIES (actor_sid, occurred_at);
-- Access paths of the audit reads: tenant listing (newest first), tenant + target object (case-insensitive), retention by occurred_at.
CREATE INDEX ix_audit_tenant_seq ON AUDIT_LOG_ENTRIES (tenant_id, seq);
CREATE INDEX ix_audit_tenant_target ON AUDIT_LOG_ENTRIES (tenant_id, LOWER(target_table), seq);
CREATE INDEX ix_audit_occurred ON AUDIT_LOG_ENTRIES (occurred_at);

-- Review PG-1: second line of defence against forks / duplicate sequence numbers.
CREATE UNIQUE INDEX idx_audit_seq ON AUDIT_LOG_ENTRIES (seq);

-- AU-05: Dead-letter queue for failed audit batches
CREATE TABLE AUDIT_DEAD_LETTER (
    id TEXT PRIMARY KEY,
    batch_json TEXT NOT NULL,
    error_message TEXT NOT NULL,
    failed_at TIMESTAMPTZ NOT NULL,
    tenant_id TEXT NOT NULL
);

CREATE TABLE AUDIT_PURGE_CHECKPOINTS (
    id TEXT PRIMARY KEY,
    first_surviving_seq BIGINT NOT NULL,
    surviving_prev_hash TEXT NOT NULL,
    purged_count BIGINT NOT NULL,
    purged_through_utc TEXT NOT NULL,
    created_at TEXT NOT NULL,
    signature TEXT NOT NULL,
    external_signature TEXT
);

-- Append-only guard of the audit log. UPDATE and TRUNCATE are always rejected. A DELETE passes only when all three hold: the purge flag is
-- set in this transaction, the current user owns the audit table (inside the definer-rights purge routine, or the owner itself), and the row
-- lies below the latest purge checkpoint. Without a checkpoint nothing can be deleted. A session that sets the flag itself gains nothing.
-- batch
CREATE FUNCTION autheris_audit_append_only() RETURNS trigger AS $audit$
BEGIN
    IF TG_OP = 'DELETE'
       AND current_setting('autheris.audit_purge_authorized', true) = 'true'
       AND current_user = (SELECT pg_get_userbyid(c.relowner) FROM pg_class c WHERE c.oid = TG_RELID)
       AND OLD.seq < COALESCE((SELECT MAX(p.first_surviving_seq) FROM AUDIT_PURGE_CHECKPOINTS p), 0) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'AUDIT_LOG_ENTRIES is append-only (%)', TG_OP USING ERRCODE = '42501';
END;
$audit$ LANGUAGE plpgsql SET search_path FROM CURRENT;

-- batch
CREATE TRIGGER trg_audit_append_only_row BEFORE UPDATE OR DELETE ON AUDIT_LOG_ENTRIES
FOR EACH ROW EXECUTE FUNCTION autheris_audit_append_only();

-- batch
CREATE TRIGGER trg_audit_append_only_trunc BEFORE TRUNCATE ON AUDIT_LOG_ENTRIES
FOR EACH STATEMENT EXECUTE FUNCTION autheris_audit_append_only();

-- Retention purge (definer rights, owned by the migration role): the runtime login needs EXECUTE on this function and no DELETE on the
-- audit table. It deletes at most p_batch_size rows with seq <= p_max_seq, never at or above the latest signed purge checkpoint, and fails
-- closed without a checkpoint, when the checkpoint does not match the live chain, or when a temporary relation shadows a table it reads
-- (pg_temp is searched first even with a pinned search_path).
-- batch
CREATE FUNCTION autheris_audit_purge_batch(p_max_seq BIGINT, p_batch_size INTEGER) RETURNS INTEGER AS $purge$
DECLARE
    v_first_surviving BIGINT;
    v_surviving_prev_hash TEXT;
    v_upper BIGINT;
    v_deleted INTEGER;
BEGIN
    IF to_regclass('pg_temp.audit_log_entries') IS NOT NULL OR to_regclass('pg_temp.audit_purge_checkpoints') IS NOT NULL THEN
        RAISE EXCEPTION 'audit purge refused: a temporary relation shadows an audit table' USING ERRCODE = '42501';
    END IF;

    IF p_batch_size IS NULL OR p_batch_size < 1 OR p_max_seq IS NULL THEN
        RAISE EXCEPTION 'audit purge refused: invalid arguments' USING ERRCODE = '22023';
    END IF;

    SELECT p.first_surviving_seq, p.surviving_prev_hash INTO v_first_surviving, v_surviving_prev_hash
    FROM AUDIT_PURGE_CHECKPOINTS p
    ORDER BY p.first_surviving_seq DESC
    LIMIT 1;
    IF v_first_surviving IS NULL THEN
        RAISE EXCEPTION 'audit purge refused: no purge checkpoint' USING ERRCODE = '42501';
    END IF;

    PERFORM 1 FROM AUDIT_LOG_ENTRIES e WHERE e.seq = v_first_surviving AND e.prev_hash = v_surviving_prev_hash;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit purge refused: the purge checkpoint does not match the audit chain' USING ERRCODE = '42501';
    END IF;

    v_upper := LEAST(p_max_seq, v_first_surviving - 1);
    PERFORM set_config('autheris.audit_purge_authorized', 'true', true);
    DELETE FROM AUDIT_LOG_ENTRIES
    WHERE seq IN (SELECT e.seq FROM AUDIT_LOG_ENTRIES e WHERE e.seq <= v_upper ORDER BY e.seq ASC LIMIT p_batch_size);
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    PERFORM set_config('autheris.audit_purge_authorized', '', true);
    RETURN v_deleted;
END;
$purge$ LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT;

-- Append-only guard of the signed ledgers (grant records, purge checkpoints) and of the consent event feed (rows are immutable; only the
-- retention purge deletes events). Tampering stays detectable through the hash chains and signatures; this guard prevents it.
-- batch
CREATE FUNCTION autheris_ledger_append_only() RETURNS trigger AS $ledger$
BEGIN
    RAISE EXCEPTION '% is append-only (%)', TG_TABLE_NAME, TG_OP USING ERRCODE = '42501';
END;
$ledger$ LANGUAGE plpgsql;

-- batch
CREATE TRIGGER trg_grant_records_append_only BEFORE UPDATE OR DELETE ON GRANT_RECORDS
FOR EACH ROW EXECUTE FUNCTION autheris_ledger_append_only();

-- batch
CREATE TRIGGER trg_audit_purge_checkpoints_append_only BEFORE UPDATE OR DELETE ON AUDIT_PURGE_CHECKPOINTS
FOR EACH ROW EXECUTE FUNCTION autheris_ledger_append_only();

-- batch
CREATE TRIGGER trg_consent_events_no_update BEFORE UPDATE ON CONSENT_EVENTS
FOR EACH ROW EXECUTE FUNCTION autheris_ledger_append_only();

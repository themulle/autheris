-- Governance schema base v3 (SQL Server), migration 0001 governance_base_v3.
-- One section per table group; each section is its own batch. Keep a change inside the section of its table group.

-- =====================================================================================================================
-- Section 1: Catalog metadata (platform-wide registry of catalog objects, their columns, keys, relations, overlays and change feed)
-- =====================================================================================================================

CREATE TABLE dbo.TABLES (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    source_type NVARCHAR(128) NOT NULL,
    source_name NVARCHAR(256) NOT NULL,
    schema_name NVARCHAR(256) NOT NULL,
    table_name NVARCHAR(256) NOT NULL,
    display_name NVARCHAR(512) NOT NULL,
    description NVARCHAR(MAX) NULL,
    long_description NVARCHAR(MAX) NULL,
    doc_source NVARCHAR(MAX) NULL,
    is_active INT NOT NULL,
    data_source_type INT NOT NULL DEFAULT 0,
    http_endpoint_json NVARCHAR(MAX) NULL,
    plugin_name NVARCHAR(256) NULL,
    required_filter_columns_json NVARCHAR(MAX) NULL,
    texts_json NVARCHAR(MAX) NULL,
    source_name_lc AS LOWER(source_name) PERSISTED,
    schema_name_lc AS LOWER(schema_name) PERSISTED,
    table_name_lc AS LOWER(table_name) PERSISTED,
    min_group_size INT NULL,
    non_personal BIT NOT NULL CONSTRAINT DF_TABLES_non_personal DEFAULT 0,
    dbt_unique_id NVARCHAR(256) NULL,
    object_kind NVARCHAR(16) NOT NULL CONSTRAINT DF_TABLES_object_kind DEFAULT N'table' CONSTRAINT CK_TABLES_object_kind CHECK (object_kind IN (N'table', N'view', N'metric_view', N'procedure', N'semantic_model')),
    metric_view_count_measure NVARCHAR(128) NULL,
    source_description NVARCHAR(MAX) NULL,
    source_meta_json NVARCHAR(MAX) NULL,
    CONSTRAINT ck_tables_data_source_type CHECK (data_source_type IN (0, 1, 2, 3, 7))
);
-- The catalog is platform-scoped: tenant-scoped objects (products, semantic models) carry their owner in the reserved tenant schema.
-- The natural key is case-insensitive by design: the enforced unique key is the lower-cased triple (lookups use the same expressions).
-- The *_lc columns keep the database collation, which the runner requires to be case-insensitive and accent-sensitive (_CI_AS).
CREATE UNIQUE INDEX ux_tables_natural_ci ON dbo.TABLES (source_name_lc, schema_name_lc, table_name_lc);

CREATE TABLE dbo.TABLE_COLUMNS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_COLUMNS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    column_name NVARCHAR(256) NOT NULL,
    data_type NVARCHAR(256) NOT NULL,
    description NVARCHAR(MAX) NULL,
    long_description NVARCHAR(MAX) NULL,
    doc_source NVARCHAR(MAX) NULL,
    meta_json NVARCHAR(MAX) NULL,
    display_name NVARCHAR(512) NULL,
    texts_json NVARCHAR(MAX) NULL,
    collation NVARCHAR(128) NULL,
    length_semantics NVARCHAR(16) NULL,
    write_protected BIT NOT NULL CONSTRAINT DF_TABLE_COLUMNS_write_protected DEFAULT 0,
    ordinal INT NOT NULL CONSTRAINT DF_TABLE_COLUMNS_ordinal DEFAULT 0,
    column_role NVARCHAR(16) NULL CONSTRAINT CK_TABLE_COLUMNS_column_role CHECK (column_role IS NULL OR column_role IN (N'dimension', N'measure')),
    column_name_lc AS LOWER(column_name) PERSISTED
);
CREATE UNIQUE INDEX ux_table_columns_natural_ci ON dbo.TABLE_COLUMNS (table_id, column_name_lc);

CREATE TABLE dbo.POLICY_EPOCHS (
    table_id NVARCHAR(128) NOT NULL PRIMARY KEY CONSTRAINT FK_POLICY_EPOCHS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    domain NVARCHAR(256) NOT NULL,
    schema_name NVARCHAR(256) NOT NULL,
    table_name NVARCHAR(256) NOT NULL,
    epoch INT NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    change_version BIGINT NOT NULL CONSTRAINT DF_POLICY_EPOCHS_change_version DEFAULT 0,
    domain_lc AS LOWER(domain) PERSISTED,
    schema_name_lc AS LOWER(schema_name) PERSISTED,
    table_name_lc AS LOWER(table_name) PERSISTED
);
CREATE INDEX IX_POLICY_EPOCHS_CHANGE_VERSION ON dbo.POLICY_EPOCHS (change_version);
CREATE UNIQUE INDEX ux_policy_epochs_natural_ci ON dbo.POLICY_EPOCHS (domain_lc, schema_name_lc, table_name_lc);

CREATE TABLE dbo.CATALOG_STATE (
    id BIGINT NOT NULL CONSTRAINT PK_CATALOG_STATE PRIMARY KEY CONSTRAINT CK_CATALOG_STATE_SINGLETON CHECK (id = 1),
    structure_version BIGINT NOT NULL DEFAULT 1,
    content_version BIGINT NOT NULL DEFAULT 1,
    updated_at DATETIMEOFFSET NOT NULL DEFAULT SYSDATETIMEOFFSET()
);
INSERT INTO dbo.CATALOG_STATE (id, structure_version, content_version, updated_at)
VALUES (1, 1, 1, '1970-01-01T00:00:00Z');

-- Both sides restrict (SQL Server allows only one cascade path per table); the catalog delete removes relations explicitly.
CREATE TABLE dbo.TABLE_RELATIONS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    parent_table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_RELATIONS_PARENT REFERENCES dbo.TABLES (id),
    child_table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_RELATIONS_CHILD REFERENCES dbo.TABLES (id),
    relation_name NVARCHAR(256) NOT NULL,
    cardinality NVARCHAR(64) NOT NULL,
    allow_cross_data_source BIT NOT NULL DEFAULT 0,
    source NVARCHAR(16) NOT NULL CONSTRAINT DF_TABLE_RELATIONS_source DEFAULT N'manual' CONSTRAINT CK_TABLE_RELATIONS_source CHECK (source IN (N'manual', N'dbt')),
    CONSTRAINT ck_table_relations_cardinality CHECK (cardinality IN (N'ONE_TO_MANY', N'MANY_TO_ONE', N'ONE_TO_ONE'))
);

-- Issue #151: composite-key relations. One row per ordered key pair; column names are validated on write.
CREATE UNIQUE INDEX UX_TABLE_RELATIONS_NATURAL ON dbo.TABLE_RELATIONS (parent_table_id, child_table_id, relation_name);
CREATE INDEX ix_table_relations_child ON dbo.TABLE_RELATIONS (child_table_id);

CREATE TABLE dbo.TABLE_RELATION_KEYS (
    relation_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_RELATION_KEYS_RELATION REFERENCES dbo.TABLE_RELATIONS (id) ON DELETE CASCADE,
    key_ordinal INT NOT NULL CONSTRAINT CK_TABLE_RELATION_KEYS_ordinal CHECK (key_ordinal >= 1),
    parent_column NVARCHAR(256) NOT NULL,
    child_column NVARCHAR(256) NOT NULL,
    CONSTRAINT PK_TABLE_RELATION_KEYS PRIMARY KEY (relation_id, key_ordinal)
);
CREATE UNIQUE INDEX UX_TABLE_RELATION_KEYS_PARENT ON dbo.TABLE_RELATION_KEYS (relation_id, parent_column);
CREATE UNIQUE INDEX UX_TABLE_RELATION_KEYS_CHILD ON dbo.TABLE_RELATION_KEYS (relation_id, child_column);

-- Issue #94: declared primary keys and indexes (composite, ordered, unique flag); columns referenced by TABLE_COLUMNS.id
-- (no foreign key on table_column_id: the key reader fails closed on an unresolved column, a column replacement never cascades into a key)
CREATE TABLE dbo.TABLE_PRIMARY_KEY_COLUMNS (
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_PRIMARY_KEY_COLUMNS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    key_ordinal INT NOT NULL CONSTRAINT CK_TABLE_PK_COLUMNS_ordinal CHECK (key_ordinal >= 1),
    table_column_id NVARCHAR(128) NOT NULL,
    is_descending BIT NOT NULL CONSTRAINT DF_TABLE_PRIMARY_KEY_COLUMNS_is_descending DEFAULT 0,
    CONSTRAINT PK_TABLE_PRIMARY_KEY_COLUMNS PRIMARY KEY (table_id, key_ordinal)
);
CREATE UNIQUE INDEX UX_TABLE_PK_COLUMNS_COLUMN ON dbo.TABLE_PRIMARY_KEY_COLUMNS (table_id, table_column_id);

CREATE TABLE dbo.TABLE_INDEXES (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_INDEXES_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    index_name NVARCHAR(128) NOT NULL,
    is_unique BIT NOT NULL
);
CREATE UNIQUE INDEX UX_TABLE_INDEXES_NAME ON dbo.TABLE_INDEXES (table_id, index_name);

CREATE TABLE dbo.TABLE_INDEX_COLUMNS (
    index_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_INDEX_COLUMNS_INDEX REFERENCES dbo.TABLE_INDEXES (id) ON DELETE CASCADE,
    column_ordinal INT NOT NULL CONSTRAINT CK_TABLE_INDEX_COLUMNS_ordinal CHECK (column_ordinal >= 1),
    table_column_id NVARCHAR(128) NOT NULL,
    is_descending BIT NOT NULL CONSTRAINT DF_TABLE_INDEX_COLUMNS_is_descending DEFAULT 0,
    CONSTRAINT PK_TABLE_INDEX_COLUMNS PRIMARY KEY (index_id, column_ordinal)
);
CREATE UNIQUE INDEX UX_TABLE_INDEX_COLUMNS_COLUMN ON dbo.TABLE_INDEX_COLUMNS (index_id, table_column_id);

-- Issue #111: dataset catalog tags (admin / dbt source) and visibility tier; separate from TABLES because ingestion upserts rewrite TABLES.
-- No CHECK constraints: validity is enforced on write and re-validated on read. Overlays cascade with the catalog table row.
CREATE TABLE dbo.TABLE_TAGS (
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_TAGS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    tag NVARCHAR(64) NOT NULL,
    source NVARCHAR(16) NOT NULL,
    created_by NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_TABLE_TAGS PRIMARY KEY (table_id, tag)
);

CREATE TABLE dbo.TABLE_CATALOG_SETTINGS (
    table_id NVARCHAR(128) NOT NULL PRIMARY KEY CONSTRAINT FK_TABLE_CATALOG_SETTINGS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    min_group_size INT NULL,
    non_personal BIT NULL,
    discovery_hidden BIT NOT NULL CONSTRAINT DF_TABLE_CATALOG_SETTINGS_discovery_hidden DEFAULT 0,
    samples_disabled BIT NOT NULL CONSTRAINT DF_TABLE_CATALOG_SETTINGS_samples_disabled DEFAULT 0
);

-- Issue #112: one validated semantic (dbt) manifest per tenant (latest version only); a save replaces the row atomically.
-- No foreign key (tenant registry rows are optional in single-tenant installs). content_hash is the SHA-256 hex of manifest_json.
CREATE TABLE dbo.SEMANTIC_MANIFESTS (
    tenant_id NVARCHAR(128) NOT NULL PRIMARY KEY,
    manifest_version NVARCHAR(128) NOT NULL,
    content_hash CHAR(64) NOT NULL,
    format_version INT NOT NULL,
    models_count INT NOT NULL,
    metrics_count INT NOT NULL,
    manifest_json NVARCHAR(MAX) NOT NULL,
    imported_by NVARCHAR(256) NOT NULL,
    imported_at DATETIMEOFFSET NOT NULL
);

-- 0014
CREATE TABLE dbo.COLUMN_CATALOG_SETTINGS (
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_COLUMN_CATALOG_SETTINGS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    column_name NVARCHAR(256) NOT NULL,
    discovery_hidden BIT NOT NULL CONSTRAINT DF_COLUMN_CATALOG_SETTINGS_discovery_hidden DEFAULT 0,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_COLUMN_CATALOG_SETTINGS PRIMARY KEY (table_id, column_name)
);

-- One artifact per table and provenance, owned by the tenant that owns the table (tenant_id is never relabelled by a later upload).
CREATE TABLE dbo.CATALOG_DISCOVERY_ARTIFACTS (
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_CATALOG_DISCOVERY_ARTIFACTS_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    tenant_id NVARCHAR(128) NOT NULL,
    samples_json NVARCHAR(MAX) NULL,
    statistics_json NVARCHAR(MAX) NULL,
    content_sha256 CHAR(64) NOT NULL,
    uploaded_by NVARCHAR(256) NOT NULL,
    uploaded_at DATETIMEOFFSET NOT NULL,
    schema_version INT NOT NULL,
    provenance NVARCHAR(16) NOT NULL CONSTRAINT DF_CATALOG_DISCOVERY_ARTIFACTS_provenance DEFAULT N'UNKNOWN',
    CONSTRAINT PK_CATALOG_DISCOVERY_ARTIFACTS PRIMARY KEY (table_id, provenance),
    CONSTRAINT ck_catalog_discovery_artifacts_import_no_stats CHECK (provenance <> N'IMPORT' OR statistics_json IS NULL),
    CONSTRAINT ck_catalog_discovery_artifacts_provenance CHECK (provenance IN (N'UNKNOWN', N'IMPORT', N'UPLOAD'))
);

CREATE TABLE dbo.CATALOG_OBJECT_VERSIONS (
    tenant_id NVARCHAR(128) NOT NULL,
    object_id NVARCHAR(512) NOT NULL,
    content_hash CHAR(64) NOT NULL,
    seq BIGINT NOT NULL,
    removed BIT NOT NULL CONSTRAINT DF_CATALOG_OBJECT_VERSIONS_removed DEFAULT 0,
    -- Nonclustered: the 1280-byte key exceeds the 900-byte limit of a clustered index key.
    CONSTRAINT PK_CATALOG_OBJECT_VERSIONS PRIMARY KEY NONCLUSTERED (tenant_id, object_id)
);

CREATE TABLE dbo.CATALOG_CHANGES (
    tenant_id NVARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    object_id NVARCHAR(512) NOT NULL,
    kind NVARCHAR(16) NOT NULL,
    changed_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_CATALOG_CHANGES PRIMARY KEY (tenant_id, seq),
    CONSTRAINT ck_catalog_changes_kind CHECK (kind IN (N'UPSERT', N'REMOVED'))
);
-- Retention purge predicate (the purge keeps the newest change of every tenant).
CREATE INDEX ix_catalog_changes_changed ON dbo.CATALOG_CHANGES (changed_at);

-- 0025
CREATE TABLE dbo.GOLDEN_QUERIES (
    id             NVARCHAR(36)   NOT NULL,
    tenant_id      NVARCHAR(128)  NOT NULL,
    table_id       NVARCHAR(128)  NOT NULL CONSTRAINT FK_GOLDEN_QUERIES_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    source         NVARCHAR(16)   NOT NULL,
    source_key     NVARCHAR(256)  NOT NULL,
    title          NVARCHAR(256)  NOT NULL,
    description    NVARCHAR(2048) NULL,
    query_text     NVARCHAR(MAX)  NOT NULL,
    variables_json NVARCHAR(MAX)  NULL,
    content_hash   NVARCHAR(64)    NOT NULL,
    updated_at     DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_GOLDEN_QUERIES PRIMARY KEY (id),
    CONSTRAINT CK_GOLDEN_QUERIES_SOURCE CHECK (source IN (N'DBT', N'CONFIG'))
);
CREATE UNIQUE INDEX UX_GOLDEN_QUERIES_KEY ON dbo.GOLDEN_QUERIES (tenant_id, table_id, source, source_key);

-- batch

-- =====================================================================================================================
-- Section 2: Documentation store (official and tenant documents, quotas, document links)
-- =====================================================================================================================

-- 0022
CREATE TABLE dbo.DOC_OFFICIAL_DOCUMENTS (
    app_id          NVARCHAR(64)       NOT NULL,
    category        NVARCHAR(32)       NOT NULL,
    doc_id          NVARCHAR(128)      NOT NULL,
    title           NVARCHAR(200)      NOT NULL,
    content         NVARCHAR(MAX)      NOT NULL,
    content_sha256  NVARCHAR(64)       NOT NULL,
    byte_count      INT                NOT NULL,
    metadata_json   NVARCHAR(MAX)      NULL,
    version         BIGINT             NOT NULL,
    updated_at      DATETIMEOFFSET     NOT NULL,
    deleted_at      DATETIMEOFFSET     NULL,
    discovery_hidden BIT NOT NULL CONSTRAINT DF_DOC_OFFICIAL_DOCUMENTS_discovery_hidden DEFAULT 0,
    CONSTRAINT PK_DOC_OFFICIAL_DOCUMENTS PRIMARY KEY (app_id, category, doc_id),
    CONSTRAINT ck_doc_official_documents_category CHECK (category IN (N'RUNBOOK', N'ARCHITECTURE', N'ADR', N'API_ENDPOINT', N'ERROR_CODE', N'CONFIGURATION', N'GUIDE'))
);
CREATE INDEX idx_doc_official_updated ON dbo.DOC_OFFICIAL_DOCUMENTS (updated_at);

CREATE TABLE dbo.DOC_TENANT_DOCUMENTS (
    tenant_id       NVARCHAR(128)      NOT NULL,
    app_id          NVARCHAR(64)       NOT NULL,
    category        NVARCHAR(32)       NOT NULL,
    doc_id          NVARCHAR(128)      NOT NULL,
    title           NVARCHAR(200)      NOT NULL,
    content         NVARCHAR(MAX)      NOT NULL,
    content_sha256  NVARCHAR(64)       NOT NULL,
    byte_count      INT                NOT NULL,
    metadata_json   NVARCHAR(MAX)      NULL,
    version         BIGINT             NOT NULL,
    updated_at      DATETIMEOFFSET     NOT NULL,
    deleted_at      DATETIMEOFFSET     NULL,
    discovery_hidden BIT NOT NULL CONSTRAINT DF_DOC_TENANT_DOCUMENTS_discovery_hidden DEFAULT 0,
    CONSTRAINT PK_DOC_TENANT_DOCUMENTS PRIMARY KEY (tenant_id, app_id, category, doc_id),
    CONSTRAINT ck_doc_tenant_documents_category CHECK (category IN (N'RUNBOOK', N'ARCHITECTURE', N'ADR', N'API_ENDPOINT', N'ERROR_CODE', N'CONFIGURATION', N'GUIDE'))
);
CREATE INDEX idx_doc_tenant_updated ON dbo.DOC_TENANT_DOCUMENTS (updated_at);

CREATE TABLE dbo.DOC_TENANT_USAGE (
    tenant_id   NVARCHAR(128)  NOT NULL,
    doc_count   INT            NOT NULL,
    total_bytes BIGINT         NOT NULL,
    updated_at  DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_DOC_TENANT_USAGE PRIMARY KEY (tenant_id)
);

-- 0026
CREATE TABLE dbo.DOC_LINKS (
    tenant_id      NVARCHAR(128)    NOT NULL,
    link_id        UNIQUEIDENTIFIER NOT NULL,
    source_kind    NVARCHAR(16)     NOT NULL,
    app_id         NVARCHAR(64)     NOT NULL,
    category       NVARCHAR(32)     NOT NULL,
    doc_id         NVARCHAR(128)    NOT NULL,
    doc_tenant_id  NVARCHAR(128)    NOT NULL,
    target_kind    NVARCHAR(16)     NOT NULL,
    target_domain  NVARCHAR(256)    NOT NULL,
    target_schema  NVARCHAR(256)    NOT NULL,
    target_name    NVARCHAR(256)    NOT NULL,
    target_column  NVARCHAR(256)    NOT NULL,
    link_digest  BINARY(32)       NOT NULL,
    created_by     NVARCHAR(256)    NOT NULL,
    created_at_utc DATETIMEOFFSET   NOT NULL,
    CONSTRAINT PK_DOC_LINKS PRIMARY KEY (link_id),
    CONSTRAINT ck_doc_links_source_kind CHECK (source_kind IN (N'DOCUMENT', N'APPLICATION')),
    CONSTRAINT ck_doc_links_category CHECK (category IN (N'RUNBOOK', N'ARCHITECTURE', N'ADR', N'API_ENDPOINT', N'ERROR_CODE', N'CONFIGURATION', N'GUIDE', N'')),
    CONSTRAINT ck_doc_links_target_kind CHECK (target_kind IN (N'TABLE', N'VIEW', N'PROCEDURE', N'COLUMN'))
);

-- Key columns can reach 2800 bytes; SQL Server caps a nonclustered key at 1700 bytes, so uniqueness runs over a SHA-256 of the key.
CREATE UNIQUE INDEX ux_doc_links_source_target ON dbo.DOC_LINKS (tenant_id, link_digest);
CREATE INDEX idx_doc_links_source ON dbo.DOC_LINKS (tenant_id, source_kind, app_id, category, doc_id);
CREATE INDEX idx_doc_links_target ON dbo.DOC_LINKS (tenant_id, target_domain, target_schema);

-- batch

-- =====================================================================================================================
-- Section 3: Grants, permission requests and workflow
-- =====================================================================================================================

-- Grants and requests restrict the delete of their catalog table (retire flow: revoke or remove them first); their children cascade.
CREATE TABLE dbo.CONSENTS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    table_id NVARCHAR(128) NULL CONSTRAINT FK_CONSENTS_TABLE REFERENCES dbo.TABLES (id),
    consent_request_id NVARCHAR(128) NULL,
    effect NVARCHAR(64) NOT NULL,
    grantee_type NVARCHAR(64) NOT NULL,
    grantee_sid NVARCHAR(256) NULL,
    grantee_sid_norm NVARCHAR(256) NULL,
    valid_from DATETIMEOFFSET NOT NULL,
    valid_to DATETIMEOFFSET NOT NULL,
    is_revoked INT NOT NULL,
    revoked_by_sid NVARCHAR(256) NULL,
    revoked_at DATETIMEOFFSET NULL,
    revoke_reason NVARCHAR(MAX) NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    renewal_count INT NOT NULL CONSTRAINT DF_CONSENTS_renewals DEFAULT 0,
    description NVARCHAR(2000) NULL,
    grant_record_seq BIGINT NOT NULL CONSTRAINT DF_CONSENTS_grant_record_seq DEFAULT 0,
    grant_source NVARCHAR(24) NOT NULL CONSTRAINT DF_CONSENTS_grant_source DEFAULT N'CONSENT_REQUEST',
    profile_assignment_id NVARCHAR(36) NULL,
    object_pattern NVARCHAR(512) NULL,
    data_source NVARCHAR(128) NULL,
    column_set_mode NVARCHAR(16) NOT NULL CONSTRAINT DF_CONSENTS_column_set_mode DEFAULT N'EXPLICIT',
    workflow_mode NVARCHAR(16) NOT NULL CONSTRAINT DF_CONSENTS_workflow_mode DEFAULT N'INTERNAL',
    profile_item_no INT NULL,
    grant_kind NVARCHAR(24) NOT NULL CONSTRAINT DF_CONSENTS_grant_kind DEFAULT N'DATA',
    approver_capacity NVARCHAR(32) NULL,
    self_grant BIT NOT NULL CONSTRAINT DF_CONSENTS_self_grant DEFAULT 0,
    target_columns NVARCHAR(MAX) NULL,
    expiry_notice_stage INT NOT NULL CONSTRAINT DF_CONSENTS_expiry_notice_stage DEFAULT 0,
    CONSTRAINT CK_CONSENTS_target CHECK ((table_id IS NOT NULL AND object_pattern IS NULL) OR (table_id IS NULL AND object_pattern IS NOT NULL)),
    CONSTRAINT CK_CONSENTS_pattern_source CHECK (object_pattern IS NULL OR data_source IS NOT NULL),
    CONSTRAINT CK_CONSENTS_column_set_mode CHECK (column_set_mode IN (N'EXPLICIT', N'ALL_NON_HIDDEN')),
    CONSTRAINT ck_consents_workflow_mode CHECK (workflow_mode IN (N'INTERNAL', N'EXTERNAL')),
    CONSTRAINT ck_consents_effect CHECK (effect IN (N'ALLOW', N'DENY')),
    CONSTRAINT ck_consents_grantee_type CHECK (grantee_type IN (N'USER', N'GROUP', N'SERVICE_PRINCIPAL')),
    CONSTRAINT ck_consents_grant_source CHECK (grant_source IN (N'CONSENT_REQUEST', N'ACCESS_PROFILE', N'OWNER', N'BULK', N'DECLARATIVE', N'ACCESS_PLAN', N'SELF_GRANT')),
    CONSTRAINT ck_consents_grant_kind CHECK (grant_kind IN (N'DATA', N'UNMASK', N'CATALOG')),
    CONSTRAINT ck_consents_approver_capacity CHECK (approver_capacity IS NULL OR approver_capacity IN (N'DATA_OWNER', N'GOVERNANCE', N'IT_ADMIN', N'SELF_GRANT'))
);
CREATE INDEX IX_CONSENTS_TENANT_GRANT_SOURCE ON dbo.CONSENTS (tenant_id, grant_source);
CREATE INDEX IX_CONSENTS_PATTERN ON dbo.CONSENTS (tenant_id, data_source) WHERE object_pattern IS NOT NULL;
CREATE INDEX IX_CONSENTS_GRANT_KIND ON dbo.CONSENTS (tenant_id, grant_kind, is_revoked);

-- indexes of the consent query. grantee_sid_norm is the upper-invariant grantee SID written by the repository; rows without it
-- (NULL) are always candidates and the C# filter stays authoritative. The lower-case TABLES columns make the natural key sargable.
CREATE INDEX ix_consents_tenant_table ON dbo.CONSENTS (tenant_id, table_id, is_revoked);
CREATE INDEX ix_consents_tenant_grantee ON dbo.CONSENTS (tenant_id, grantee_sid_norm, is_revoked);
-- Expiry and reminder sweeps (all tenants): only unrevoked consents are candidates.
CREATE INDEX ix_consents_expiry ON dbo.CONSENTS (valid_to) WHERE is_revoked = 0;
-- Tenant-scoped keyset paging (ORDER BY id, id > @after).
CREATE INDEX ix_consents_tenant_id ON dbo.CONSENTS (tenant_id, id);
-- #1790: request activation checks look up the consents of one request by equality (the filtered indexes below cannot serve it).
CREATE INDEX ix_consents_request ON dbo.CONSENTS (tenant_id, consent_request_id);

-- 0051: per consent request at most one consent exists per profile item and renewal generation.
-- (The OpenMetadata sync marker is shared by many sync consents and is therefore excluded.)
CREATE UNIQUE INDEX ux_consents_request_generation ON dbo.CONSENTS (consent_request_id, renewal_count)
        WHERE consent_request_id IS NOT NULL AND consent_request_id <> '0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19' AND profile_item_no IS NULL;
CREATE UNIQUE INDEX ux_consents_request_item_generation ON dbo.CONSENTS (consent_request_id, profile_item_no, renewal_count)
        WHERE consent_request_id IS NOT NULL AND consent_request_id <> '0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19' AND profile_item_no IS NOT NULL;

CREATE TABLE dbo.CONSENT_COLUMN_RULES (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    consent_id NVARCHAR(128) NOT NULL CONSTRAINT FK_CONSENT_COLUMN_RULES_CONSENT REFERENCES dbo.CONSENTS (id) ON DELETE CASCADE,
    table_column_id NVARCHAR(128) NOT NULL,
    column_name NVARCHAR(256) NOT NULL,
    access_level INT NOT NULL,
    applicable_scopes NVARCHAR(MAX) NOT NULL DEFAULT '',
    CONSTRAINT ck_consent_column_rules_access_level CHECK (access_level IN (0, 1, 2, 3))
);
CREATE INDEX ix_consent_column_rules_consent ON dbo.CONSENT_COLUMN_RULES (consent_id);

CREATE TABLE dbo.CONSENT_ROW_FILTERS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    consent_id NVARCHAR(128) NOT NULL CONSTRAINT FK_CONSENT_ROW_FILTERS_CONSENT REFERENCES dbo.CONSENTS (id) ON DELETE CASCADE,
    filter_group INT NOT NULL,
    table_column_id NVARCHAR(128) NOT NULL,
    column_name NVARCHAR(256) NOT NULL,
    operator NVARCHAR(64) NOT NULL,
    value_type NVARCHAR(64) NOT NULL,
    value_json NVARCHAR(MAX) NOT NULL,
    value_source NVARCHAR(64) NOT NULL,
    user_attribute NVARCHAR(256) NULL,
    filter_type INT NOT NULL DEFAULT 0,
    CONSTRAINT ck_consent_row_filters_filter_type CHECK (filter_type IN (0, 2))
);
CREATE INDEX ix_consent_row_filters_consent ON dbo.CONSENT_ROW_FILTERS (consent_id);

-- table_id is NULL only for profile-assignment and catalog requests without a table target.
CREATE TABLE dbo.CONSENT_REQUESTS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    table_id NVARCHAR(128) NULL CONSTRAINT FK_CONSENT_REQUESTS_TABLE REFERENCES dbo.TABLES (id),
    requester_sid NVARCHAR(256) NOT NULL,
    requested_grantee_type NVARCHAR(64) NOT NULL,
    requested_grantee_ref NVARCHAR(512) NOT NULL,
    business_justification NVARCHAR(MAX) NOT NULL,
    status NVARCHAR(64) NOT NULL,
    requested_at DATETIMEOFFSET NOT NULL,
    requested_valid_to DATETIMEOFFSET NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    requester_identifiers_json NVARCHAR(MAX) NULL,
    context_json NVARCHAR(MAX) NULL,
    requested_write_rules_json NVARCHAR(MAX) NULL,
    requested_columns_json NVARCHAR(MAX) NULL,
    version INT NOT NULL CONSTRAINT DF_CONSENT_REQUESTS_version DEFAULT 1,
    workflow_mode NVARCHAR(16) NOT NULL CONSTRAINT DF_CONSENT_REQUESTS_workflow_mode DEFAULT N'INTERNAL',
    external_system_id NVARCHAR(36) NULL,
    external_reference NVARCHAR(256) NULL,
    requested_valid_from DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    request_kind NVARCHAR(24) NOT NULL CONSTRAINT DF_CONSENT_REQUESTS_request_kind DEFAULT N'DATA',
    profile_id NVARCHAR(36) NULL,
    grant_kind NVARCHAR(24) NOT NULL CONSTRAINT DF_CONSENT_REQUESTS_grant_kind DEFAULT N'DATA',
    target_columns NVARCHAR(MAX) NULL,
    container_kind NVARCHAR(24) NULL,
    container_id NVARCHAR(36) NULL,
    approver_capacity NVARCHAR(32) NULL,
    self_grant BIT NOT NULL CONSTRAINT DF_CONSENT_REQUESTS_self_grant DEFAULT 0,
    bundle_id NVARCHAR(36) NULL,
    decided_by NVARCHAR(256) NULL,
    decided_at DATETIMEOFFSET NULL,
    CONSTRAINT ck_consent_requests_table CHECK (table_id IS NOT NULL OR request_kind IN (N'PROFILE_ASSIGNMENT', N'CATALOG')),
    CONSTRAINT ck_consent_requests_requested_grantee_type CHECK (requested_grantee_type IN (N'USER', N'GROUP', N'SERVICE_PRINCIPAL')),
    CONSTRAINT ck_consent_requests_status CHECK (status IN (N'PENDING', N'PENDING_SECOND_APPROVAL', N'PENDING_EXTERNAL_APPROVAL', N'APPROVED', N'REJECTED', N'WITHDRAWN', N'EXPIRED')),
    CONSTRAINT ck_consent_requests_workflow_mode CHECK (workflow_mode IN (N'INTERNAL', N'EXTERNAL')),
    CONSTRAINT ck_consent_requests_request_kind CHECK (request_kind IN (N'DATA', N'PROFILE_ASSIGNMENT', N'UNMASK', N'CATALOG')),
    CONSTRAINT ck_consent_requests_grant_kind CHECK (grant_kind IN (N'DATA', N'UNMASK', N'CATALOG')),
    CONSTRAINT ck_consent_requests_container_kind CHECK (container_kind IS NULL OR container_kind IN (N'DOMAIN', N'DATA_PRODUCT')),
    CONSTRAINT ck_consent_requests_approver_capacity CHECK (approver_capacity IS NULL OR approver_capacity IN (N'DATA_OWNER', N'GOVERNANCE', N'IT_ADMIN', N'SELF_GRANT'))
);
CREATE INDEX IX_CONSENT_REQUESTS_TENANT_UPDATED ON dbo.CONSENT_REQUESTS (tenant_id, updated_at, id);
CREATE INDEX IX_CONSENT_REQUESTS_REQUESTER_STATUS ON dbo.CONSENT_REQUESTS (tenant_id, requester_sid, status);
CREATE INDEX IX_CONSENT_REQUESTS_BUNDLE ON dbo.CONSENT_REQUESTS (tenant_id, bundle_id);
-- Status first: serves the cross-tenant timeout sweep (status IN (...)) and the tenant inbox (status IN (...) AND tenant_id = @t).
CREATE INDEX ix_consent_requests_status ON dbo.CONSENT_REQUESTS (status, tenant_id);
-- #1790: an external reference names one request per tenant and external system (a retried create cannot add a second one).
CREATE UNIQUE INDEX ux_consent_requests_external_ref ON dbo.CONSENT_REQUESTS (tenant_id, external_system_id, external_reference)
    WHERE external_reference IS NOT NULL;

CREATE TABLE dbo.APPROVAL_STEPS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    consent_request_id NVARCHAR(128) NOT NULL CONSTRAINT FK_APPROVAL_STEPS_REQUEST REFERENCES dbo.CONSENT_REQUESTS (id) ON DELETE CASCADE,
    step_number INT NOT NULL,
    approver_sid NVARCHAR(256) NOT NULL,
    decision NVARCHAR(64) NOT NULL,
    rejection_reason NVARCHAR(MAX) NULL,
    decided_at DATETIMEOFFSET NULL,
    approver_identifiers_json NVARCHAR(MAX) NULL,
    CONSTRAINT ck_approval_steps_decision CHECK (decision IN (N'APPROVED', N'REJECTED'))
);
CREATE UNIQUE INDEX ux_approval_steps_req_step ON dbo.APPROVAL_STEPS (consent_request_id, step_number);

-- 0009
CREATE TABLE dbo.CONSENT_WRITE_RULES (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    consent_id NVARCHAR(128) NOT NULL REFERENCES dbo.CONSENTS (id) ON DELETE CASCADE,
    operation INT NOT NULL,
    row_scope INT NOT NULL,
    row_filter_json NVARCHAR(MAX) NULL,
    max_rows_per_statement BIGINT NULL,
    columns_json NVARCHAR(MAX) NOT NULL,
    CONSTRAINT ck_consent_write_rules_operation CHECK (operation IN (1, 2, 3, 4))
);

-- 0015
CREATE TABLE dbo.PROFILE_ASSIGNMENT_ITEMS (
    tenant_id NVARCHAR(128) NOT NULL,
    request_id NVARCHAR(36) NOT NULL,
    item_no INT NOT NULL,
    object_ref NVARCHAR(512) NOT NULL,
    owner_sid NVARCHAR(256) NOT NULL,
    owner_decision NVARCHAR(24) NOT NULL,
    decided_by NVARCHAR(256) NULL,
    decided_at DATETIMEOFFSET NULL,
    CONSTRAINT PK_PROFILE_ASSIGNMENT_ITEMS PRIMARY KEY (tenant_id, request_id, item_no, owner_sid),
    CONSTRAINT ck_profile_assignment_items_owner_decision CHECK (owner_decision IN (N'PENDING', N'APPROVED', N'REJECTED'))
);

CREATE TABLE dbo.CONSENT_WORKFLOW_ROUTES (
    tenant_id NVARCHAR(128) NOT NULL,
    scope_kind NVARCHAR(24) NOT NULL,
    scope_ref NVARCHAR(256) NOT NULL,
    mode NVARCHAR(16) NOT NULL,
    external_system_id NVARCHAR(36) NULL,
    max_duration_days INT NOT NULL,
    request_timeout_days INT NOT NULL CONSTRAINT DF_CONSENT_WORKFLOW_ROUTES_request_timeout_days DEFAULT 30,
    require_resolvable_approver BIT NOT NULL CONSTRAINT DF_CONSENT_WORKFLOW_ROUTES_require_resolvable_approver DEFAULT 1,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    row_version BIGINT NOT NULL CONSTRAINT DF_CONSENT_WORKFLOW_ROUTES_row_version DEFAULT 1,
    CONSTRAINT PK_CONSENT_WORKFLOW_ROUTES PRIMARY KEY (tenant_id, scope_kind, scope_ref),
    CONSTRAINT ck_consent_workflow_routes_scope_kind CHECK (scope_kind IN (N'TENANT', N'DOMAIN')),
    CONSTRAINT ck_consent_workflow_routes_mode CHECK (mode IN (N'INTERNAL', N'EXTERNAL'))
);

CREATE TABLE dbo.EXTERNAL_WORKFLOW_SYSTEMS (
    id NVARCHAR(36) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    name NVARCHAR(256) NOT NULL,
    client_id NVARCHAR(256) NOT NULL,
    webhook_url NVARCHAR(2048) NOT NULL,
    webhook_secret_protected NVARCHAR(MAX) NOT NULL,
    enabled BIT NOT NULL CONSTRAINT DF_EXTERNAL_WORKFLOW_SYSTEMS_enabled DEFAULT 1,
    created_by NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    disabled_at DATETIMEOFFSET NULL,
    system_role NVARCHAR(16) NOT NULL CONSTRAINT DF_EXTERNAL_WORKFLOW_SYSTEMS_system_role DEFAULT N'WORKFLOW',
    row_version BIGINT NOT NULL CONSTRAINT DF_EXTERNAL_WORKFLOW_SYSTEMS_row_version DEFAULT 1,
    CONSTRAINT ck_external_workflow_systems_system_role CHECK (system_role IN (N'WORKFLOW', N'OBSERVER'))
);
CREATE UNIQUE INDEX UX_EXTERNAL_WORKFLOW_SYSTEMS_TENANT_CLIENT ON dbo.EXTERNAL_WORKFLOW_SYSTEMS (tenant_id, client_id);
CREATE INDEX IX_EXTERNAL_WORKFLOW_SYSTEMS_TENANT_ROLE ON dbo.EXTERNAL_WORKFLOW_SYSTEMS (tenant_id, system_role, enabled);

-- 0018
CREATE TABLE dbo.CONSENT_ROW_SCOPES (
    tenant_id NVARCHAR(128) NOT NULL,
    consent_id NVARCHAR(128) NOT NULL,
    entry_no INT NOT NULL,
    policy_name NVARCHAR(256) NOT NULL,
    parameters_json NVARCHAR(MAX) NOT NULL,
    column_map_json NVARCHAR(MAX) NULL,
    uncovered NVARCHAR(16) NOT NULL CONSTRAINT DF_CONSENT_ROW_SCOPES_uncovered DEFAULT N'DENY',
    CONSTRAINT PK_CONSENT_ROW_SCOPES PRIMARY KEY (tenant_id, consent_id, entry_no),
    CONSTRAINT FK_CONSENT_ROW_SCOPES_CONSENT FOREIGN KEY (consent_id) REFERENCES dbo.CONSENTS (id) ON DELETE CASCADE,
    CONSTRAINT CK_CONSENT_ROW_SCOPES_uncovered CHECK (uncovered IN (N'DENY', N'SKIP'))
);
CREATE INDEX IX_CONSENT_ROW_SCOPES_TENANT_POLICY ON dbo.CONSENT_ROW_SCOPES (tenant_id, policy_name);

-- 0019
CREATE TABLE dbo.CONSENT_APPROVING_OWNERS (
    tenant_id NVARCHAR(128) NOT NULL,
    consent_id NVARCHAR(128) NOT NULL,
    owner_sid NVARCHAR(256) NOT NULL,
    owner_sid_norm NVARCHAR(256) NOT NULL,
    -- Nonclustered: the 1024-byte key exceeds the 900-byte limit of a clustered index key.
    CONSTRAINT PK_CONSENT_APPROVING_OWNERS PRIMARY KEY NONCLUSTERED (tenant_id, consent_id, owner_sid_norm),
    CONSTRAINT FK_CONSENT_APPROVING_OWNERS_CONSENT FOREIGN KEY (consent_id) REFERENCES dbo.CONSENTS(id) ON DELETE CASCADE
);

-- 0041
CREATE TABLE dbo.CATALOG_VISIBILITY_GRANTS (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_CATALOG_VISIBILITY_GRANTS PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    container_kind NVARCHAR(24) NOT NULL,
    container_id NVARCHAR(36) NOT NULL,
    grantee_type NVARCHAR(32) NOT NULL,
    grantee_sid NVARCHAR(256) NOT NULL,
    grantee_sid_norm NVARCHAR(256) NOT NULL,
    valid_from DATETIMEOFFSET NOT NULL,
    valid_to DATETIMEOFFSET NULL,
    granted_by_sid NVARCHAR(256) NOT NULL,
    approver_capacity NVARCHAR(32) NOT NULL,
    request_id NVARCHAR(36) NULL,
    is_revoked BIT NOT NULL CONSTRAINT DF_CATALOG_VISIBILITY_GRANTS_is_revoked DEFAULT 0,
    revoked_by_sid NVARCHAR(256) NULL,
    revoked_at DATETIMEOFFSET NULL,
    revoke_reason NVARCHAR(512) NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT ck_catalog_visibility_grants_container_kind CHECK (container_kind IN (N'DOMAIN', N'DATA_PRODUCT')),
    CONSTRAINT ck_catalog_visibility_grants_grantee_type CHECK (grantee_type IN (N'USER', N'GROUP', N'SERVICE_PRINCIPAL')),
    CONSTRAINT ck_catalog_visibility_grants_approver_capacity CHECK (approver_capacity IN (N'DATA_OWNER', N'GOVERNANCE', N'IT_ADMIN', N'SELF_GRANT'))
);
CREATE INDEX IX_CATALOG_VISIBILITY_GRANTS_GRANTEE ON dbo.CATALOG_VISIBILITY_GRANTS (tenant_id, grantee_sid_norm, is_revoked);
CREATE INDEX IX_CATALOG_VISIBILITY_GRANTS_CONTAINER ON dbo.CATALOG_VISIBILITY_GRANTS (tenant_id, container_kind, container_id, is_revoked);

-- batch

-- =====================================================================================================================
-- Section 4: Consent event feed (per-tenant monotonic sequence, deliveries, sequence heads)
-- =====================================================================================================================

CREATE TABLE dbo.CONSENT_EVENTS (
    tenant_id NVARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    id NVARCHAR(36) NOT NULL,
    type NVARCHAR(64) NOT NULL,
    subject_id NVARCHAR(256) NOT NULL,
    payload_json NVARCHAR(MAX) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_CONSENT_EVENTS PRIMARY KEY (tenant_id, seq)
);
-- The delivery claim joins events by id; the retention purge filters by created_at.
CREATE UNIQUE INDEX ux_consent_events_id ON dbo.CONSENT_EVENTS (id);
CREATE INDEX ix_consent_events_created ON dbo.CONSENT_EVENTS (created_at);

CREATE TABLE dbo.CONSENT_EVENT_DELIVERIES (
    event_id NVARCHAR(36) NOT NULL,
    external_system_id NVARCHAR(36) NOT NULL,
    attempts INT NOT NULL CONSTRAINT DF_CONSENT_EVENT_DELIVERIES_attempts DEFAULT 0,
    next_attempt_at DATETIMEOFFSET NOT NULL,
    delivered_at DATETIMEOFFSET NULL,
    dead_lettered_at DATETIMEOFFSET NULL,
    lease_owner NVARCHAR(128) NULL,
    lease_until DATETIMEOFFSET NULL,
    CONSTRAINT PK_CONSENT_EVENT_DELIVERIES PRIMARY KEY (event_id, external_system_id)
);
-- The dispatcher claim: open deliveries ordered by next_attempt_at.
CREATE INDEX ix_consent_event_deliveries_due ON dbo.CONSENT_EVENT_DELIVERIES (next_attempt_at)
    WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;

-- The per-tenant sequence head of CONSENT_EVENTS: the next event takes last_seq + 1, so the sequence never restarts after the retention
-- purge removed every event of a tenant. Keep the row when a tenant's events are deleted, so a reused tenant id continues the sequence.
CREATE TABLE dbo.CONSENT_EVENT_HEADS (
    tenant_id NVARCHAR(128) NOT NULL CONSTRAINT PK_CONSENT_EVENT_HEADS PRIMARY KEY,
    last_seq BIGINT NOT NULL CONSTRAINT CK_CONSENT_EVENT_HEADS_SEQ CHECK (last_seq >= 0),
    updated_at DATETIMEOFFSET NOT NULL
);

-- batch

-- =====================================================================================================================
-- Section 5: Grant ledger (signed, hash-chained per-tenant grant records), purge archive and report
-- =====================================================================================================================

CREATE TABLE dbo.GRANT_RECORDS (
    tenant_id NVARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    id NVARCHAR(36) NOT NULL,
    record_type NVARCHAR(24) NOT NULL,
    consent_id NVARCHAR(36) NULL,
    request_id NVARCHAR(36) NULL,
    grant_source NVARCHAR(24) NOT NULL,
    profile_assignment_id NVARCHAR(36) NULL,
    grantee_type NVARCHAR(32) NOT NULL,
    grantee_ref NVARCHAR(256) NOT NULL,
    object_id NVARCHAR(512) NOT NULL,
    scope_json NVARCHAR(MAX) NOT NULL,
    valid_from DATETIMEOFFSET NULL,
    valid_until DATETIMEOFFSET NULL,
    requested_by NVARCHAR(256) NOT NULL,
    decision_json NVARCHAR(MAX) NOT NULL,
    decided_at DATETIMEOFFSET NOT NULL,
    recorded_at DATETIMEOFFSET NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    record_hash CHAR(64) NOT NULL,
    signature NVARCHAR(MAX) NOT NULL,
    key_id NVARCHAR(64) NOT NULL,
    CONSTRAINT PK_GRANT_RECORDS PRIMARY KEY (tenant_id, seq),
    CONSTRAINT ck_grant_records_record_type CHECK (record_type IN (N'ISSUED', N'RENEWED', N'REVOKED', N'EXPIRED', N'REJECTED', N'REQUEST_EXPIRED')),
    CONSTRAINT ck_grant_records_grant_source CHECK (grant_source IN (N'CONSENT_REQUEST', N'ACCESS_PROFILE', N'OWNER', N'BULK', N'DECLARATIVE', N'ACCESS_PLAN', N'SELF_GRANT'))
);
-- Per-consent chain reads and the "expired without EXPIRED record" anti-join of the expiry sweep.
CREATE INDEX ix_grant_records_consent ON dbo.GRANT_RECORDS (tenant_id, consent_id, record_type);

CREATE TABLE dbo.GRANT_RECORD_HEADS (
    tenant_id NVARCHAR(128) NOT NULL PRIMARY KEY,
    last_seq BIGINT NOT NULL,
    last_hash CHAR(64) NOT NULL
);

CREATE TABLE dbo.MIGRATION_PURGE_REPORT (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_MIGRATION_PURGE_REPORT PRIMARY KEY,
    step NVARCHAR(64) NOT NULL,
    table_name NVARCHAR(128) NOT NULL,
    row_count BIGINT NOT NULL,
    ledger_head_hash NVARCHAR(128) NULL,
    purged_at DATETIMEOFFSET NOT NULL,
    audited_at DATETIMEOFFSET NULL
);
CREATE INDEX IX_MIGRATION_PURGE_REPORT_STEP ON dbo.MIGRATION_PURGE_REPORT (step, audited_at);

CREATE TABLE dbo.GRANT_RECORD_HEADS_ARCHIVE (
    tenant_id NVARCHAR(128) NOT NULL,
    last_seq BIGINT NOT NULL,
    last_hash CHAR(64) NOT NULL,
    archived_at DATETIMEOFFSET NOT NULL,
    step NVARCHAR(64) NOT NULL,
    CONSTRAINT PK_GRANT_RECORD_HEADS_ARCHIVE PRIMARY KEY (step, tenant_id)
);

-- batch

-- =====================================================================================================================
-- Section 6: Access profiles, row policies, caller attributes, access policy settings and functional rights
-- =====================================================================================================================

-- Virtual filters (docs/plans/2026-10-08-umsetzungsplan-virtuelle-filter.md, phase 2)
CREATE TABLE dbo.VIRTUAL_FILTERS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    name NVARCHAR(256) NOT NULL,
    source NVARCHAR(64) NOT NULL,
    definition_json NVARCHAR(MAX) NOT NULL,
    definition_hash NVARCHAR(128) NOT NULL,
    managed_path NVARCHAR(MAX) NULL,
    managed_commit NVARCHAR(256) NULL,
    updated_by NVARCHAR(256) NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    parameters_json NVARCHAR(MAX) NULL,
    evaluation_mode NVARCHAR(32) NOT NULL CONSTRAINT DF_VIRTUAL_FILTERS_evaluation_mode DEFAULT N'LIVE',
    key_set_max_age_seconds INT NULL,
    status NVARCHAR(32) NOT NULL CONSTRAINT DF_VIRTUAL_FILTERS_status DEFAULT N'ACTIVE',
    approved_by_sid NVARCHAR(256) NULL,
    approved_at DATETIMEOFFSET NULL,
    key_set_max_keys INT NULL,
    CONSTRAINT uq_virtual_filters_tenant_name UNIQUE (tenant_id, name),
    CONSTRAINT ck_virtual_filters_evaluation_mode CHECK (evaluation_mode IN (N'LIVE', N'KEY_SET')),
    CONSTRAINT ck_virtual_filters_status CHECK (status IN (N'ACTIVE', N'REJECTED'))
);

CREATE TABLE dbo.VIRTUAL_FILTER_ACCESS_PROFILES (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    name NVARCHAR(256) NOT NULL,
    definition_json NVARCHAR(MAX) NOT NULL,
    definition_hash NVARCHAR(128) NOT NULL,
    managed_path NVARCHAR(MAX) NULL,
    managed_commit NVARCHAR(256) NULL,
    updated_by NVARCHAR(256) NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT uq_virtual_filter_access_profiles_tenant_name UNIQUE (tenant_id, name)
);

CREATE TABLE dbo.ACCESS_PROFILES (
    profile_id NVARCHAR(128) NOT NULL,
    tenant_id NVARCHAR(64) NOT NULL,
    name NVARCHAR(256) NOT NULL,
    justification NVARCHAR(MAX) NULL,
    created_by NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL CONSTRAINT DF_ACCESS_PROFILES_created DEFAULT SYSDATETIMEOFFSET(),
    valid_to DATETIMEOFFSET NULL,
    row_scope_json NVARCHAR(MAX) NULL,
    CONSTRAINT PK_ACCESS_PROFILES PRIMARY KEY (tenant_id, profile_id)
);

CREATE TABLE dbo.ACCESS_PROFILE_ASSIGNMENTS (
    profile_id NVARCHAR(128) NOT NULL,
    tenant_id NVARCHAR(64) NOT NULL,
    subject NVARCHAR(256) NOT NULL,
    subject_type NVARCHAR(32) NOT NULL CONSTRAINT DF_ACCESS_PROFILE_ASSIGNMENTS_type DEFAULT 'USER',
    assigned_at DATETIMEOFFSET NOT NULL CONSTRAINT DF_ACCESS_PROFILE_ASSIGNMENTS_assigned DEFAULT SYSDATETIMEOFFSET(),
    expires_at DATETIMEOFFSET NULL,
    subject_norm NVARCHAR(256) NOT NULL,
    created_by NVARCHAR(256) NULL,
    approved_by NVARCHAR(256) NULL,
    approved_at DATETIMEOFFSET NULL,
    justification NVARCHAR(MAX) NULL,
    kind NVARCHAR(32) NOT NULL CONSTRAINT DF_ACCESS_PROFILE_ASSIGNMENTS_kind DEFAULT 'STANDARD',
    renewal_count INT NOT NULL CONSTRAINT DF_ACCESS_PROFILE_ASSIGNMENTS_renewals DEFAULT 0,
    deactivated_reason NVARCHAR(64) NULL,
    assignment_id UNIQUEIDENTIFIER NOT NULL,
    status NVARCHAR(16) NOT NULL,
    rejected_by NVARCHAR(256) NULL,
    rejected_at DATETIMEOFFSET NULL,
    reject_reason NVARCHAR(512) NULL,
    CONSTRAINT PK_ACCESS_PROFILE_ASSIGNMENTS PRIMARY KEY NONCLUSTERED (tenant_id, profile_id, subject_type, subject_norm),
    CONSTRAINT FK_ACCESS_PROFILE_ASSIGNMENTS_PROFILE FOREIGN KEY (tenant_id, profile_id)
        REFERENCES dbo.ACCESS_PROFILES (tenant_id, profile_id) ON DELETE CASCADE,
    CONSTRAINT ck_access_profile_assignments_status CHECK (status IN (N'PENDING', N'APPROVED', N'REJECTED')),
    CONSTRAINT ck_access_profile_assignments_subject_type CHECK (subject_type IN (N'USER', N'GROUP', N'ROLE')),
    CONSTRAINT ck_access_profile_assignments_kind CHECK (kind IN (N'STANDARD'))
);
CREATE NONCLUSTERED INDEX IX_ACCESS_PROFILE_ASSIGNMENTS_SUBJECT
    ON dbo.ACCESS_PROFILE_ASSIGNMENTS(tenant_id, subject_type, subject_norm);
CREATE NONCLUSTERED INDEX IX_ACCESS_PROFILE_ASSIGNMENTS_STATUS ON dbo.ACCESS_PROFILE_ASSIGNMENTS (tenant_id, status);
CREATE UNIQUE NONCLUSTERED INDEX UX_ACCESS_PROFILE_ASSIGNMENTS_ID ON dbo.ACCESS_PROFILE_ASSIGNMENTS (tenant_id, assignment_id);

-- #1790: append-only history of assignment decisions (approve, reject, renew), written in the decision transaction, so a decision
-- survives a re-request that replaces the assignment row.
CREATE TABLE dbo.ACCESS_PROFILE_ASSIGNMENT_DECISIONS (
    decision_id UNIQUEIDENTIFIER NOT NULL,
    tenant_id NVARCHAR(64) NOT NULL,
    assignment_id UNIQUEIDENTIFIER NOT NULL,
    profile_id NVARCHAR(128) NOT NULL,
    subject_type NVARCHAR(32) NOT NULL,
    subject_norm NVARCHAR(256) NOT NULL,
    decision NVARCHAR(16) NOT NULL,
    decided_by NVARCHAR(256) NOT NULL,
    decided_at DATETIMEOFFSET NOT NULL,
    reason NVARCHAR(512) NULL,
    CONSTRAINT PK_ACCESS_PROFILE_ASSIGNMENT_DECISIONS PRIMARY KEY (tenant_id, decision_id),
    CONSTRAINT FK_ACCESS_PROFILE_ASSIGNMENT_DECISIONS_PROFILE FOREIGN KEY (tenant_id, profile_id)
        REFERENCES dbo.ACCESS_PROFILES (tenant_id, profile_id) ON DELETE CASCADE,
    CONSTRAINT ck_access_profile_assignment_decisions_decision CHECK (decision IN (N'APPROVED', N'REJECTED', N'RENEWED')),
    CONSTRAINT ck_access_profile_assignment_decisions_subject_type CHECK (subject_type IN (N'USER', N'GROUP', N'ROLE'))
);
CREATE NONCLUSTERED INDEX IX_ACCESS_PROFILE_ASSIGNMENT_DECISIONS_ASSIGNMENT
    ON dbo.ACCESS_PROFILE_ASSIGNMENT_DECISIONS (tenant_id, assignment_id, decided_at);

CREATE TABLE dbo.VIRTUAL_FILTER_GENERATION (
    id INT NOT NULL PRIMARY KEY CHECK (id = 1),
    generation BIGINT NOT NULL
);
INSERT INTO dbo.VIRTUAL_FILTER_GENERATION (id, generation) VALUES (1, 1);

-- Issue #129: caller attribute registry (four-eyes, draft beside the active row), service sets and one generation counter
CREATE TABLE dbo.CALLER_ATTRIBUTES (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    name NVARCHAR(128) NOT NULL,
    definition_json NVARCHAR(MAX) NOT NULL,
    definition_hash NVARCHAR(128) NOT NULL,
    status INT NOT NULL,
    created_by NVARCHAR(256) NOT NULL,
    approved_by NVARCHAR(256) NULL,
    approved_at DATETIMEOFFSET NULL,
    updated_by NVARCHAR(256) NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT uq_caller_attributes_tenant_name UNIQUE (tenant_id, name)
);

CREATE TABLE dbo.CALLER_ATTRIBUTE_SERVICE_SETS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    application_id NVARCHAR(256) NOT NULL,
    attribute_name NVARCHAR(128) NOT NULL,
    values_json NVARCHAR(MAX) NOT NULL,
    values_hash NVARCHAR(128) NOT NULL,
    status INT NOT NULL,
    created_by NVARCHAR(256) NOT NULL,
    approved_by NVARCHAR(256) NULL,
    approved_at DATETIMEOFFSET NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT uq_caller_attribute_service_sets UNIQUE (tenant_id, application_id, attribute_name)
);

CREATE TABLE dbo.CALLER_ATTRIBUTE_GENERATION (
    id INT NOT NULL PRIMARY KEY CHECK (id = 1),
    generation BIGINT NOT NULL
);
INSERT INTO dbo.CALLER_ATTRIBUTE_GENERATION (id, generation) VALUES (1, 1);

CREATE TABLE dbo.FUNCTIONAL_RIGHT_MAPPINGS (
    tenant_id NVARCHAR(64) NOT NULL,
    realm_id NVARCHAR(64) NOT NULL,
    group_or_role NVARCHAR(128) NOT NULL,
    functional_right NVARCHAR(64) NOT NULL,
    approved_by NVARCHAR(128) NULL,
    approved_at DATETIMEOFFSET NULL,
    recert_class NVARCHAR(32) NOT NULL DEFAULT 'Standard',
    created_by NVARCHAR(128) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_FUNCTIONAL_RIGHT_MAPPINGS PRIMARY KEY (tenant_id, realm_id, group_or_role, functional_right)
);

-- 0031
CREATE TABLE dbo.ACCESS_PROFILE_ITEMS (
    tenant_id NVARCHAR(64) NOT NULL,
    profile_id NVARCHAR(128) NOT NULL,
    item_no INT NOT NULL,
    object_ref NVARCHAR(512) COLLATE Latin1_General_100_BIN2 NOT NULL,
    CONSTRAINT PK_ACCESS_PROFILE_ITEMS PRIMARY KEY (tenant_id, profile_id, item_no),
    CONSTRAINT FK_ACCESS_PROFILE_ITEMS_PROFILE FOREIGN KEY (tenant_id, profile_id) REFERENCES dbo.ACCESS_PROFILES (tenant_id, profile_id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX UX_ACCESS_PROFILE_ITEMS_REF ON dbo.ACCESS_PROFILE_ITEMS (tenant_id, profile_id, object_ref);

CREATE TABLE dbo.ACCESS_PROFILE_CLASSIFICATION_ACCESS (
    tenant_id NVARCHAR(64) NOT NULL,
    profile_id NVARCHAR(128) NOT NULL,
    code NVARCHAR(64) NOT NULL,
    access_level SMALLINT NOT NULL,
    CONSTRAINT PK_ACCESS_PROFILE_CLASSIFICATION_ACCESS PRIMARY KEY (tenant_id, profile_id, code),
    CONSTRAINT FK_ACCESS_PROFILE_CLASSIFICATION_ACCESS_PROFILE FOREIGN KEY (tenant_id, profile_id) REFERENCES dbo.ACCESS_PROFILES (tenant_id, profile_id) ON DELETE CASCADE,
    CONSTRAINT CK_ACCESS_PROFILE_CLASSIFICATION_ACCESS_LEVEL CHECK (access_level IN (0, 1, 2))
);

CREATE TABLE dbo.ACCESS_POLICY_SETTINGS (
    tenant_id NVARCHAR(128) NOT NULL,
    settings_json NVARCHAR(MAX) NOT NULL,
    version INT NOT NULL,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_ACCESS_POLICY_SETTINGS PRIMARY KEY (tenant_id)
);

CREATE TABLE dbo.GOVERNANCE_EPOCHS (
    tenant_id NVARCHAR(128) NOT NULL,
    epoch BIGINT NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_GOVERNANCE_EPOCHS PRIMARY KEY (tenant_id)
);

-- 0049
CREATE TABLE dbo.TABLE_WRITE_POLICIES (
    tenant_id NVARCHAR(128) NOT NULL,
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_TABLE_WRITE_POLICIES_TABLE REFERENCES dbo.TABLES (id),
    mode NVARCHAR(32) NOT NULL,
    allowed_operations_json NVARCHAR(MAX) NOT NULL,
    writable_columns_json NVARCHAR(MAX) NULL,
    require_pk_predicate BIT NOT NULL,
    require_row_filter BIT NOT NULL,
    max_rows_per_statement BIGINT NULL,
    server_stamped_columns_json NVARCHAR(MAX) NULL,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_TABLE_WRITE_POLICIES PRIMARY KEY (tenant_id, table_id),
    CONSTRAINT ck_table_write_policies_mode CHECK (mode IN (N'READ_ONLY', N'BOUNDED_SINGLE_TABLE', N'FULL'))
);
CREATE INDEX IX_TABLE_WRITE_POLICIES_TENANT_MODE ON dbo.TABLE_WRITE_POLICIES (tenant_id, mode);

-- batch

-- =====================================================================================================================
-- Section 7: Classification, masking, governance domains and object protection
-- =====================================================================================================================

-- 0020, 0044
CREATE TABLE dbo.DATA_CLASSIFICATIONS (
    scope NVARCHAR(64) NOT NULL,
    code NVARCHAR(64) NOT NULL,
    display_name NVARCHAR(256) NOT NULL,
    description NVARCHAR(1024) NULL,
    parent_code NVARCHAR(64) NULL,
    restriction_rank SMALLINT NOT NULL,
    is_active BIT NOT NULL,
    version INT NOT NULL,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_DATA_CLASSIFICATIONS PRIMARY KEY (scope, code),
    CONSTRAINT CK_DATA_CLASSIFICATIONS_RANK CHECK (restriction_rank >= 0 AND restriction_rank <= 100)
);
INSERT INTO dbo.DATA_CLASSIFICATIONS (scope, code, display_name, description, parent_code, restriction_rank, is_active, version, updated_by, updated_at)
VALUES
    (N'*', N'PUBLIC', N'Public', N'Public non-sensitive data', NULL, 0, 1, 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'CONFIDENTIAL', N'Confidential', N'Internal confidential business data', NULL, 20, 1, 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'FINANCIAL', N'Financial', N'Financial and payment information', NULL, 30, 1, 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'PII', N'Personal Data (PII)', N'Personally identifiable information', NULL, 40, 1, 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'PII_SPECIAL', N'Special Category PII', N'Special category personal data requiring four-eyes approval', N'PII', 60, 1, 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'CREDENTIALS', N'Credentials & Secrets', N'Authentication secrets, keys, and tokens (never clearable)', NULL, 90, 1, 1, N'system:migration-0020', SYSUTCDATETIME());

CREATE TABLE dbo.CLASSIFICATION_MASK_RULES (
    scope NVARCHAR(64) NOT NULL,
    code NVARCHAR(64) NOT NULL,
    mask_function NVARCHAR(32) NOT NULL,
    params_json NVARCHAR(MAX) NULL,
    key_ref NVARCHAR(128) NULL,
    catalog_text NVARCHAR(8) NOT NULL CONSTRAINT DF_CLASSIFICATION_MASK_RULES_CATALOG_TEXT DEFAULT N'VISIBLE',
    version INT NOT NULL,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_CLASSIFICATION_MASK_RULES PRIMARY KEY (scope, code),
    CONSTRAINT CK_CLASSIFICATION_MASK_RULES_CATALOG_TEXT CHECK (catalog_text IN (N'VISIBLE', N'HIDDEN'))
);
INSERT INTO dbo.CLASSIFICATION_MASK_RULES (scope, code, mask_function, params_json, key_ref, catalog_text, version, updated_by, updated_at)
VALUES
    (N'*', N'CONFIDENTIAL', N'TYPE_SAFE_REDACT', N'{"constant":"***"}', NULL, N'VISIBLE', 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'FINANCIAL', N'TYPE_SAFE_REDACT', N'{"constant":"***"}', NULL, N'VISIBLE', 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'PII', N'TYPE_SAFE_REDACT', N'{"constant":"***"}', NULL, N'VISIBLE', 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'PII_SPECIAL', N'TYPE_SAFE_REDACT', N'{"constant":"***"}', NULL, N'VISIBLE', 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'CREDENTIALS', N'TYPE_SAFE_REDACT', N'{"constant":"***"}', NULL, N'VISIBLE', 1, N'system:migration-0020', SYSUTCDATETIME()),
    (N'*', N'_DEFAULT', N'TYPE_SAFE_REDACT', N'{"constant":"***"}', NULL, N'VISIBLE', 1, N'system:migration-0020', SYSUTCDATETIME());

CREATE TABLE dbo.COLUMN_CLASSIFICATIONS (
    scope NVARCHAR(64) NOT NULL,
    table_column_id NVARCHAR(128) NOT NULL,
    code NVARCHAR(64) NOT NULL,
    source NVARCHAR(16) NOT NULL,
    assigned_by NVARCHAR(256) NOT NULL,
    assigned_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_COLUMN_CLASSIFICATIONS PRIMARY KEY (scope, table_column_id, code),
    CONSTRAINT FK_COLUMN_CLASSIFICATIONS_COL FOREIGN KEY (table_column_id) REFERENCES dbo.TABLE_COLUMNS(id) ON DELETE CASCADE,
    CONSTRAINT CK_COLUMN_CLASSIFICATIONS_SOURCE CHECK (source IN (N'ADMIN', N'OWNER', N'PROPOSAL', N'INGESTION'))
);
CREATE INDEX IX_COLUMN_CLASSIFICATIONS_COL ON dbo.COLUMN_CLASSIFICATIONS (table_column_id);

CREATE TABLE dbo.COLUMN_MASK_OVERRIDES (
    id UNIQUEIDENTIFIER NOT NULL,
    scope NVARCHAR(64) NOT NULL,
    table_column_id NVARCHAR(128) NOT NULL,
    code NVARCHAR(64) NULL,
    mask_function NVARCHAR(32) NOT NULL,
    params_json NVARCHAR(MAX) NULL,
    key_ref NVARCHAR(128) NULL,
    catalog_text NVARCHAR(8) NOT NULL CONSTRAINT DF_COLUMN_MASK_OVERRIDES_CATALOG_TEXT DEFAULT N'VISIBLE',
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_COLUMN_MASK_OVERRIDES PRIMARY KEY (id),
    CONSTRAINT FK_COLUMN_MASK_OVERRIDES_COL FOREIGN KEY (table_column_id) REFERENCES dbo.TABLE_COLUMNS(id) ON DELETE CASCADE,
    CONSTRAINT CK_COLUMN_MASK_OVERRIDES_CATALOG_TEXT CHECK (catalog_text IN (N'VISIBLE', N'HIDDEN'))
);
CREATE UNIQUE INDEX UX_COLUMN_MASK_OVERRIDES_CODE ON dbo.COLUMN_MASK_OVERRIDES (scope, table_column_id, code) WHERE code IS NOT NULL;
CREATE UNIQUE INDEX UX_COLUMN_MASK_OVERRIDES_ALL ON dbo.COLUMN_MASK_OVERRIDES (scope, table_column_id) WHERE code IS NULL;

-- 0036
CREATE TABLE dbo.GOVERNANCE_DOMAINS (
    tenant_id NVARCHAR(128) NOT NULL,
    id NVARCHAR(36) NOT NULL,
    name NVARCHAR(128) NOT NULL,
    description NVARCHAR(1024) NULL,
    contact NVARCHAR(256) NULL,
    owner_group_sid NVARCHAR(184) NULL,
    default_class NVARCHAR(16) NULL,
    visibility NVARCHAR(16) NOT NULL,
    is_system BIT NOT NULL,
    version INT NOT NULL,
    created_by NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_GOVERNANCE_DOMAINS PRIMARY KEY (tenant_id, id),
    CONSTRAINT CK_GOVERNANCE_DOMAINS_DEFAULT_CLASS CHECK (default_class IS NULL OR default_class IN (N'PUBLIC', N'INTERNAL', N'CONFIDENTIAL', N'SECRET')),
    CONSTRAINT CK_GOVERNANCE_DOMAINS_VISIBILITY CHECK (visibility IN (N'OPEN', N'ON_REQUEST'))
);
CREATE UNIQUE INDEX UX_GOVERNANCE_DOMAINS_NAME ON dbo.GOVERNANCE_DOMAINS (tenant_id, name);

CREATE TABLE dbo.GOVERNANCE_DOMAIN_TABLES (
    tenant_id NVARCHAR(128) NOT NULL,
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_GOVERNANCE_DOMAIN_TABLES_TABLE REFERENCES dbo.TABLES (id) ON DELETE CASCADE,
    domain_id NVARCHAR(36) NOT NULL,
    assigned_by NVARCHAR(256) NOT NULL,
    assigned_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_GOVERNANCE_DOMAIN_TABLES PRIMARY KEY (tenant_id, table_id),
    CONSTRAINT FK_GOVERNANCE_DOMAIN_TABLES_DOMAIN FOREIGN KEY (tenant_id, domain_id)
        REFERENCES dbo.GOVERNANCE_DOMAINS (tenant_id, id)
);
CREATE INDEX IX_GOVERNANCE_DOMAIN_TABLES_DOMAIN ON dbo.GOVERNANCE_DOMAIN_TABLES (tenant_id, domain_id);

-- Nonclustered PK keeps the 1280-byte composite key within SQL Server's 1700-byte nonclustered key limit.
CREATE TABLE dbo.OBJECT_PROTECTION (
    tenant_id NVARCHAR(128) NOT NULL,
    table_id NVARCHAR(128) NOT NULL CONSTRAINT FK_OBJECT_PROTECTION_TABLE REFERENCES dbo.TABLES (id),
    column_name NVARCHAR(256) NOT NULL,
    protection_class NVARCHAR(16) NULL,
    mask_category NVARCHAR(64) NULL,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    source NVARCHAR(16) NOT NULL CONSTRAINT DF_OBJECT_PROTECTION_source DEFAULT N'ADMIN',
    CONSTRAINT PK_OBJECT_PROTECTION PRIMARY KEY NONCLUSTERED (tenant_id, table_id, column_name),
    CONSTRAINT CK_OBJECT_PROTECTION_CLASS CHECK (protection_class IS NULL OR protection_class IN (N'PUBLIC', N'INTERNAL', N'CONFIDENTIAL', N'SECRET')),
    CONSTRAINT CK_OBJECT_PROTECTION_MASK_CATEGORY CHECK (mask_category IS NULL OR UPPER(mask_category) <> N'PUBLIC'),
    CONSTRAINT CK_OBJECT_PROTECTION_SOURCE CHECK (source IN (N'ADMIN', N'OWNER', N'PROPOSAL', N'INGESTION'))
);

-- batch

-- =====================================================================================================================
-- Section 8: Data products, procedures, deputy relations and manifest proposals
-- =====================================================================================================================

-- 0028, 0039
CREATE TABLE dbo.DATA_PRODUCTS (
    tenant_id          NVARCHAR(128)    NOT NULL,
    product_schema     NVARCHAR(64)     NOT NULL,
    product_name       NVARCHAR(64)     NOT NULL,
    id                 NVARCHAR(36)     NOT NULL,
    kind               NVARCHAR(16)     NOT NULL,
    definition         NVARCHAR(MAX)    NOT NULL,
    definition_hash    NVARCHAR(64)     NOT NULL,
    base_objects_json  NVARCHAR(MAX)    NOT NULL,
    columns_json       NVARCHAR(MAX)    NOT NULL,
    created_by         NVARCHAR(256)    NOT NULL,
    authority          NVARCHAR(32)     NOT NULL,
    status             NVARCHAR(16)     NOT NULL,
    managed_by         NVARCHAR(64)     NULL,
    load_json          NVARCHAR(MAX)    NOT NULL,
    limits_json        NVARCHAR(MAX)    NOT NULL,
    description        NVARCHAR(1000)   NULL,
    version            INT              NOT NULL,
    created_at         DATETIMEOFFSET   NOT NULL,
    updated_at         DATETIMEOFFSET   NOT NULL,
    owner_group_sid    NVARCHAR(184)    NULL,
    default_class      NVARCHAR(16)     NULL,
    visibility         NVARCHAR(16)     NOT NULL CONSTRAINT DF_DATA_PRODUCTS_VISIBILITY DEFAULT N'ON_REQUEST',
    source_meta_json   NVARCHAR(MAX)    NULL,
    CONSTRAINT PK_DATA_PRODUCTS PRIMARY KEY (tenant_id, product_schema, product_name),
    CONSTRAINT ck_data_products_kind CHECK (kind IN (N'VIEW', N'PROCEDURE', N'SEMANTIC_MODEL')),
    CONSTRAINT ck_data_products_authority CHECK (authority IN (N'BASE_OWNER', N'DATA_PRODUCT_ADMIN', N'GIT_SYNC')),
    CONSTRAINT ck_data_products_status CHECK (status IN (N'ACTIVE', N'STALE', N'INVALID', N'RETIRED')),
    CONSTRAINT ck_data_products_default_class CHECK (default_class IS NULL OR default_class IN (N'PUBLIC', N'INTERNAL', N'CONFIDENTIAL', N'SECRET')),
    CONSTRAINT ck_data_products_visibility CHECK (visibility IN (N'OPEN', N'ON_REQUEST'))
);
CREATE UNIQUE INDEX uq_data_products_tenant_id ON dbo.DATA_PRODUCTS (tenant_id, id);

CREATE TABLE dbo.DATA_PRODUCT_VERSIONS (
    tenant_id          NVARCHAR(128)    NOT NULL,
    product_id         NVARCHAR(36)     NOT NULL,
    version            INT              NOT NULL,
    definition_hash    NVARCHAR(64)     NOT NULL,
    definition         NVARCHAR(MAX)    NOT NULL,
    author             NVARCHAR(256)    NOT NULL,
    authority          NVARCHAR(32)     NOT NULL,
    created_at         DATETIMEOFFSET   NOT NULL,
    CONSTRAINT PK_DATA_PRODUCT_VERSIONS PRIMARY KEY (tenant_id, product_id, version),
    CONSTRAINT ck_data_product_versions_authority CHECK (authority IN (N'BASE_OWNER', N'DATA_PRODUCT_ADMIN', N'GIT_SYNC'))
);

-- 0046
CREATE TABLE dbo.GOVERNANCE_MANIFEST_PROPOSALS (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_GOVERNANCE_MANIFEST_PROPOSALS PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    scope_name NVARCHAR(128) NOT NULL,
    submitted_by NVARCHAR(256) NOT NULL,
    submitted_at DATETIMEOFFSET NOT NULL,
    manifest_json NVARCHAR(MAX) NOT NULL,
    diff_json NVARCHAR(MAX) NOT NULL,
    state_hash NVARCHAR(64) NOT NULL,
    status NVARCHAR(16) NOT NULL,
    decided_by NVARCHAR(256) NULL,
    decided_at DATETIMEOFFSET NULL,
    reject_reason NVARCHAR(512) NULL,
    expires_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT ck_governance_manifest_proposals_status CHECK (status IN (N'PENDING', N'CONFIRMED', N'REJECTED', N'EXPIRED', N'SUPERSEDED'))
);
CREATE INDEX IX_GOVERNANCE_MANIFEST_PROPOSALS_SCOPE ON dbo.GOVERNANCE_MANIFEST_PROPOSALS (tenant_id, scope_name, status);
CREATE INDEX IX_GOVERNANCE_MANIFEST_PROPOSALS_EXPIRY ON dbo.GOVERNANCE_MANIFEST_PROPOSALS (status, expires_at);
-- Retention purge predicate (every status).
CREATE INDEX ix_governance_manifest_proposals_expires ON dbo.GOVERNANCE_MANIFEST_PROPOSALS (expires_at);

-- 0048
CREATE TABLE dbo.GOVERNANCE_DEPUTY_RELATIONS (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_GOVERNANCE_DEPUTY_RELATIONS PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    source NVARCHAR(64) NOT NULL,
    external_id NVARCHAR(256) NOT NULL,
    principal_ref NVARCHAR(256) NOT NULL,
    principal_lookup NVARCHAR(256) NOT NULL,
    principal_alt_lookup NVARCHAR(256) NULL,
    deputy_ref NVARCHAR(256) NOT NULL,
    deputy_lookup NVARCHAR(256) NOT NULL,
    deputy_alt_lookup NVARCHAR(256) NULL,
    valid_from DATETIMEOFFSET NOT NULL,
    valid_to DATETIMEOFFSET NOT NULL,
    created_by NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_by NVARCHAR(256) NULL,
    updated_at DATETIMEOFFSET NULL
);
CREATE UNIQUE INDEX UX_GOVERNANCE_DEPUTY_RELATIONS_EXTERNAL ON dbo.GOVERNANCE_DEPUTY_RELATIONS (tenant_id, source, external_id);
CREATE INDEX IX_GOVERNANCE_DEPUTY_RELATIONS_DEPUTY ON dbo.GOVERNANCE_DEPUTY_RELATIONS (tenant_id, deputy_lookup, valid_to);
CREATE INDEX IX_GOVERNANCE_DEPUTY_RELATIONS_DEPUTY_ALT ON dbo.GOVERNANCE_DEPUTY_RELATIONS (tenant_id, deputy_alt_lookup, valid_to);
CREATE INDEX IX_GOVERNANCE_DEPUTY_RELATIONS_PRINCIPAL ON dbo.GOVERNANCE_DEPUTY_RELATIONS (tenant_id, principal_lookup);

-- 0055
CREATE TABLE dbo.PROCEDURE_DEFINITIONS (
    tenant_id NVARCHAR(128) NOT NULL,
    name NVARCHAR(128) NOT NULL,
    yaml_content NVARCHAR(MAX) NOT NULL,
    yaml_hash NVARCHAR(64) NOT NULL,
    ddl_hash NVARCHAR(128) NULL,
    product_schema NVARCHAR(128) NOT NULL,
    product_name NVARCHAR(128) NOT NULL,
    procedure_name NVARCHAR(256) NOT NULL,
    data_source NVARCHAR(128) NOT NULL,
    origin NVARCHAR(32) NOT NULL,
    state NVARCHAR(32) NOT NULL,
    commit_sha NVARCHAR(64) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_PROCEDURE_DEFINITIONS PRIMARY KEY (tenant_id, name),
    CONSTRAINT ck_procedure_definitions_origin CHECK (origin IN (N'GIT')),
    CONSTRAINT ck_procedure_definitions_state CHECK (state IN (N'ACTIVE', N'RETIRED'))
);
CREATE INDEX IX_PROCEDURE_DEFINITIONS_STATE ON dbo.PROCEDURE_DEFINITIONS (state, updated_at);
CREATE INDEX IX_PROCEDURE_DEFINITIONS_PRODUCT ON dbo.PROCEDURE_DEFINITIONS (tenant_id, product_schema, product_name);

-- batch

-- =====================================================================================================================
-- Section 9: Identity (SCIM users, groups, memberships, locks, realm sync) and tenant registry
-- =====================================================================================================================

-- CR-ADG-31: tenant registry (grouped by NFKC + upper-case key; collided = 1 denies every spelling of the group)
CREATE TABLE dbo.TENANT_REGISTRY (
    normalized_key NVARCHAR(256) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(256) NOT NULL,
    collided INT NOT NULL DEFAULT 0,
    first_seen_at DATETIMEOFFSET NOT NULL
);

CREATE TABLE dbo.IDENTITY_USERS (
    tenant_id NVARCHAR(64) NOT NULL,
    realm_id NVARCHAR(64) NOT NULL,
    user_key NVARCHAR(128) NOT NULL,
    external_id NVARCHAR(128) NOT NULL,
    user_name NVARCHAR(256) NOT NULL,
    email NVARCHAR(256) NULL,
    display_name NVARCHAR(256) NULL,
    active BIT NOT NULL DEFAULT 1,
    deactivated_at DATETIMEOFFSET NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    object_sid NVARCHAR(184) NULL,
    immutable_id NVARCHAR(128) NULL,
    upn NVARCHAR(256) NULL,
    entra_object_id NVARCHAR(64) NULL,
    CONSTRAINT PK_IDENTITY_USERS PRIMARY KEY (tenant_id, realm_id, user_key)
);
CREATE UNIQUE INDEX UX_IDENTITY_USERS_EXT ON dbo.IDENTITY_USERS (tenant_id, realm_id, external_id);
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_object_sid ON dbo.IDENTITY_USERS (tenant_id, realm_id, object_sid) WHERE object_sid IS NOT NULL;
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_immutable_id ON dbo.IDENTITY_USERS (tenant_id, realm_id, immutable_id) WHERE immutable_id IS NOT NULL;
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_entra_oid ON dbo.IDENTITY_USERS (tenant_id, realm_id, entra_object_id) WHERE entra_object_id IS NOT NULL;
CREATE UNIQUE INDEX ix_identity_users_tenant_realm_upn ON dbo.IDENTITY_USERS (tenant_id, realm_id, upn) WHERE upn IS NOT NULL;

CREATE TABLE dbo.IDENTITY_GROUPS (
    tenant_id NVARCHAR(64) NOT NULL,
    realm_id NVARCHAR(64) NOT NULL,
    group_id NVARCHAR(128) NOT NULL,
    external_id NVARCHAR(128) NOT NULL,
    display_name NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    object_sid NVARCHAR(184) NULL,
    CONSTRAINT PK_IDENTITY_GROUPS PRIMARY KEY (tenant_id, realm_id, group_id)
);
CREATE UNIQUE INDEX UX_IDENTITY_GROUPS_EXT ON dbo.IDENTITY_GROUPS (tenant_id, realm_id, external_id);
CREATE UNIQUE INDEX ix_identity_groups_tenant_realm_object_sid ON dbo.IDENTITY_GROUPS (tenant_id, realm_id, object_sid) WHERE object_sid IS NOT NULL;

CREATE TABLE dbo.IDENTITY_GROUP_MEMBERS (
    tenant_id NVARCHAR(64) NOT NULL,
    realm_id NVARCHAR(64) NOT NULL,
    group_id NVARCHAR(128) NOT NULL,
    user_key NVARCHAR(128) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_IDENTITY_GROUP_MEMBERS PRIMARY KEY (tenant_id, realm_id, group_id, user_key)
);
CREATE INDEX IX_IDENTITY_GROUP_MEMBERS_USER ON dbo.IDENTITY_GROUP_MEMBERS (tenant_id, realm_id, user_key);

CREATE TABLE dbo.IDENTITY_LOCKS (
    tenant_id NVARCHAR(64) NOT NULL,
    realm_id NVARCHAR(64) NOT NULL,
    user_key NVARCHAR(128) NOT NULL,
    reason NVARCHAR(256) NOT NULL,
    source NVARCHAR(64) NOT NULL,
    locked_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_IDENTITY_LOCKS PRIMARY KEY (tenant_id, realm_id, user_key)
);

-- 0013
CREATE TABLE dbo.IDENTITY_GROUP_NESTING (
    tenant_id NVARCHAR(128) NOT NULL,
    realm_id NVARCHAR(128) NOT NULL,
    parent_group_id NVARCHAR(128) NOT NULL,
    child_group_id NVARCHAR(128) NOT NULL,
    -- Nonclustered: the 1024-byte key exceeds the 900-byte limit of a clustered index key.
    PRIMARY KEY NONCLUSTERED (tenant_id, realm_id, parent_group_id, child_group_id)
);
CREATE INDEX ix_identity_group_nesting_child ON dbo.IDENTITY_GROUP_NESTING (tenant_id, realm_id, child_group_id);

CREATE TABLE dbo.SCIM_REALM_SYNC_STATE (
    tenant_id NVARCHAR(128) NOT NULL,
    realm_id NVARCHAR(128) NOT NULL,
    last_contact_at DATETIMEOFFSET NULL,
    last_write_at DATETIMEOFFSET NULL,
    deprovision_epoch BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, realm_id)
);

-- batch

-- =====================================================================================================================
-- Section 10: Events: webhook outbox, CloudEvent subscriptions and CDC streams
-- =====================================================================================================================

-- durable webhook outbox (all times are Unix milliseconds)
CREATE TABLE dbo.WEBHOOK_OUTBOX (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    source INT NOT NULL,
    subscription_id NVARCHAR(128) NOT NULL,
    owner_tenant_id NVARCHAR(128) NULL,
    event_tenant_id NVARCHAR(128) NULL,
    event_id NVARCHAR(128) NOT NULL,
    event_type NVARCHAR(256) NOT NULL,
    event_source NVARCHAR(512) NOT NULL,
    event_time_ms BIGINT NOT NULL,
    payload_json NVARCHAR(MAX) NOT NULL,
    attempt INT NOT NULL,
    max_attempts INT NOT NULL,
    state INT NOT NULL,
    next_attempt_ms BIGINT NOT NULL,
    lease_until_ms BIGINT NULL,
    lease_owner NVARCHAR(128) NULL,
    last_status_code INT NULL,
    last_error_code NVARCHAR(64) NULL,
    created_ms BIGINT NOT NULL,
    updated_ms BIGINT NOT NULL,
    CONSTRAINT ck_webhook_outbox_source CHECK (source IN (0, 1)),
    CONSTRAINT ck_webhook_outbox_state CHECK (state IN (0, 1, 2, 3))
);
CREATE UNIQUE INDEX ux_webhook_outbox_dedupe ON dbo.WEBHOOK_OUTBOX (source, subscription_id, event_id);
CREATE INDEX ix_webhook_outbox_due ON dbo.WEBHOOK_OUTBOX (state, next_attempt_ms);
CREATE INDEX ix_webhook_outbox_lease ON dbo.WEBHOOK_OUTBOX (state, lease_until_ms);
CREATE INDEX ix_webhook_outbox_owner ON dbo.WEBHOOK_OUTBOX (owner_tenant_id, state);
CREATE INDEX ix_webhook_outbox_purge ON dbo.WEBHOOK_OUTBOX (state, updated_ms);

-- durable, fenced CDC watermarks
CREATE TABLE dbo.autheris_cdc_watermarks (
    source NVARCHAR(32) NOT NULL,
    domain_name NVARCHAR(128) NOT NULL,
    schema_name NVARCHAR(128) NOT NULL,
    table_name NVARCHAR(128) NOT NULL,
    watermark BIGINT NOT NULL,
    fencing_token BIGINT NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    updated_by NVARCHAR(256) NOT NULL,
    watermark_state NVARCHAR(MAX) NULL,
    CONSTRAINT PK_autheris_cdc_watermarks PRIMARY KEY (source, domain_name, schema_name, table_name)
);

-- Issue #99 (I1): governed CDC stream (durable, encrypted, fenced append; see PLAN-CDC-99)
CREATE TABLE dbo.autheris_cdc_streams (
    stream_id NVARCHAR(32) NOT NULL,
    source NVARCHAR(32) NOT NULL,
    domain_name NVARCHAR(128) NOT NULL,
    schema_name NVARCHAR(128) NOT NULL,
    table_name NVARCHAR(128) NOT NULL,
    status INT NOT NULL,
    activation_code NVARCHAR(64) NULL,
    head_offset BIGINT NOT NULL,
    tail_offset BIGINT NOT NULL,
    producer_fencing_token BIGINT NOT NULL,
    retention_fencing_token BIGINT NOT NULL,
    last_polled_ms BIGINT NULL,
    created_ms BIGINT NOT NULL,
    updated_ms BIGINT NOT NULL,
    CONSTRAINT PK_autheris_cdc_streams PRIMARY KEY (stream_id),
    CONSTRAINT ck_autheris_cdc_streams_status CHECK (status IN (1, 2, 3, 4))
);
CREATE UNIQUE INDEX ux_cdc_streams_table ON dbo.autheris_cdc_streams (source, domain_name, schema_name, table_name);

CREATE TABLE dbo.autheris_cdc_stream_events (
    stream_id NVARCHAR(32) NOT NULL,
    event_offset BIGINT NOT NULL,
    change_version BIGINT NOT NULL,
    kind INT NOT NULL,
    operation INT NULL,
    tenant_scope INT NOT NULL,
    tenant_id NVARCHAR(128) NULL,
    prior_tenant_id NVARCHAR(128) NULL,
    dek_id NVARCHAR(32) NOT NULL,
    payload VARBINARY(MAX) NOT NULL,
    produced_ms BIGINT NOT NULL,
    CONSTRAINT PK_autheris_cdc_stream_events PRIMARY KEY (stream_id, event_offset),
    CONSTRAINT ck_autheris_cdc_stream_events_kind CHECK (kind IN (1, 2, 3, 4)),
    CONSTRAINT ck_autheris_cdc_stream_events_operation CHECK (operation IS NULL OR operation IN (1, 2, 3, 4))
);
CREATE INDEX ix_cdc_stream_events_produced ON dbo.autheris_cdc_stream_events (stream_id, produced_ms);
CREATE INDEX ix_cdc_stream_events_dek ON dbo.autheris_cdc_stream_events (stream_id, dek_id);

CREATE TABLE dbo.autheris_cdc_row_images (
    stream_id NVARCHAR(32) NOT NULL,
    key_fingerprint VARBINARY(32) NOT NULL,
    tenant_scope INT NOT NULL,
    tenant_id NVARCHAR(128) NULL,
    dek_id NVARCHAR(32) NOT NULL,
    image VARBINARY(MAX) NOT NULL,
    event_offset BIGINT NOT NULL,
    updated_ms BIGINT NOT NULL,
    CONSTRAINT PK_autheris_cdc_row_images PRIMARY KEY (stream_id, key_fingerprint)
);
-- Crypto-shred of a retired data key: DELETE ... WHERE stream_id = @sid AND dek_id IN (...).
CREATE INDEX ix_cdc_row_images_dek ON dbo.autheris_cdc_row_images (stream_id, dek_id);

CREATE TABLE dbo.autheris_cdc_stream_keys (
    stream_id NVARCHAR(32) NOT NULL,
    dek_id NVARCHAR(32) NOT NULL,
    purpose INT NOT NULL,
    kek_id NVARCHAR(64) NOT NULL,
    wrapped_key VARBINARY(256) NOT NULL,
    created_ms BIGINT NOT NULL,
    retired_ms BIGINT NULL,
    CONSTRAINT PK_autheris_cdc_stream_keys PRIMARY KEY (stream_id, dek_id)
);
CREATE INDEX ix_cdc_stream_keys_kek ON dbo.autheris_cdc_stream_keys (kek_id);

-- durable CDC webhook (CloudEvent) subscriptions
CREATE TABLE dbo.CLOUDEVENT_SUBSCRIPTIONS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    tenant_id NVARCHAR(128) NOT NULL,
    target_url NVARCHAR(2048) NOT NULL,
    filter_table NVARCHAR(512) NOT NULL,
    filter_operations NVARCHAR(MAX) NULL,
    hmac_secret_protected NVARCHAR(MAX) NULL,
    is_enabled BIT NOT NULL,
    custom_headers_json NVARCHAR(MAX) NULL,
    created_by_sid NVARCHAR(256) NULL,
    created_by_groups_json NVARCHAR(MAX) NULL,
    created_by_roles_json NVARCHAR(MAX) NULL,
    created_ms BIGINT NOT NULL
);
CREATE INDEX ix_cloudevent_subs_tenant ON dbo.CLOUDEVENT_SUBSCRIPTIONS (tenant_id, is_enabled);

-- batch

-- =====================================================================================================================
-- Section 11: Usage accounting
-- =====================================================================================================================

CREATE TABLE dbo.CONSUMER_APP_QUERYNAME_DAILY (
    tenant_id NVARCHAR(128) NOT NULL,
    table_id NVARCHAR(128) NOT NULL,
    day DATE NOT NULL,
    application NVARCHAR(64) NOT NULL,
    query_name NVARCHAR(64) NOT NULL,
    calls BIGINT NOT NULL CONSTRAINT DF_CONSUMER_APP_QUERYNAME_DAILY_calls DEFAULT 0,
    CONSTRAINT PK_CONSUMER_APP_QUERYNAME_DAILY PRIMARY KEY (tenant_id, table_id, day, application, query_name)
);

-- 0017
CREATE TABLE dbo.USAGE_DAILY (
    day DATE NOT NULL,
    series_hash BINARY(32) NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    user_key NVARCHAR(184) NOT NULL,
    group_set_id CHAR(32) NOT NULL,
    billing_group NVARCHAR(184) NOT NULL,
    transport SMALLINT NOT NULL,
    application NVARCHAR(64) NOT NULL,
    client_id NVARCHAR(64) NOT NULL,
    data_source NVARCHAR(128) NOT NULL,
    table_id NVARCHAR(128) NOT NULL,
    requests BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_requests DEFAULT 0,
    queries BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_queries DEFAULT 0,
    rows_returned BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_rows_returned DEFAULT 0,
    rows_measured BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_rows_measured DEFAULT 0,
    bytes BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_bytes DEFAULT 0,
    duration_ms BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_duration_ms DEFAULT 0,
    analysis_cost BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_analysis_cost DEFAULT 0,
    source_compute_ms BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_source_compute_ms DEFAULT 0,
    source_compute_measured BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_source_compute_measured DEFAULT 0,
    source_cost_micros BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_source_cost_micros DEFAULT 0,
    source_cost_measured BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_source_cost_measured DEFAULT 0,
    allow_count BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_allow_count DEFAULT 0,
    deny_access BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_deny_access DEFAULT 0,
    deny_rate_limit BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_deny_rate_limit DEFAULT 0,
    deny_cost BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_deny_cost DEFAULT 0,
    deny_quota BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_deny_quota DEFAULT 0,
    deny_other BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_deny_other DEFAULT 0,
    errors BIGINT NOT NULL CONSTRAINT DF_USAGE_DAILY_errors DEFAULT 0,
    CONSTRAINT PK_USAGE_DAILY PRIMARY KEY (day, series_hash)
);
CREATE INDEX IX_USAGE_DAILY_TENANT_DAY ON dbo.USAGE_DAILY (tenant_id, day);
CREATE INDEX IX_USAGE_DAILY_TENANT_USER_DAY ON dbo.USAGE_DAILY (tenant_id, user_key, day);
CREATE INDEX IX_USAGE_DAILY_TENANT_TABLE_DAY ON dbo.USAGE_DAILY (tenant_id, table_id, day);
CREATE INDEX IX_USAGE_DAILY_TENANT_SOURCE_DAY ON dbo.USAGE_DAILY (tenant_id, data_source, day);
CREATE INDEX IX_USAGE_DAILY_TENANT_GROUP_SET_DAY ON dbo.USAGE_DAILY (tenant_id, group_set_id, day);

CREATE TABLE dbo.USAGE_GRANT_DAILY (
    day DATE NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    grant_id VARCHAR(128) NOT NULL,
    data_source NVARCHAR(128) NOT NULL,
    table_id NVARCHAR(128) NOT NULL,
    accesses BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_accesses DEFAULT 0,
    queries BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_queries DEFAULT 0,
    rows_returned BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_rows_returned DEFAULT 0,
    bytes BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_bytes DEFAULT 0,
    analysis_cost BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_analysis_cost DEFAULT 0,
    source_compute_ms BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_source_compute_ms DEFAULT 0,
    source_cost_micros BIGINT NOT NULL CONSTRAINT DF_USAGE_GRANT_DAILY_source_cost_micros DEFAULT 0,
    CONSTRAINT PK_USAGE_GRANT_DAILY PRIMARY KEY (day, tenant_id, grant_id, data_source, table_id)
);
CREATE INDEX IX_USAGE_GRANT_DAILY_TENANT_GRANT_DAY ON dbo.USAGE_GRANT_DAILY (tenant_id, grant_id, day);

CREATE TABLE dbo.USAGE_GROUP_SET (
    tenant_id NVARCHAR(128) NOT NULL,
    group_set_id CHAR(32) NOT NULL,
    group_sid VARCHAR(184) NOT NULL,
    first_seen DATE NOT NULL,
    CONSTRAINT PK_USAGE_GROUP_SET PRIMARY KEY (tenant_id, group_set_id, group_sid)
);
CREATE INDEX IX_USAGE_GROUP_SET_TENANT_SID ON dbo.USAGE_GROUP_SET (tenant_id, group_sid);

CREATE TABLE dbo.USAGE_GRANT_REF (
    tenant_id NVARCHAR(128) NOT NULL,
    grant_id VARCHAR(128) NOT NULL,
    valid_from DATETIMEOFFSET NULL,
    valid_until DATETIMEOFFSET NULL,
    first_seen DATE NOT NULL,
    last_seen DATE NOT NULL,
    CONSTRAINT PK_USAGE_GRANT_REF PRIMARY KEY (tenant_id, grant_id)
);

CREATE TABLE dbo.USAGE_TARIFF (
    tenant_id NVARCHAR(128) NOT NULL,
    data_source NVARCHAR(128) NOT NULL,
    version INT NOT NULL,
    valid_from DATE NOT NULL,
    valid_until DATE NULL,
    base_per_query DECIMAL(19,9) NOT NULL CONSTRAINT DF_USAGE_TARIFF_base_per_query DEFAULT 0,
    per_row DECIMAL(19,9) NOT NULL CONSTRAINT DF_USAGE_TARIFF_per_row DEFAULT 0,
    per_mib DECIMAL(19,9) NOT NULL CONSTRAINT DF_USAGE_TARIFF_per_mib DEFAULT 0,
    per_compute_second DECIMAL(19,9) NOT NULL CONSTRAINT DF_USAGE_TARIFF_per_compute_second DEFAULT 0,
    per_analysis_cost DECIMAL(19,9) NOT NULL CONSTRAINT DF_USAGE_TARIFF_per_analysis_cost DEFAULT 0,
    source_cost_factor DECIMAL(19,9) NOT NULL CONSTRAINT DF_USAGE_TARIFF_source_cost_factor DEFAULT 0,
    source_cost_unit NVARCHAR(32) NULL,
    unit_label NVARCHAR(32) NOT NULL,
    compute_basis SMALLINT NOT NULL CONSTRAINT DF_USAGE_TARIFF_compute_basis DEFAULT 0,
    created_by NVARCHAR(184) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    reason NVARCHAR(512) NOT NULL,
    CONSTRAINT PK_USAGE_TARIFF PRIMARY KEY (tenant_id, data_source, version)
);

-- batch

-- =====================================================================================================================
-- Section 12: Trusted documents, Unity Catalog provisioning and datasource secrets
-- =====================================================================================================================

CREATE TABLE dbo.TRUSTED_DOCUMENT_APPS (
    app_id NVARCHAR(64) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_TRUSTED_DOCUMENT_APPS PRIMARY KEY (app_id)
);

CREATE TABLE dbo.TRUSTED_DOCUMENT_APP_ORIGINS (
    app_id NVARCHAR(64) NOT NULL,
    origin NVARCHAR(256) NOT NULL,
    CONSTRAINT PK_TRUSTED_DOCUMENT_APP_ORIGINS PRIMARY KEY (app_id, origin),
    CONSTRAINT FK_TRUSTED_DOCUMENT_APP_ORIGINS_APP FOREIGN KEY (app_id) REFERENCES dbo.TRUSTED_DOCUMENT_APPS (app_id)
);

CREATE TABLE dbo.TRUSTED_DOCUMENT_APP_VERSIONS (
    app_id NVARCHAR(64) NOT NULL,
    version NVARCHAR(64) NOT NULL,
    status NVARCHAR(16) NOT NULL CONSTRAINT CK_TRUSTED_DOCUMENT_APP_VERSIONS_status CHECK (status IN (N'active', N'retired')),
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    retired_at DATETIMEOFFSET NULL,
    CONSTRAINT PK_TRUSTED_DOCUMENT_APP_VERSIONS PRIMARY KEY (app_id, version),
    CONSTRAINT FK_TRUSTED_DOCUMENT_APP_VERSIONS_APP FOREIGN KEY (app_id) REFERENCES dbo.TRUSTED_DOCUMENT_APPS (app_id)
);

CREATE TABLE dbo.TRUSTED_DOCUMENT_HASHES (
    app_id NVARCHAR(64) NOT NULL,
    version NVARCHAR(64) NOT NULL,
    hash CHAR(64) NOT NULL,
    CONSTRAINT PK_TRUSTED_DOCUMENT_HASHES PRIMARY KEY (app_id, version, hash),
    CONSTRAINT FK_TRUSTED_DOCUMENT_HASHES_VERSION FOREIGN KEY (app_id, version) REFERENCES dbo.TRUSTED_DOCUMENT_APP_VERSIONS (app_id, version)
);

CREATE TABLE dbo.TRUSTED_DOCUMENT_GENERATION (
    id INT NOT NULL PRIMARY KEY CHECK (id = 1),
    generation BIGINT NOT NULL
);
INSERT INTO dbo.TRUSTED_DOCUMENT_GENERATION (id, generation) VALUES (1, 0);

-- 0052
CREATE TABLE dbo.UC_PROVISIONED_PRIVILEGES (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_UC_PROVISIONED_PRIVILEGES PRIMARY KEY,
    data_source NVARCHAR(128) NOT NULL,
    securable_type NVARCHAR(16) NOT NULL,
    full_name NVARCHAR(400) NOT NULL,
    principal NVARCHAR(256) NOT NULL,
    principal_external_id NVARCHAR(64) NOT NULL,
    privilege NVARCHAR(32) NOT NULL,
    state NVARCHAR(16) NOT NULL,
    attempts INT NOT NULL,
    next_attempt_at DATETIMEOFFSET NULL,
    last_error_code NVARCHAR(64) NULL,
    applied_at DATETIMEOFFSET NULL,
    verified_at DATETIMEOFFSET NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT ck_uc_provisioned_privileges_securable_type CHECK (securable_type IN (N'CATALOG', N'SCHEMA', N'TABLE')),
    CONSTRAINT ck_uc_provisioned_privileges_state CHECK (state IN (N'PENDING', N'APPLIED', N'REVOKE_PENDING', N'FAILED'))
);
CREATE UNIQUE INDEX UX_UC_PROVISIONED_PRIVILEGES_KEY ON dbo.UC_PROVISIONED_PRIVILEGES (data_source, securable_type, full_name, principal_external_id, privilege);

CREATE TABLE dbo.UC_GRANT_PROVISIONING (
    tenant_id NVARCHAR(128) NOT NULL,
    consent_id NVARCHAR(36) NOT NULL,
    data_source NVARCHAR(128) NOT NULL,
    state NVARCHAR(16) NOT NULL,
    reason_code NVARCHAR(64) NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    verified_at DATETIMEOFFSET NULL,
    CONSTRAINT PK_UC_GRANT_PROVISIONING PRIMARY KEY (tenant_id, consent_id),
    CONSTRAINT ck_uc_grant_provisioning_state CHECK (state IN (N'PENDING', N'PROVISIONED', N'UNSUPPORTED', N'FAILED', N'REVOKED'))
);
CREATE INDEX IX_UC_GRANT_PROVISIONING_SOURCE ON dbo.UC_GRANT_PROVISIONING (tenant_id, data_source, state);

CREATE TABLE dbo.UC_PROVISIONING_FENCES (
    data_source NVARCHAR(128) NOT NULL CONSTRAINT PK_UC_PROVISIONING_FENCES PRIMARY KEY,
    fencing_token BIGINT NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL
);

-- 0053
CREATE TABLE dbo.UC_DRIFT_REVERT_INTENTS (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_UC_DRIFT_REVERT_INTENTS PRIMARY KEY,
    data_source NVARCHAR(128) NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    full_name NVARCHAR(400) NOT NULL,
    pairs_json NVARCHAR(MAX) NOT NULL,
    fencing_token BIGINT NOT NULL,
    created_at DATETIMEOFFSET NOT NULL
);
CREATE INDEX IX_UC_DRIFT_REVERT_INTENTS_SOURCE ON dbo.UC_DRIFT_REVERT_INTENTS (data_source, created_at);

-- 0060
CREATE TABLE dbo.DATASOURCE_SECRETS (
    secret_ref NVARCHAR(450)  NOT NULL,
    domain     NVARCHAR(64)   NOT NULL,
    kek_id     NVARCHAR(32)   NOT NULL,
    ciphertext VARBINARY(MAX) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_DATASOURCE_SECRETS PRIMARY KEY (secret_ref)
);

-- batch

-- =====================================================================================================================
-- Section 13: Lineage graph (persisted dbt lineage per tenant group)
-- =====================================================================================================================

-- One row per lineage node and tenant group. tenant_key is the lower-cased tenant id ('' for untenanted nodes); a write replaces the whole
-- group in one transaction. downstream_ids_json is a JSON array of node ids. The graph is held in memory; this is its durable copy.
-- Nonclustered PK: the 1280-byte composite key exceeds the 900-byte clustered key limit.
CREATE TABLE dbo.LINEAGE_NODES (
    tenant_key NVARCHAR(128) NOT NULL,
    node_id NVARCHAR(512) NOT NULL,
    name NVARCHAR(512) NOT NULL,
    node_type NVARCHAR(24) NOT NULL,
    downstream_ids_json NVARCHAR(MAX) NOT NULL,
    owner_team NVARCHAR(256) NULL,
    owner_email NVARCHAR(320) NULL,
    tenant_id NVARCHAR(128) NULL,
    source NVARCHAR(16) NOT NULL CONSTRAINT DF_LINEAGE_NODES_SOURCE DEFAULT N'DBT',
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_LINEAGE_NODES PRIMARY KEY NONCLUSTERED (tenant_key, node_id),
    CONSTRAINT CK_LINEAGE_NODES_SOURCE CHECK (source IN (N'DBT')),
    CONSTRAINT CK_LINEAGE_NODES_NODE_TYPE CHECK (node_type IN (N'TABLE', N'COLUMN', N'DASHBOARD', N'PIPELINE', N'EXTERNAL_SERVICE'))
);

-- Version of each tenant group's persisted graph (incremented by every replace).
CREATE TABLE dbo.LINEAGE_GRAPH_STATE (
    tenant_key NVARCHAR(128) NOT NULL,
    version BIGINT NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_LINEAGE_GRAPH_STATE PRIMARY KEY (tenant_key),
    CONSTRAINT CK_LINEAGE_GRAPH_STATE_VERSION CHECK (version >= 0)
);

-- batch

-- =====================================================================================================================
-- Section 14: Audit log (append-only hash chain), dead letters and purge checkpoints
-- =====================================================================================================================

-- rowid mirrors the SQLite rowid / PostgreSQL BIGSERIAL column: it defines the physical append order of the audit chain.
CREATE TABLE dbo.AUDIT_LOG_ENTRIES (
    rowid BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
    id NVARCHAR(128) NOT NULL,
    occurred_at NVARCHAR(64) NOT NULL,
    event_type NVARCHAR(128) NOT NULL,
    actor_sid NVARCHAR(256) NOT NULL,
    target_table NVARCHAR(512) NOT NULL,
    target_column NVARCHAR(256) NULL,
    decision NVARCHAR(64) NOT NULL,
    trace_id NVARCHAR(128) NOT NULL,
    details_json NVARCHAR(MAX) NOT NULL,
    prev_hash NVARCHAR(128) NOT NULL,
    entry_hash NVARCHAR(128) NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    seq BIGINT NOT NULL,
    -- Computed by the engine (never written by the application, not part of the hash input): makes the case-insensitive target filter sargable.
    target_table_lc AS LOWER(target_table) PERSISTED NOT NULL
);
CREATE INDEX idx_audit_actor_sid ON dbo.AUDIT_LOG_ENTRIES (actor_sid, occurred_at);
-- Access paths of the audit reads: tenant listing (newest first), tenant + target object (case-insensitive), retention by occurred_at.
CREATE INDEX ix_audit_tenant_seq ON dbo.AUDIT_LOG_ENTRIES (tenant_id, seq);
CREATE INDEX ix_audit_tenant_target ON dbo.AUDIT_LOG_ENTRIES (tenant_id, target_table_lc, seq);
CREATE INDEX ix_audit_occurred ON dbo.AUDIT_LOG_ENTRIES (occurred_at);

-- Second line of defence against forks / duplicate sequence numbers.
CREATE UNIQUE INDEX idx_audit_seq ON dbo.AUDIT_LOG_ENTRIES (seq);

-- AU-05: Dead-letter queue for failed audit batches
CREATE TABLE dbo.AUDIT_DEAD_LETTER (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    batch_json NVARCHAR(MAX) NOT NULL,
    error_message NVARCHAR(MAX) NOT NULL,
    failed_at DATETIMEOFFSET NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL
);

CREATE TABLE dbo.AUDIT_PURGE_CHECKPOINTS (
    id NVARCHAR(128) NOT NULL PRIMARY KEY,
    first_surviving_seq BIGINT NOT NULL,
    surviving_prev_hash NVARCHAR(128) NOT NULL,
    purged_count BIGINT NOT NULL,
    purged_through_utc NVARCHAR(64) NOT NULL,
    created_at NVARCHAR(64) NOT NULL,
    signature NVARCHAR(128) NOT NULL,
    external_signature NVARCHAR(MAX) NULL
);

-- SQL Server cannot attach a trigger to TRUNCATE TABLE. A table that is referenced by a foreign key cannot be truncated,
-- so this (always empty) guard table blocks TRUNCATE on the audit table, mirroring the PostgreSQL TRUNCATE trigger.
CREATE TABLE dbo.AUDIT_LOG_TRUNCATE_GUARD (
    id INT NOT NULL PRIMARY KEY,
    seq BIGINT NULL,
    CONSTRAINT fk_audit_truncate_guard FOREIGN KEY (seq) REFERENCES dbo.AUDIT_LOG_ENTRIES (seq)
);

-- Append-only guard of the audit log. UPDATE is always rejected (also with the purge flag). A DELETE passes only when all three hold: the
-- purge flag is set in the session context, the statement runs in the owner context (inside dbo.autheris_audit_purge_batch, which runs
-- WITH EXECUTE AS OWNER, or as dbo itself), and every deleted row lies below the latest purge checkpoint. Without a checkpoint nothing can be
-- deleted. A session that sets the flag itself gains nothing.
-- batch
CREATE TRIGGER dbo.trg_audit_append_only ON dbo.AUDIT_LOG_ENTRIES
INSTEAD OF UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    IF (SELECT COUNT(*) FROM inserted) = 0
       AND CAST(SESSION_CONTEXT(N'audit_purge_authorized') AS bit) = 1
       AND USER_NAME() = N'dbo'
       AND (SELECT COUNT(*) FROM deleted d
            WHERE d.seq >= ISNULL((SELECT MAX(p.first_surviving_seq) FROM dbo.AUDIT_PURGE_CHECKPOINTS p), 0)) = 0
    BEGIN
        DELETE e
        FROM dbo.AUDIT_LOG_ENTRIES e
        INNER JOIN deleted d ON e.rowid = d.rowid;
        RETURN;
    END;
    THROW 50042, 'AUDIT_LOG_ENTRIES is append-only', 1;
END;

-- Retention purge (runs in the owner context): the runtime login needs EXECUTE on this procedure and no DELETE on the audit table. It deletes
-- at most @batchSize rows with seq <= @maxSeq, never at or above the latest signed purge checkpoint, and fails closed without a checkpoint or
-- when the checkpoint does not match the live chain. Returns the number of deleted rows as a one-row result.
-- batch
CREATE PROCEDURE dbo.autheris_audit_purge_batch
    @maxSeq BIGINT,
    @batchSize INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @firstSurviving BIGINT;
    DECLARE @survivingPrevHash NVARCHAR(128);
    DECLARE @upper BIGINT;
    DECLARE @batchUpper BIGINT;
    DECLARE @count INT;

    IF @batchSize IS NULL OR @batchSize < 1 OR @maxSeq IS NULL
        THROW 50043, 'audit purge refused: invalid arguments', 1;

    SELECT TOP (1) @firstSurviving = p.first_surviving_seq, @survivingPrevHash = p.surviving_prev_hash
    FROM dbo.AUDIT_PURGE_CHECKPOINTS p
    ORDER BY p.first_surviving_seq DESC;
    IF @firstSurviving IS NULL
        THROW 50043, 'audit purge refused: no purge checkpoint', 1;

    IF (SELECT COUNT(*) FROM dbo.AUDIT_LOG_ENTRIES e WHERE e.seq = @firstSurviving AND e.prev_hash = @survivingPrevHash) = 0
        THROW 50043, 'audit purge refused: the purge checkpoint does not match the audit chain', 1;

    SET @upper = CASE WHEN @maxSeq < @firstSurviving - 1 THEN @maxSeq ELSE @firstSurviving - 1 END;
    SELECT @batchUpper = MAX(b.seq), @count = COUNT(*)
    FROM (SELECT TOP (@batchSize) e.seq FROM dbo.AUDIT_LOG_ENTRIES e WHERE e.seq <= @upper ORDER BY e.seq ASC) b;

    IF @count > 0
    BEGIN
        EXEC sp_set_session_context @key = N'audit_purge_authorized', @value = 1;
        BEGIN TRY
            DELETE FROM dbo.AUDIT_LOG_ENTRIES WHERE seq <= @batchUpper;
        END TRY
        BEGIN CATCH
            EXEC sp_set_session_context @key = N'audit_purge_authorized', @value = NULL;
            THROW;
        END CATCH;
        EXEC sp_set_session_context @key = N'audit_purge_authorized', @value = NULL;
    END;

    SELECT ISNULL(@count, 0) AS deleted_count;
END;

-- Append-only guard of the signed ledgers (grant records, purge checkpoints). Tampering stays detectable through the hash chains and
-- signatures; this guard prevents it.
-- batch
CREATE TRIGGER dbo.trg_grant_records_append_only ON dbo.GRANT_RECORDS
AFTER UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50045, 'GRANT_RECORDS is append-only', 1;
END;

-- batch
CREATE TRIGGER dbo.trg_audit_purge_checkpoints_append_only ON dbo.AUDIT_PURGE_CHECKPOINTS
AFTER UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50045, 'AUDIT_PURGE_CHECKPOINTS is append-only', 1;
END;

-- Consent events are immutable; only the retention purge deletes them.
-- batch
CREATE TRIGGER dbo.trg_consent_events_no_update ON dbo.CONSENT_EVENTS
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50045, 'CONSENT_EVENTS rows are immutable', 1;
END;

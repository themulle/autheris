-- guard: SELECT COUNT(*) FROM sys.tables WHERE name = N'data_contract_state'
-- Governance schema step 0008 (sqlserver), issue #1971: persistent data contracts. One row per governed table (qualified_name is the lower-case
-- qualified name and is not a foreign key, so re-creating a catalog table keeps its contract). Assertions carry the latest result, the
-- evaluation table keeps the history (one row per reported run), and data_contract_state holds the generation every write increments in
-- the same transaction, so replicas detect changes by comparing one number.
CREATE TABLE dbo.data_contracts (
    id NVARCHAR(128) NOT NULL CONSTRAINT pk_data_contracts PRIMARY KEY,
    source_contract_id NVARCHAR(256) NULL,
    source_object NVARCHAR(256) NULL,
    qualified_name NVARCHAR(512) NOT NULL,
    data_source NVARCHAR(128) NOT NULL,
    schema_name NVARCHAR(256) NOT NULL,
    table_name NVARCHAR(256) NOT NULL,
    contract_version NVARCHAR(64) NOT NULL,
    status NVARCHAR(16) NOT NULL,
    enforcement NVARCHAR(8) NOT NULL CONSTRAINT df_data_contracts_enforcement DEFAULT N'WARN',
    result_max_age_minutes INT NULL,
    sla_json NVARCHAR(MAX) NULL,
    metadata_json NVARCHAR(MAX) NULL,
    content_hash NVARCHAR(64) NOT NULL,
    row_version BIGINT NOT NULL,
    updated_by NVARCHAR(256) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT ck_data_contracts_status CHECK (status IN (N'DRAFT', N'ACTIVE', N'BROKEN', N'DEPRECATED')),
    CONSTRAINT ck_data_contracts_enforcement CHECK (enforcement IN (N'OFF', N'WARN', N'BLOCK'))
);
CREATE UNIQUE INDEX ux_data_contracts_qualified_name ON dbo.data_contracts (qualified_name);
CREATE INDEX ix_data_contracts_source ON dbo.data_contracts (source_contract_id);

CREATE TABLE dbo.data_contract_assertions (
    contract_id NVARCHAR(128) NOT NULL,
    assertion_id NVARCHAR(128) NOT NULL,
    assertion_type NVARCHAR(32) NOT NULL,
    column_name NVARCHAR(256) NULL,
    rule_json NVARCHAR(MAX) NULL,
    severity NVARCHAR(16) NOT NULL,
    state NVARCHAR(8) NOT NULL CONSTRAINT df_data_contract_assertions_state DEFAULT N'UNKNOWN',
    reason_code NVARCHAR(256) NULL,
    evaluated_at DATETIMEOFFSET NULL,
    expires_at DATETIMEOFFSET NULL,
    CONSTRAINT pk_data_contract_assertions PRIMARY KEY (contract_id, assertion_id),
    CONSTRAINT fk_data_contract_assertions_contract FOREIGN KEY (contract_id) REFERENCES dbo.data_contracts (id) ON DELETE CASCADE,
    CONSTRAINT ck_data_contract_assertions_assertion_type CHECK (assertion_type IN (N'FRESHNESS', N'ROW_COUNT', N'SQL_EXPRESSION', N'COMPLETENESS', N'SCHEMA_COMPLIANCE')),
    CONSTRAINT ck_data_contract_assertions_severity CHECK (severity IN (N'INFO', N'WARNING', N'CRITICAL')),
    CONSTRAINT ck_data_contract_assertions_state CHECK (state IN (N'UNKNOWN', N'PASS', N'FAIL'))
);

CREATE TABLE dbo.data_contract_evaluations (
    id NVARCHAR(36) NOT NULL CONSTRAINT pk_data_contract_evaluations PRIMARY KEY,
    contract_id NVARCHAR(128) NOT NULL,
    assertion_id NVARCHAR(128) NOT NULL,
    passed BIT NOT NULL,
    reason_code NVARCHAR(256) NULL,
    source NVARCHAR(64) NOT NULL,
    run_id NVARCHAR(128) NOT NULL,
    reported_by NVARCHAR(256) NOT NULL,
    evaluated_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT fk_data_contract_evaluations_contract FOREIGN KEY (contract_id) REFERENCES dbo.data_contracts (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ux_data_contract_evaluations_run ON dbo.data_contract_evaluations (contract_id, assertion_id, source, run_id);
CREATE INDEX ix_data_contract_evaluations_evaluated ON dbo.data_contract_evaluations (evaluated_at);

CREATE TABLE dbo.data_contract_state (
    id BIGINT NOT NULL CONSTRAINT pk_data_contract_state PRIMARY KEY,
    generation BIGINT NOT NULL,
    CONSTRAINT ck_data_contract_state_singleton CHECK (id = 1)
);
INSERT INTO dbo.data_contract_state (id, generation) VALUES (1, 1);

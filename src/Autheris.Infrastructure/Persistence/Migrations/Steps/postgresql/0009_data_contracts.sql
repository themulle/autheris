-- guard: SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'data_contract_state'
-- Governance schema step 0009 (postgresql), issue #1971: persistent data contracts. One row per governed table (qualified_name is the lower-case
-- qualified name and is not a foreign key, so re-creating a catalog table keeps its contract). Assertions carry the latest result, the
-- evaluation table keeps the history (one row per reported run), and data_contract_state holds the generation every write increments in
-- the same transaction, so replicas detect changes by comparing one number.
CREATE TABLE data_contracts (
    id VARCHAR(128) PRIMARY KEY,
    source_contract_id VARCHAR(256) NULL,
    source_object VARCHAR(256) NULL,
    qualified_name VARCHAR(512) NOT NULL,
    data_source VARCHAR(256) NOT NULL,
    schema_name VARCHAR(256) NOT NULL,
    table_name VARCHAR(256) NOT NULL,
    contract_version VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL,
    enforcement VARCHAR(8) NOT NULL DEFAULT 'WARN',
    result_max_age_minutes INTEGER NULL,
    sla_json TEXT NULL,
    metadata_json TEXT NULL,
    content_hash VARCHAR(64) NOT NULL,
    row_version BIGINT NOT NULL,
    updated_by VARCHAR(256) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT ck_data_contracts_status CHECK (status IN ('DRAFT', 'ACTIVE', 'BROKEN', 'DEPRECATED')),
    CONSTRAINT ck_data_contracts_enforcement CHECK (enforcement IN ('OFF', 'WARN', 'BLOCK'))
);
CREATE UNIQUE INDEX ux_data_contracts_qualified_name ON data_contracts (qualified_name);
CREATE INDEX ix_data_contracts_source ON data_contracts (source_contract_id);

CREATE TABLE data_contract_assertions (
    contract_id VARCHAR(128) NOT NULL,
    assertion_id VARCHAR(128) NOT NULL,
    assertion_type VARCHAR(32) NOT NULL,
    column_name VARCHAR(256) NULL,
    rule_json TEXT NULL,
    severity VARCHAR(16) NOT NULL,
    state VARCHAR(8) NOT NULL DEFAULT 'UNKNOWN',
    reason_code VARCHAR(256) NULL,
    evaluated_at TIMESTAMPTZ NULL,
    expires_at TIMESTAMPTZ NULL,
    CONSTRAINT pk_data_contract_assertions PRIMARY KEY (contract_id, assertion_id),
    CONSTRAINT fk_data_contract_assertions_contract FOREIGN KEY (contract_id) REFERENCES data_contracts (id) ON DELETE CASCADE,
    CONSTRAINT ck_data_contract_assertions_assertion_type CHECK (assertion_type IN ('FRESHNESS', 'ROW_COUNT', 'SQL_EXPRESSION', 'COMPLETENESS', 'SCHEMA_COMPLIANCE')),
    CONSTRAINT ck_data_contract_assertions_severity CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    CONSTRAINT ck_data_contract_assertions_state CHECK (state IN ('UNKNOWN', 'PASS', 'FAIL'))
);

CREATE TABLE data_contract_evaluations (
    id VARCHAR(36) PRIMARY KEY,
    contract_id VARCHAR(128) NOT NULL,
    assertion_id VARCHAR(128) NOT NULL,
    passed BOOLEAN NOT NULL,
    reason_code VARCHAR(256) NULL,
    source VARCHAR(64) NOT NULL,
    run_id VARCHAR(128) NOT NULL,
    reported_by VARCHAR(256) NOT NULL,
    evaluated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_data_contract_evaluations_contract FOREIGN KEY (contract_id) REFERENCES data_contracts (id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX ux_data_contract_evaluations_run ON data_contract_evaluations (contract_id, assertion_id, source, run_id);
CREATE INDEX ix_data_contract_evaluations_evaluated ON data_contract_evaluations (evaluated_at);

CREATE TABLE data_contract_state (
    id BIGINT PRIMARY KEY,
    generation BIGINT NOT NULL,
    CONSTRAINT ck_data_contract_state_singleton CHECK (id = 1)
);
INSERT INTO data_contract_state (id, generation) VALUES (1, 1);

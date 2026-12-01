-- Governance schema step 0055 (PostgreSQL): Git-synced procedure declarations (issue #1364).

CREATE TABLE IF NOT EXISTS procedure_definitions (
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
    PRIMARY KEY (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS ix_procedure_definitions_state
    ON procedure_definitions (state, updated_at);

CREATE INDEX IF NOT EXISTS ix_procedure_definitions_product
    ON procedure_definitions (tenant_id, product_schema, product_name);

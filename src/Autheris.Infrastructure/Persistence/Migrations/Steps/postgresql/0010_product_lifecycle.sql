-- guard: SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'data_product_refresh_requests'
-- Governance schema step 0010 (postgresql), issue #1971: product lifecycle and the records around it. The lifecycle is a column of its own, never
-- a status value, because a load writes the status and must not change the lifecycle. Every existing product reads as PUBLISHED. Intake
-- decisions, load runs and refresh requests belong to a product and go with it.
ALTER TABLE data_products ADD COLUMN lifecycle VARCHAR(16) NOT NULL DEFAULT 'PUBLISHED' CONSTRAINT ck_data_products_lifecycle CHECK (lifecycle IN ('PROPOSED', 'IN_REVIEW', 'DEFERRED', 'REJECTED', 'PUBLISHED', 'DEPRECATED'));
ALTER TABLE data_products ADD COLUMN sunset_at TIMESTAMPTZ NULL;
ALTER TABLE data_products ADD COLUMN replacement_schema VARCHAR(64) NULL;
ALTER TABLE data_products ADD COLUMN replacement_name VARCHAR(64) NULL;

CREATE TABLE data_product_intake_decisions (
    id VARCHAR(36) PRIMARY KEY,
    product_id VARCHAR(36) NOT NULL,
    decision VARCHAR(8) NOT NULL,
    reason VARCHAR(1024) NULL,
    decided_by VARCHAR(256) NOT NULL,
    decided_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_data_product_intake_decisions_product FOREIGN KEY (product_id) REFERENCES data_products (id) ON DELETE CASCADE,
    CONSTRAINT ck_data_product_intake_decisions_decision CHECK (decision IN ('BUILD', 'EXTEND', 'DEFER', 'REJECT'))
);
CREATE INDEX ix_data_product_intake_decisions_product ON data_product_intake_decisions (product_id, decided_at);

CREATE TABLE data_product_load_runs (
    id VARCHAR(36) PRIMARY KEY,
    product_id VARCHAR(36) NOT NULL,
    node_id VARCHAR(64) NOT NULL,
    trigger_kind VARCHAR(16) NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    duration_ms BIGINT NOT NULL,
    row_count BIGINT NULL,
    byte_count BIGINT NULL,
    succeeded BOOLEAN NOT NULL,
    error_code VARCHAR(64) NULL,
    cost_micros BIGINT NULL,
    CONSTRAINT fk_data_product_load_runs_product FOREIGN KEY (product_id) REFERENCES data_products (id) ON DELETE CASCADE
);
CREATE INDEX ix_data_product_load_runs_product ON data_product_load_runs (product_id, started_at);
CREATE INDEX ix_data_product_load_runs_started ON data_product_load_runs (started_at);

CREATE TABLE data_product_refresh_requests (
    product_id VARCHAR(36) PRIMARY KEY,
    reason VARCHAR(256) NULL,
    requested_by VARCHAR(256) NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    not_before TIMESTAMPTZ NULL,
    CONSTRAINT fk_data_product_refresh_requests_product FOREIGN KEY (product_id) REFERENCES data_products (id) ON DELETE CASCADE
);

-- guard: SELECT COUNT(*) FROM sys.tables WHERE name = N'data_product_refresh_requests'
-- Governance schema step 0011 (sqlserver), issue #1971: product lifecycle and the records around it. The lifecycle is a column of its own, never
-- a status value, because a load writes the status and must not change the lifecycle. Every existing product reads as PUBLISHED. Intake
-- decisions, load runs and refresh requests belong to a product and go with it.
ALTER TABLE dbo.data_products ADD lifecycle NVARCHAR(16) NOT NULL CONSTRAINT df_data_products_lifecycle DEFAULT N'PUBLISHED' CONSTRAINT ck_data_products_lifecycle CHECK (lifecycle IN (N'PROPOSED', N'IN_REVIEW', N'DEFERRED', N'REJECTED', N'PUBLISHED', N'DEPRECATED'));
ALTER TABLE dbo.data_products ADD sunset_at DATETIMEOFFSET NULL;
ALTER TABLE dbo.data_products ADD replacement_schema NVARCHAR(64) NULL;
ALTER TABLE dbo.data_products ADD replacement_name NVARCHAR(64) NULL;

CREATE TABLE dbo.data_product_intake_decisions (
    id NVARCHAR(36) NOT NULL CONSTRAINT pk_data_product_intake_decisions PRIMARY KEY,
    product_id NVARCHAR(36) NOT NULL,
    decision NVARCHAR(8) NOT NULL,
    reason NVARCHAR(1024) NULL,
    decided_by NVARCHAR(256) NOT NULL,
    decided_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT fk_data_product_intake_decisions_product FOREIGN KEY (product_id) REFERENCES dbo.data_products (id) ON DELETE CASCADE,
    CONSTRAINT ck_data_product_intake_decisions_decision CHECK (decision IN (N'BUILD', N'EXTEND', N'DEFER', N'REJECT'))
);
CREATE INDEX ix_data_product_intake_decisions_product ON dbo.data_product_intake_decisions (product_id, decided_at);

CREATE TABLE dbo.data_product_load_runs (
    id NVARCHAR(36) NOT NULL CONSTRAINT pk_data_product_load_runs PRIMARY KEY,
    product_id NVARCHAR(36) NOT NULL,
    node_id NVARCHAR(64) NOT NULL,
    trigger_kind NVARCHAR(16) NOT NULL,
    started_at DATETIMEOFFSET NOT NULL,
    duration_ms BIGINT NOT NULL,
    row_count BIGINT NULL,
    byte_count BIGINT NULL,
    succeeded BIT NOT NULL,
    error_code NVARCHAR(64) NULL,
    cost_micros BIGINT NULL,
    CONSTRAINT fk_data_product_load_runs_product FOREIGN KEY (product_id) REFERENCES dbo.data_products (id) ON DELETE CASCADE
);
CREATE INDEX ix_data_product_load_runs_product ON dbo.data_product_load_runs (product_id, started_at);
CREATE INDEX ix_data_product_load_runs_started ON dbo.data_product_load_runs (started_at);

CREATE TABLE dbo.data_product_refresh_requests (
    product_id NVARCHAR(36) NOT NULL CONSTRAINT pk_data_product_refresh_requests PRIMARY KEY,
    reason NVARCHAR(256) NULL,
    requested_by NVARCHAR(256) NOT NULL,
    requested_at DATETIMEOFFSET NOT NULL,
    not_before DATETIMEOFFSET NULL,
    CONSTRAINT fk_data_product_refresh_requests_product FOREIGN KEY (product_id) REFERENCES dbo.data_products (id) ON DELETE CASCADE
);

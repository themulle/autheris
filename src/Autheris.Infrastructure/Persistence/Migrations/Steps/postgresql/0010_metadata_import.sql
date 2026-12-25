-- guard: SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'metadata_proposals'
-- Governance schema step 0010 (postgresql), issue #1971: metadata imports and reviewable proposals. A run records one import (plan hash,
-- counts, submitter). A proposal is a change that needs a second person: it is bound to the hash of the state it was computed against,
-- expires, and is decided once (the conditional update on status is the only way out of PENDING). The justification is the reason the submitter gives,
-- the reason the one of the decider.
CREATE TABLE metadata_import_runs (
    id VARCHAR(36) PRIMARY KEY,
    kind VARCHAR(32) NOT NULL,
    commit_id VARCHAR(128) NULL,
    repository VARCHAR(256) NULL,
    plan_hash VARCHAR(64) NOT NULL,
    document_count INTEGER NOT NULL,
    submitted_by VARCHAR(256) NOT NULL,
    applied_at TIMESTAMPTZ NULL,
    counts_json TEXT NULL
);

CREATE TABLE metadata_proposals (
    id VARCHAR(36) PRIMARY KEY,
    run_id VARCHAR(36) NULL,
    qualified_name VARCHAR(512) NOT NULL,
    column_name VARCHAR(256) NULL,
    change_kind VARCHAR(64) NOT NULL,
    current_value TEXT NULL,
    proposed_value TEXT NULL,
    state_hash VARCHAR(64) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'PENDING',
    submitted_by VARCHAR(256) NOT NULL,
    submitted_at TIMESTAMPTZ NOT NULL,
    decided_by VARCHAR(256) NULL,
    decided_at TIMESTAMPTZ NULL,
    reason VARCHAR(1024) NULL,
    justification VARCHAR(1024) NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_metadata_proposals_run FOREIGN KEY (run_id) REFERENCES metadata_import_runs (id),
    CONSTRAINT ck_metadata_proposals_status CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED'))
);
CREATE INDEX ix_metadata_proposals_status_expires ON metadata_proposals (status, expires_at);
CREATE INDEX ix_metadata_proposals_name_status ON metadata_proposals (qualified_name, status);
CREATE INDEX ix_metadata_proposals_run ON metadata_proposals (run_id);

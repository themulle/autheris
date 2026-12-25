-- guard: SELECT COUNT(*) FROM sys.tables WHERE name = N'metadata_proposals'
-- Governance schema step 0010 (sqlserver), issue #1971: metadata imports and reviewable proposals. A run records one import (plan hash,
-- counts, submitter). A proposal is a change that needs a second person: it is bound to the hash of the state it was computed against,
-- expires, and is decided once (the conditional update on status is the only way out of PENDING). The justification is the reason the submitter gives,
-- the reason the one of the decider.
CREATE TABLE dbo.metadata_import_runs (
    id NVARCHAR(36) NOT NULL CONSTRAINT pk_metadata_import_runs PRIMARY KEY,
    kind NVARCHAR(32) NOT NULL,
    commit_id NVARCHAR(128) NULL,
    repository NVARCHAR(256) NULL,
    plan_hash NVARCHAR(64) NOT NULL,
    document_count INT NOT NULL,
    submitted_by NVARCHAR(256) NOT NULL,
    applied_at DATETIMEOFFSET NULL,
    counts_json NVARCHAR(MAX) NULL
);

CREATE TABLE dbo.metadata_proposals (
    id NVARCHAR(36) NOT NULL CONSTRAINT pk_metadata_proposals PRIMARY KEY,
    run_id NVARCHAR(36) NULL,
    qualified_name NVARCHAR(512) NOT NULL,
    column_name NVARCHAR(256) NULL,
    change_kind NVARCHAR(64) NOT NULL,
    current_value NVARCHAR(MAX) NULL,
    proposed_value NVARCHAR(MAX) NULL,
    state_hash NVARCHAR(64) NOT NULL,
    status NVARCHAR(16) NOT NULL CONSTRAINT df_metadata_proposals_status DEFAULT N'PENDING',
    submitted_by NVARCHAR(256) NOT NULL,
    submitted_at DATETIMEOFFSET NOT NULL,
    decided_by NVARCHAR(256) NULL,
    decided_at DATETIMEOFFSET NULL,
    reason NVARCHAR(1024) NULL,
    justification NVARCHAR(1024) NULL,
    expires_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT fk_metadata_proposals_run FOREIGN KEY (run_id) REFERENCES dbo.metadata_import_runs (id),
    CONSTRAINT ck_metadata_proposals_status CHECK (status IN (N'PENDING', N'APPROVED', N'REJECTED', N'EXPIRED'))
);
CREATE INDEX ix_metadata_proposals_status_expires ON dbo.metadata_proposals (status, expires_at);
CREATE INDEX ix_metadata_proposals_name_status ON dbo.metadata_proposals (qualified_name, status);
CREATE INDEX ix_metadata_proposals_run ON dbo.metadata_proposals (run_id);

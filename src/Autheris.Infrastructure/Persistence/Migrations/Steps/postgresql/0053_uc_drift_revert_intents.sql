-- Governance schema step 0053 (PostgreSQL): open Unity Catalog drift-revert intents (issue #1321).
-- uc_drift_revert_intents records each pending table drift-revert intent in the same fenced transaction as the REVERTING audit
-- entry and is deleted in the same transaction as the outcome audit entry (REVERTED, REVERT_FAILED, REVERT_UNKNOWN, SECURABLE_GONE).
-- Principal names live in pairs_json only until completion and never appear in the audit log.

CREATE TABLE IF NOT EXISTS uc_drift_revert_intents (
    id VARCHAR(36) NOT NULL PRIMARY KEY,
    data_source VARCHAR(128) NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    full_name VARCHAR(400) NOT NULL,
    pairs_json TEXT NOT NULL,
    fencing_token BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_uc_drift_revert_intents_source
    ON uc_drift_revert_intents (data_source, created_at);

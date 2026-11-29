-- Governance schema step 0053 (SQL Server): open Unity Catalog drift-revert intents (issue #1321).
-- UC_DRIFT_REVERT_INTENTS records each pending table drift-revert intent in the same fenced transaction as the REVERTING audit
-- entry and is deleted in the same transaction as the outcome audit entry (REVERTED, REVERT_FAILED, REVERT_UNKNOWN, SECURABLE_GONE).
-- Principal names live in pairs_json only until completion and never appear in the audit log.

IF OBJECT_ID(N'dbo.UC_DRIFT_REVERT_INTENTS', N'U') IS NULL
CREATE TABLE dbo.UC_DRIFT_REVERT_INTENTS (
    id NVARCHAR(36) NOT NULL CONSTRAINT PK_UC_DRIFT_REVERT_INTENTS PRIMARY KEY,
    data_source NVARCHAR(128) NOT NULL,
    tenant_id NVARCHAR(128) NOT NULL,
    full_name NVARCHAR(400) NOT NULL,
    pairs_json NVARCHAR(MAX) NOT NULL,
    fencing_token BIGINT NOT NULL,
    created_at DATETIMEOFFSET NOT NULL
);
-- batch
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_UC_DRIFT_REVERT_INTENTS_SOURCE' AND object_id = OBJECT_ID(N'dbo.UC_DRIFT_REVERT_INTENTS'))
    CREATE INDEX IX_UC_DRIFT_REVERT_INTENTS_SOURCE ON dbo.UC_DRIFT_REVERT_INTENTS (data_source, created_at);

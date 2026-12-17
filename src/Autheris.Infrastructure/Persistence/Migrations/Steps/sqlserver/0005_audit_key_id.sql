-- phase3: I1862-STEP0005
-- guard: SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'dbo.AUDIT_LOG_ENTRIES') AND name = N'key_id'
-- Governance schema step 0005 (sqlserver), issue #1862: audit HMAC key rotation. Every new audit entry records the id of the HMAC key
-- that hashed it, so verification selects the key by id and the key can rotate. The column is additive and nullable: existing entries
-- keep no key id and verify with the legacy key; the hash input (12-field canonical layout) is unchanged.
ALTER TABLE dbo.AUDIT_LOG_ENTRIES ADD key_id NVARCHAR(64) NULL;

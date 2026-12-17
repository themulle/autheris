-- phase3: I1862-STEP0005
-- guard: SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'audit_log_entries' AND column_name = 'key_id'
-- Governance schema step 0005 (postgresql), issue #1862: audit HMAC key rotation. Every new audit entry records the id of the HMAC key
-- that hashed it, so verification selects the key by id and the key can rotate. The column is additive and nullable: existing entries
-- keep no key id and verify with the legacy key; the hash input (12-field canonical layout) is unchanged.
ALTER TABLE AUDIT_LOG_ENTRIES ADD key_id VARCHAR(64) NULL;

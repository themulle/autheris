-- guard: SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'datasource_secrets' AND column_name = 'previous_expires_at'
-- Governance schema step 0007 (postgresql), issue #1936: replaceable datasource secrets. A replaced value keeps its predecessor (ciphertext
-- and key id) until previous_expires_at for rollback; the maintenance pass purges it afterwards. The columns are additive and nullable:
-- existing rows have no previous version, and the reference (primary key) never changes.
ALTER TABLE datasource_secrets ADD COLUMN previous_ciphertext BYTEA NULL, ADD COLUMN previous_kek_id VARCHAR(32) NULL, ADD COLUMN previous_expires_at TIMESTAMPTZ NULL;

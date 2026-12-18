-- guard: SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'dbo.DATASOURCE_SECRETS') AND name = N'previous_expires_at'
-- Governance schema step 0007 (sqlserver), issue #1936: replaceable datasource secrets. A replaced value keeps its predecessor (ciphertext
-- and key id) until previous_expires_at for rollback; the maintenance pass purges it afterwards. The columns are additive and nullable:
-- existing rows have no previous version, and the reference (primary key) never changes.
ALTER TABLE dbo.DATASOURCE_SECRETS ADD previous_ciphertext VARBINARY(MAX) NULL, previous_kek_id NVARCHAR(32) NULL, previous_expires_at DATETIMEOFFSET NULL;

-- phase3: I2042-CLEAR-ORIGIN
-- guard: SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'dbo.CONSENT_COLUMN_RULES') AND name = N'clear_origin'
-- Governance schema step (sqlserver), issue #2042: why a column rule says clear. SNAPSHOT: the column was not protected when the rule was
-- written; RELEASE: the author stated it in clear while it was protected; NULL: stored without an origin (existing rows, and rows of a
-- replica of the previous version), which counts as SNAPSHOT. The column is additive and nullable.
-- Existing rows become RELEASE only where the stored data proves it: a manifest grant that was never renewed, whose table-wide mask override is
-- not younger than the grant, without an earlier manifest grant of the same grantee, table and clear column from before that override.
ALTER TABLE dbo.CONSENT_COLUMN_RULES ADD clear_origin NVARCHAR(16) NULL CONSTRAINT ck_consent_column_rules_clear_origin CHECK (clear_origin IS NULL OR clear_origin IN (N'SNAPSHOT', N'RELEASE'));
-- batch
UPDATE x
SET clear_origin = N'RELEASE'
FROM dbo.CONSENT_COLUMN_RULES x
WHERE x.access_level = 2 AND EXISTS (
    SELECT 1 FROM dbo.CONSENTS c JOIN dbo.COLUMN_MASK_OVERRIDES m ON m.table_column_id = x.table_column_id AND m.code IS NULL AND m.updated_at <= c.valid_from
    WHERE c.id = x.consent_id AND c.effect = N'ALLOW' AND c.grant_source = N'DECLARATIVE' AND c.renewal_count = 0
      AND NOT EXISTS (
        SELECT 1 FROM dbo.CONSENTS p JOIN dbo.CONSENT_COLUMN_RULES r ON r.consent_id = p.id
        WHERE p.id <> c.id AND p.grant_source = N'DECLARATIVE' AND p.table_id = c.table_id AND p.grantee_type = c.grantee_type AND p.grantee_sid = c.grantee_sid
          AND p.valid_from < m.updated_at AND r.access_level = 2 AND LOWER(r.column_name) = LOWER(x.column_name)));

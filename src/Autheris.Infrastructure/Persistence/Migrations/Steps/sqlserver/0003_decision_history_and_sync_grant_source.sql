-- phase3: I1818-STEP0003
-- guard: SELECT 1 FROM sys.triggers WHERE name = N'trg_access_profile_assignment_decisions_append_only'
-- Governance schema step 0003 (SQL Server), issues #1818 (GOV2-4) and #1814 (DB-22).
-- 1. The OpenMetadata sync consents get their own persisted grant source OPENMETADATA_SYNC instead of the shared marker request id
--    0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19: existing marker rows move to the new source and lose the marker (consent_request_id NULL).
--    The grant source CHECKs of CONSENTS and GRANT_RECORDS admit the new value; existing ledger rows are not touched (append-only, hashed).
-- 2. The two request-generation unique indexes no longer name the marker: sync consents carry no request id, so the predicate is
--    the request id alone. The new indexes replace ux_consents_request_generation and ux_consents_request_item_generation.
-- 3. ACCESS_PROFILE_ASSIGNMENT_DECISIONS is append-only history: the cascade from ACCESS_PROFILES is dropped (a decision survives the
--    deletion of its profile; profile_id stays as a plain value) and UPDATE/DELETE are rejected by an append-only trigger.
ALTER TABLE dbo.CONSENTS DROP CONSTRAINT ck_consents_grant_source;
ALTER TABLE dbo.GRANT_RECORDS DROP CONSTRAINT ck_grant_records_grant_source;
UPDATE dbo.CONSENTS SET grant_source = N'OPENMETADATA_SYNC', consent_request_id = NULL WHERE consent_request_id = N'0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19';
ALTER TABLE dbo.CONSENTS ADD CONSTRAINT ck_consents_grant_source CHECK (grant_source IN (N'CONSENT_REQUEST', N'ACCESS_PROFILE', N'OWNER', N'BULK', N'DECLARATIVE', N'ACCESS_PLAN', N'SELF_GRANT', N'OPENMETADATA_SYNC'));
ALTER TABLE dbo.GRANT_RECORDS ADD CONSTRAINT ck_grant_records_grant_source CHECK (grant_source IN (N'CONSENT_REQUEST', N'ACCESS_PROFILE', N'OWNER', N'BULK', N'DECLARATIVE', N'ACCESS_PLAN', N'SELF_GRANT', N'OPENMETADATA_SYNC'));
DROP INDEX ux_consents_request_generation ON dbo.CONSENTS;
DROP INDEX ux_consents_request_item_generation ON dbo.CONSENTS;
CREATE UNIQUE INDEX ux_consents_request_renewal ON dbo.CONSENTS (consent_request_id, renewal_count)
        WHERE consent_request_id IS NOT NULL AND profile_item_no IS NULL;
CREATE UNIQUE INDEX ux_consents_request_item_renewal ON dbo.CONSENTS (consent_request_id, profile_item_no, renewal_count)
        WHERE consent_request_id IS NOT NULL AND profile_item_no IS NOT NULL;
ALTER TABLE dbo.ACCESS_PROFILE_ASSIGNMENT_DECISIONS DROP CONSTRAINT FK_ACCESS_PROFILE_ASSIGNMENT_DECISIONS_PROFILE;

-- batch
CREATE TRIGGER dbo.trg_access_profile_assignment_decisions_append_only ON dbo.ACCESS_PROFILE_ASSIGNMENT_DECISIONS
AFTER UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 50045, 'ACCESS_PROFILE_ASSIGNMENT_DECISIONS is append-only', 1;
END;

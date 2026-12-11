-- phase3: I1818-STEP0003
-- guard: SELECT 1 FROM pg_rules WHERE rulename = 'access_profile_assignment_decisions_no_delete'
-- Governance schema step 0003 (PostgreSQL), issues #1818 (GOV2-4) and #1814 (DB-22).
-- 1. The OpenMetadata sync consents get their own persisted grant source OPENMETADATA_SYNC instead of the shared marker request id
--    0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19: existing marker rows move to the new source and lose the marker (consent_request_id NULL).
--    The grant source CHECKs of CONSENTS and GRANT_RECORDS admit the new value; existing ledger rows are not touched (append-only, hashed).
-- 2. The two request-generation unique indexes no longer name the marker: sync consents carry no request id, so the predicate is
--    the request id alone. The new indexes replace ux_consents_request_generation and ux_consents_request_item_generation.
-- 3. ACCESS_PROFILE_ASSIGNMENT_DECISIONS is append-only history: the cascade from ACCESS_PROFILES is dropped (a decision survives the
--    deletion of its profile; profile_id stays as a plain value) and an UPDATE or DELETE that matches a row is rejected. A step cannot
--    create a trigger (the step lint refuses EXECUTE), so two rules route a matching UPDATE or DELETE to a function that raises.
ALTER TABLE CONSENTS DROP CONSTRAINT ck_consents_grant_source;
ALTER TABLE GRANT_RECORDS DROP CONSTRAINT ck_grant_records_grant_source;
UPDATE CONSENTS SET grant_source = 'OPENMETADATA_SYNC', consent_request_id = NULL WHERE consent_request_id = '0e3d5c1a-7b2f-4c8e-9a61-5f0d2b7c4e19';
ALTER TABLE CONSENTS ADD CONSTRAINT ck_consents_grant_source CHECK (grant_source IN ('CONSENT_REQUEST', 'ACCESS_PROFILE', 'OWNER', 'BULK', 'DECLARATIVE', 'ACCESS_PLAN', 'SELF_GRANT', 'OPENMETADATA_SYNC'));
ALTER TABLE GRANT_RECORDS ADD CONSTRAINT ck_grant_records_grant_source CHECK (grant_source IN ('CONSENT_REQUEST', 'ACCESS_PROFILE', 'OWNER', 'BULK', 'DECLARATIVE', 'ACCESS_PLAN', 'SELF_GRANT', 'OPENMETADATA_SYNC'));
DROP INDEX ux_consents_request_generation;
DROP INDEX ux_consents_request_item_generation;
CREATE UNIQUE INDEX ux_consents_request_renewal
    ON CONSENTS (consent_request_id, renewal_count)
    WHERE consent_request_id IS NOT NULL AND profile_item_no IS NULL;
CREATE UNIQUE INDEX ux_consents_request_item_renewal
    ON CONSENTS (consent_request_id, profile_item_no, renewal_count)
    WHERE consent_request_id IS NOT NULL AND profile_item_no IS NOT NULL;
ALTER TABLE access_profile_assignment_decisions DROP CONSTRAINT fk_profile_assignment_decisions_profile;
CREATE FUNCTION autheris_decision_history_append_only() RETURNS boolean AS $history$
BEGIN
    RAISE EXCEPTION 'access_profile_assignment_decisions is append-only' USING ERRCODE = '42501';
END;
$history$ LANGUAGE plpgsql;
CREATE RULE access_profile_assignment_decisions_no_update AS ON UPDATE TO access_profile_assignment_decisions
    DO INSTEAD SELECT autheris_decision_history_append_only() WHERE OLD.decision_id IS NOT NULL;
CREATE RULE access_profile_assignment_decisions_no_delete AS ON DELETE TO access_profile_assignment_decisions
    DO INSTEAD SELECT autheris_decision_history_append_only() WHERE OLD.decision_id IS NOT NULL;

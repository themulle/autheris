-- Governance schema step 0002 (PostgreSQL): access profile assignments get a server-generated id and a decision state (PENDING, APPROVED, REJECTED) with the reject audit columns. Additive; the approver columns are not touched.
-- guard: SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'ux_access_profile_assignments_id'
ALTER TABLE access_profile_assignments ADD COLUMN IF NOT EXISTS assignment_id UUID NULL;
ALTER TABLE access_profile_assignments ADD COLUMN IF NOT EXISTS status VARCHAR(16) NULL;
ALTER TABLE access_profile_assignments ADD COLUMN IF NOT EXISTS rejected_by VARCHAR(256) NULL;
ALTER TABLE access_profile_assignments ADD COLUMN IF NOT EXISTS rejected_at TIMESTAMPTZ NULL;
ALTER TABLE access_profile_assignments ADD COLUMN IF NOT EXISTS reject_reason VARCHAR(512) NULL;
UPDATE access_profile_assignments SET assignment_id = gen_random_uuid() WHERE assignment_id IS NULL;
UPDATE access_profile_assignments SET status = CASE WHEN approved_by IS NOT NULL THEN 'APPROVED' ELSE 'PENDING' END WHERE status IS NULL;
ALTER TABLE access_profile_assignments ALTER COLUMN assignment_id SET NOT NULL;
ALTER TABLE access_profile_assignments ALTER COLUMN status SET NOT NULL;
ALTER TABLE access_profile_assignments DROP CONSTRAINT IF EXISTS ck_access_profile_assignments_status;
ALTER TABLE access_profile_assignments ADD CONSTRAINT ck_access_profile_assignments_status CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED'));
CREATE INDEX IF NOT EXISTS ix_access_profile_assignments_status ON access_profile_assignments (tenant_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS ux_access_profile_assignments_id ON access_profile_assignments (tenant_id, assignment_id);

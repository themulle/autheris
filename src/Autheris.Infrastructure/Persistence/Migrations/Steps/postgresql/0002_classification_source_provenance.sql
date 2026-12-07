-- guard: SELECT 1 FROM information_schema.check_constraints WHERE constraint_name = 'ck_column_classifications_source'
-- Governance schema step 0002 (PostgreSQL): record the origin (ADMIN, OWNER, PROPOSAL, INGESTION) of each OBJECT_PROTECTION row, as COLUMN_CLASSIFICATIONS already does, so column writers can enforce source precedence. Existing protection rows are backfilled as ADMIN because their origin is unknown and a manual decision is the fail-closed assumption. Legacy source values are normalised before the CHECK constraints are added.
ALTER TABLE OBJECT_PROTECTION ADD COLUMN IF NOT EXISTS source VARCHAR(16) NOT NULL DEFAULT 'ADMIN';
UPDATE COLUMN_CLASSIFICATIONS SET source = 'OWNER' WHERE source = 'product';
UPDATE COLUMN_CLASSIFICATIONS SET source = 'ADMIN' WHERE source NOT IN ('ADMIN', 'OWNER', 'PROPOSAL', 'INGESTION');
UPDATE OBJECT_PROTECTION SET source = 'ADMIN' WHERE source NOT IN ('ADMIN', 'OWNER', 'PROPOSAL', 'INGESTION');
ALTER TABLE OBJECT_PROTECTION ADD CONSTRAINT ck_object_protection_source CHECK (source IN ('ADMIN', 'OWNER', 'PROPOSAL', 'INGESTION'));
ALTER TABLE COLUMN_CLASSIFICATIONS ADD CONSTRAINT ck_column_classifications_source CHECK (source IN ('ADMIN', 'OWNER', 'PROPOSAL', 'INGESTION'));

-- Governance schema step 0058 (PostgreSQL): record origin of each TABLE_RELATIONS row (manual vs dbt) so manifest re-imports prune only vanished dbt-owned relations. Additive and idempotent.
ALTER TABLE TABLE_RELATIONS ADD COLUMN IF NOT EXISTS source VARCHAR(16) NOT NULL DEFAULT 'manual' CONSTRAINT ck_table_relations_source CHECK (source IN ('manual', 'dbt'));

-- Governance schema step 0057 (PostgreSQL): allow 'semantic_model' in TABLES.object_kind check constraint. Forward-only and idempotent.
ALTER TABLE TABLES DROP CONSTRAINT IF EXISTS ck_tables_object_kind;
ALTER TABLE TABLES ADD CONSTRAINT ck_tables_object_kind CHECK (object_kind IN ('table', 'view', 'metric_view', 'procedure', 'semantic_model'));

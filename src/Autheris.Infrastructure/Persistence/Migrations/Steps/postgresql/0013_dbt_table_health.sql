-- guard: SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'table_catalog_settings' AND column_name = 'dbt_health_status'
-- min-compatible-version: 0008 (adds columns that older builds do not read; they keep the dbt state of their own process, as before)
-- Governance schema step 0013 (postgresql), issue #2066: what every replica must know of the dbt runs, next to the catalog settings of a table: the
-- health of the table (0 healthy, 1 degraded, 2 quarantined) with the failed tests, and the dbt model of the table with the tests that read it.
-- The columns are additive and nullable; NULL: no run was recorded, or the table is no model of the last manifest.
ALTER TABLE TABLE_CATALOG_SETTINGS ADD COLUMN dbt_health_status SMALLINT NULL;
ALTER TABLE TABLE_CATALOG_SETTINGS ADD COLUMN dbt_health_json TEXT NULL;
ALTER TABLE TABLE_CATALOG_SETTINGS ADD COLUMN dbt_model_json TEXT NULL;

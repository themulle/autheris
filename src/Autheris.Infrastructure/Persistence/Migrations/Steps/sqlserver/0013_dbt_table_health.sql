-- guard: SELECT COUNT(*) FROM sys.columns WHERE object_id = OBJECT_ID(N'dbo.TABLE_CATALOG_SETTINGS') AND name = N'dbt_health_status'
-- min-compatible-version: 0008 (adds columns that older builds do not read; they keep the dbt state of their own process, as before)
-- Governance schema step 0013 (sqlserver), issue #2066: what every replica must know of the dbt runs, next to the catalog settings of a table: the
-- health of the table (0 healthy, 1 degraded, 2 quarantined) with the failed tests, and the dbt model of the table with the tests that read it.
-- The columns are additive and nullable; NULL: no run was recorded, or the table is no model of the last manifest.
ALTER TABLE dbo.TABLE_CATALOG_SETTINGS ADD dbt_health_status SMALLINT NULL, dbt_health_json NVARCHAR(MAX) NULL, dbt_model_json NVARCHAR(MAX) NULL;

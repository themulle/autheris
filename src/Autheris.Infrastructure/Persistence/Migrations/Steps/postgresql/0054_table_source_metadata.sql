-- Governance schema step 0054 (PostgreSQL): dbt source-level description and sanitized metadata on TABLES (issue #1349). Forward-only and idempotent.
ALTER TABLE TABLES ADD COLUMN IF NOT EXISTS source_description TEXT NULL;
ALTER TABLE TABLES ADD COLUMN IF NOT EXISTS source_meta_json TEXT NULL;

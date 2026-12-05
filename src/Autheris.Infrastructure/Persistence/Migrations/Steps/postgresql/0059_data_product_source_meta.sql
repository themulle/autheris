-- Governance schema step 0059 (PostgreSQL): Git sync source metadata on data_products. Forward-only and idempotent.
ALTER TABLE data_products ADD COLUMN IF NOT EXISTS source_meta_json TEXT NULL;

-- Governance schema step 0059 (SQL Server): Git sync source metadata on dbo.DATA_PRODUCTS. Forward-only and idempotent.
IF COL_LENGTH(N'dbo.DATA_PRODUCTS', N'source_meta_json') IS NULL ALTER TABLE dbo.DATA_PRODUCTS ADD source_meta_json NVARCHAR(MAX) NULL;

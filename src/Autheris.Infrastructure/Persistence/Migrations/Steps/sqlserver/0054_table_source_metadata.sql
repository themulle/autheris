-- Governance schema step 0054 (SQL Server): dbt source-level description and sanitized metadata on dbo.TABLES (issue #1349). Forward-only and idempotent.
IF COL_LENGTH(N'dbo.TABLES', N'source_description') IS NULL ALTER TABLE dbo.TABLES ADD source_description NVARCHAR(MAX) NULL;
-- batch
IF COL_LENGTH(N'dbo.TABLES', N'source_meta_json') IS NULL ALTER TABLE dbo.TABLES ADD source_meta_json NVARCHAR(MAX) NULL;

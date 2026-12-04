-- Governance schema step 0057 (SQL Server): allow 'semantic_model' in dbo.TABLES.object_kind check constraint. Forward-only and idempotent.
IF OBJECT_ID(N'dbo.CK_TABLES_object_kind', N'C') IS NOT NULL ALTER TABLE dbo.TABLES DROP CONSTRAINT CK_TABLES_object_kind;
-- batch
ALTER TABLE dbo.TABLES ADD CONSTRAINT CK_TABLES_object_kind CHECK (object_kind IN (N'table', N'view', N'metric_view', N'procedure', N'semantic_model'));

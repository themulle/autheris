-- guard: SELECT 1 FROM sys.check_constraints WHERE name = N'CK_COLUMN_CLASSIFICATIONS_SOURCE'
-- Governance schema step 0002 (SQL Server): record the origin (ADMIN, OWNER, PROPOSAL, INGESTION) of each OBJECT_PROTECTION row, as COLUMN_CLASSIFICATIONS already does, so column writers can enforce source precedence. Existing protection rows are backfilled as ADMIN because their origin is unknown and a manual decision is the fail-closed assumption, except that a row whose updated_by is exactly one of the two known ingestion actors (system:dbt-sync, system:openmetadata-sync), is stamped INGESTION so a sync keeps updating the rows it created (exact match, never a prefix). Legacy source values are normalised before the CHECK constraints are added.
IF COL_LENGTH(N'dbo.OBJECT_PROTECTION', N'source') IS NULL ALTER TABLE dbo.OBJECT_PROTECTION ADD source NVARCHAR(16) NOT NULL CONSTRAINT DF_OBJECT_PROTECTION_source DEFAULT N'ADMIN';
-- batch
UPDATE dbo.COLUMN_CLASSIFICATIONS SET source = N'OWNER' WHERE source = N'product';
UPDATE dbo.COLUMN_CLASSIFICATIONS SET source = N'ADMIN' WHERE source NOT IN (N'ADMIN', N'OWNER', N'PROPOSAL', N'INGESTION');
UPDATE dbo.OBJECT_PROTECTION SET source = N'ADMIN' WHERE source NOT IN (N'ADMIN', N'OWNER', N'PROPOSAL', N'INGESTION');
UPDATE dbo.OBJECT_PROTECTION SET source = N'INGESTION' WHERE updated_by IN (N'system:dbt-sync', N'system:openmetadata-sync');
ALTER TABLE dbo.OBJECT_PROTECTION ADD CONSTRAINT CK_OBJECT_PROTECTION_SOURCE CHECK (source IN (N'ADMIN', N'OWNER', N'PROPOSAL', N'INGESTION'));
ALTER TABLE dbo.COLUMN_CLASSIFICATIONS ADD CONSTRAINT CK_COLUMN_CLASSIFICATIONS_SOURCE CHECK (source IN (N'ADMIN', N'OWNER', N'PROPOSAL', N'INGESTION'));

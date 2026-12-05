-- Governance schema step 0060 (SQL Server): encrypted server-managed datasource secrets (AES-256-GCM ciphertext only). Forward-only and idempotent.
IF OBJECT_ID(N'dbo.DATASOURCE_SECRETS', N'U') IS NULL
CREATE TABLE dbo.DATASOURCE_SECRETS (
    secret_ref NVARCHAR(450)  NOT NULL,
    domain     NVARCHAR(64)   NOT NULL,
    kek_id     NVARCHAR(32)   NOT NULL,
    ciphertext VARBINARY(MAX) NOT NULL,
    created_at DATETIMEOFFSET NOT NULL,
    CONSTRAINT PK_DATASOURCE_SECRETS PRIMARY KEY (secret_ref)
);

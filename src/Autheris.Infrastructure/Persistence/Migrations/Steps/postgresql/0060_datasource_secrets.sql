-- Governance schema step 0060 (PostgreSQL): encrypted server-managed datasource secrets (AES-256-GCM ciphertext only). Forward-only and idempotent.
CREATE TABLE IF NOT EXISTS datasource_secrets (
    secret_ref VARCHAR(450) NOT NULL,
    domain     VARCHAR(64)  NOT NULL,
    kek_id     VARCHAR(32)  NOT NULL,
    ciphertext BYTEA        NOT NULL,
    created_at TIMESTAMPTZ  NOT NULL,
    CONSTRAINT pk_datasource_secrets PRIMARY KEY (secret_ref)
);

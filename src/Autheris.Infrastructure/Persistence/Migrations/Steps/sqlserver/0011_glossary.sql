-- guard: SELECT COUNT(*) FROM sys.tables WHERE name = N'glossary_state'
-- Governance schema step 0011 (sqlserver), issue #1971: glossaries. One row per glossary document and one per term. A term is stored under its
-- lower-case id, which is unique across all glossaries, so a binding names exactly one term. glossary_state holds the generation every write
-- increments in the same transaction, so replicas detect changes by comparing one number. Bindings are part of the catalog, not of this step.
CREATE TABLE dbo.glossaries (
    id NVARCHAR(128) NOT NULL CONSTRAINT pk_glossaries PRIMARY KEY,
    glossary_version NVARCHAR(64) NOT NULL,
    row_version BIGINT NOT NULL,
    updated_by NVARCHAR(256) NOT NULL,
    updated_at DATETIMEOFFSET NOT NULL
);

CREATE TABLE dbo.glossary_concepts (
    concept_ref NVARCHAR(128) NOT NULL CONSTRAINT pk_glossary_concepts PRIMARY KEY,
    glossary_id NVARCHAR(128) NOT NULL,
    position INT NOT NULL,
    concept_json NVARCHAR(MAX) NOT NULL,
    CONSTRAINT fk_glossary_concepts_glossary FOREIGN KEY (glossary_id) REFERENCES dbo.glossaries (id) ON DELETE CASCADE
);
CREATE INDEX ix_glossary_concepts_glossary ON dbo.glossary_concepts (glossary_id, position);

CREATE TABLE dbo.glossary_state (
    id BIGINT NOT NULL CONSTRAINT pk_glossary_state PRIMARY KEY,
    generation BIGINT NOT NULL,
    CONSTRAINT ck_glossary_state_singleton CHECK (id = 1)
);
INSERT INTO dbo.glossary_state (id, generation) VALUES (1, 1);

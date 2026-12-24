-- guard: SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'glossary_state'
-- Governance schema step 0011 (postgresql), issue #1971: glossaries. One row per glossary document and one per term. A term is stored under its
-- lower-case id, which is unique across all glossaries, so a binding names exactly one term. glossary_state holds the generation every write
-- increments in the same transaction, so replicas detect changes by comparing one number. Bindings are part of the catalog, not of this step.
CREATE TABLE glossaries (
    id VARCHAR(128) PRIMARY KEY,
    glossary_version VARCHAR(64) NOT NULL,
    row_version BIGINT NOT NULL,
    updated_by VARCHAR(256) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE glossary_concepts (
    concept_ref VARCHAR(128) PRIMARY KEY,
    glossary_id VARCHAR(128) NOT NULL,
    position INTEGER NOT NULL,
    concept_json TEXT NOT NULL,
    CONSTRAINT fk_glossary_concepts_glossary FOREIGN KEY (glossary_id) REFERENCES glossaries (id) ON DELETE CASCADE
);
CREATE INDEX ix_glossary_concepts_glossary ON glossary_concepts (glossary_id, position);

CREATE TABLE glossary_state (
    id BIGINT PRIMARY KEY,
    generation BIGINT NOT NULL,
    CONSTRAINT ck_glossary_state_singleton CHECK (id = 1)
);
INSERT INTO glossary_state (id, generation) VALUES (1, 1);

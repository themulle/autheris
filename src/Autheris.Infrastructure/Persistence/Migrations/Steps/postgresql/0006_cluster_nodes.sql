-- guard: SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'cluster_nodes'
-- Governance schema step 0006 (postgresql), issue #1854: runtime peer detection. Every gateway replica keeps one heartbeat row; a replica
-- that sees other live replicas while the configuration has no shared cluster state (Redis) reports a topology conflict. All timestamps
-- are written and compared with database time, so node clocks never matter.
CREATE TABLE cluster_nodes (
    node_id VARCHAR(64) PRIMARY KEY,
    node_name VARCHAR(128) NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    shared_state BOOLEAN NOT NULL
);

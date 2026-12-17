-- guard: SELECT COUNT(*) FROM sys.tables WHERE name = N'cluster_nodes'
-- Governance schema step 0006 (sqlserver), issue #1854: runtime peer detection. Every gateway replica keeps one heartbeat row; a replica
-- that sees other live replicas while the configuration has no shared cluster state (Redis) reports a topology conflict. All timestamps
-- are written and compared with database time, so node clocks never matter.
CREATE TABLE dbo.cluster_nodes (
    node_id NVARCHAR(64) NOT NULL CONSTRAINT pk_cluster_nodes PRIMARY KEY,
    node_name NVARCHAR(128) NOT NULL,
    started_at DATETIMEOFFSET NOT NULL,
    last_seen_at DATETIMEOFFSET NOT NULL,
    shared_state BIT NOT NULL
);

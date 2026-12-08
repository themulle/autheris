-- Metrics of the measurement window as one JSON object (psql -At).
-- Variables: t0 and t1 (epoch seconds of the window), database "governance" for the chain and "postgres" for the samples:
-- the orchestrator pipes this file into psql connected to "governance" and passes the sample aggregates as lock_wait_seconds
-- and max_waiters (computed from bench_audit_lock_samples in "postgres" by lock_sample_aggregate.sql).
-- Latency per row = commit timestamp of the row minus its occurred_at (same host clock).
WITH win AS (
    SELECT to_timestamp(:t0::double precision) AS t0, to_timestamp(:t1::double precision) AS t1
), rows_in AS (
    SELECT a.event_type, a.decision, a.target_table,
           EXTRACT(EPOCH FROM (pg_xact_commit_timestamp(a.xmin) - a.occurred_at::timestamptz)) AS latency_s
    FROM audit_log_entries a, win
    WHERE a.occurred_at::timestamptz >= win.t0 AND a.occurred_at::timestamptz < win.t1
), allow_rows AS (
    SELECT latency_s FROM rows_in
    WHERE decision = 'ALLOW' AND target_table LIKE 'job:%' AND event_type IN ('ASYNC_JOB_SUBMITTED', 'ASYNC_JOB_DOWNLOADED')
)
SELECT json_build_object(
    'allowRowsPerSecond', (SELECT count(*) FROM allow_rows)::float8 / (:t1::float8 - :t0::float8),
    'allRowsPerSecond',   (SELECT count(*) FROM rows_in)::float8 / (:t1::float8 - :t0::float8),
    'auditWriteP50Ms',    (SELECT percentile_disc(0.50) WITHIN GROUP (ORDER BY latency_s) * 1000 FROM allow_rows),
    'auditWriteP99Ms',    (SELECT percentile_disc(0.99) WITHIN GROUP (ORDER BY latency_s) * 1000 FROM allow_rows),
    'auditWriteSeconds',  (SELECT COALESCE(sum(latency_s), 0) FROM allow_rows),
    'lockWaitSeconds',    :lock_wait_seconds::float8,
    'maxWaiters',         :max_waiters::int
);

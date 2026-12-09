-- Samples the audit-chain advisory lock every 100 ms into a scratch table of the "postgres" database.
-- Run through psql against the compose postgres service: psql -v ON_ERROR_STOP=1 -v duration_s=<n> -f lock_sampler.sql
-- The audit chain key is 0x4155544841554454; pg_locks splits it into classid 0x41555448 and objid 0x41554454.
CREATE TABLE IF NOT EXISTS bench_audit_lock_samples (
    sampled_at timestamptz NOT NULL,
    waiters    integer     NOT NULL,
    holders    integer     NOT NULL
);
TRUNCATE bench_audit_lock_samples;

SELECT set_config('bench.duration_s', :'duration_s', false);

DO $$
DECLARE
    stop_at timestamptz := clock_timestamp() + make_interval(secs => current_setting('bench.duration_s')::int);
BEGIN
    WHILE clock_timestamp() < stop_at LOOP
        INSERT INTO bench_audit_lock_samples (sampled_at, waiters, holders)
        SELECT clock_timestamp(),
               count(*) FILTER (WHERE NOT granted)::int,
               count(*) FILTER (WHERE granted)::int
        FROM pg_locks
        WHERE locktype = 'advisory' AND classid = 1096111176 AND objid = 1096107092 AND objsubid = 1;
        PERFORM pg_sleep(0.1);
    END LOOP;
END
$$;

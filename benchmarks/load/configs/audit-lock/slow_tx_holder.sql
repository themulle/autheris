-- Periodically holds the audit-chain advisory lock to simulate a slow writer transaction.
-- Run through psql against the compose postgres service:
--   psql -v ON_ERROR_STOP=1 -v duration_s=<n> -v hold_ms=<n> -v hold_every_s=<n> -f slow_tx_holder.sql
-- hold_ms must stay below the 15 s command timeout of the gateway; values of 10000 and above are rejected.
SELECT set_config('bench.duration_s', :'duration_s', false),
       set_config('bench.hold_ms', :'hold_ms', false),
       set_config('bench.hold_every_s', :'hold_every_s', false);

DO $$
DECLARE
    hold_ms int := current_setting('bench.hold_ms')::int;
    every_s int := current_setting('bench.hold_every_s')::int;
    stop_at timestamptz := clock_timestamp() + make_interval(secs => current_setting('bench.duration_s')::int);
BEGIN
    IF hold_ms < 1 OR hold_ms >= 10000 THEN
        RAISE EXCEPTION 'hold_ms must be between 1 and 9999';
    END IF;
    IF every_s < 1 THEN
        RAISE EXCEPTION 'hold_every_s must be at least 1';
    END IF;
    WHILE clock_timestamp() < stop_at LOOP
        -- The transaction-scoped lock is released by the COMMIT that ends each hold.
        PERFORM pg_advisory_xact_lock(4707761654796207188);
        PERFORM pg_sleep(hold_ms / 1000.0);
        COMMIT;
        PERFORM pg_sleep(GREATEST(every_s - hold_ms / 1000.0, 0));
    END LOOP;
END
$$;

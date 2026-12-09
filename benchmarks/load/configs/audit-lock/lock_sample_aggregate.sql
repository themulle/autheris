-- Aggregates the lock samples of the measurement window (run against database "postgres", psql -At).
-- Variables: t0 and t1 (epoch seconds). Output: "<wait seconds> <max waiters> <sample count>".
-- Waiting time = waiter count x 0.1 s sampling interval.
SELECT COALESCE(sum(waiters), 0) * 0.1 || ' ' || COALESCE(max(waiters), 0) || ' ' || count(*)
FROM bench_audit_lock_samples
WHERE sampled_at >= to_timestamp(:t0::double precision) AND sampled_at < to_timestamp(:t1::double precision);

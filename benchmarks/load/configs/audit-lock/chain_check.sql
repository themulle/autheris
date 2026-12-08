-- Chain integrity over the whole run as one JSON object (psql -At, database "governance").
WITH ordered AS (
    SELECT seq, prev_hash, entry_hash, event_type, decision, target_table,
           LAG(entry_hash) OVER (ORDER BY seq) AS expected_prev
    FROM audit_log_entries
)
SELECT json_build_object(
    'seqContiguous', (SELECT count(*) = 0 OR (count(*) = max(seq) - min(seq) + 1 AND count(DISTINCT seq) = count(*)) FROM ordered),
    'chainLinked',   (SELECT count(*) = 0 OR bool_and(prev_hash IS NOT DISTINCT FROM expected_prev) FROM (SELECT * FROM ordered ORDER BY seq OFFSET 1) o),
    'allowJobRows',  (SELECT count(*) FROM ordered WHERE decision = 'ALLOW' AND target_table LIKE 'job:%'
                      AND event_type IN ('ASYNC_JOB_SUBMITTED', 'ASYNC_JOB_DOWNLOADED'))
);

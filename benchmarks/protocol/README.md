# Autheris Benchmarking & Metrics Measurement Protocol

This document defines the standardized measurement environment, protocols, calculation methods, schemas, and verification commands used to establish and track the Stage 0 baselines and subsequent simplification milestones (per PLAN-SIMPL section 3 and WP-SIMPL-10).

---

## 1. Reference Host & Environment Specification

Measurements must record host hardware and environment parameters to ensure reproducibility across runs:

| Parameter | Reference Value / Standard Configuration |
|---|---|
| **CPU Model** | AMD Ryzen 7 8840U w/ Radeon 780M Graphics (or standard host CPU) |
| **Cores** | 16 logical threads (8 cores) |
| **RAM** | 11–16 GiB System RAM |
| **Operating System** | Linux (Ubuntu 24.04 LTS / WSL2 Kernel 6.18+) |
| **Architecture** | `x86_64` / `linux-x64` |
| **.NET SDK** | .NET 11.0 (per `global.json`: `11.0.100`, roll-forward `latestPatch`) |
| **Container Engine** | Docker 29.1+ / Podman 5.0+ |

---

## 2. General Measurement Rules

1. **Append-Only Results**: Results in `benchmarks/results/` are append-only. Existing result files are never overwritten; every measurement produces a new timestamped file:
   ```
   benchmarks/results/<metric>-<yyyy-mm-dd>-<sha7>.json
   ```
2. **Clean Tree Enforcement**: Measurement scripts fail if uncommitted changes exist (`git diff --quiet`), ensuring every measured metric maps unambiguously to a specific git commit SHA. (An explicit `--allow-dirty` flag is provided only for local testing).
3. **No Embedded Credentials**: Scripts must never echo, log, or commit secret tokens (PATs, bearer tokens). Tokens are consumed strictly from environment variables (`GITHUB_TOKEN`).

---

## 3. Statistical Methods

### Percentile Calculation (Nearest-Rank Method)
Percentiles ($P_{50}$, $P_{90}$, $P_{95}$, $P_{99}$) are calculated using the nearest-rank method on ordinally sorted samples:
$$\text{rank} = \left\lceil \frac{P}{100} \times N \right\rceil$$
where $N$ is the sample size and $P \in (0, 100]$. The sample at index $(\text{rank} - 1)$ is taken.

---

## 4. Measurement Categories & Scripts

### 4.1 Repository Metrics (`benchmarks/scripts/repo-metrics.sh`)
Measures codebase size, structural distribution, dependency injection registrations, and test hygiene metrics.

#### Measurement Rules & Regular Expressions
* **`src_loc`**: `git ls-files -z 'src/*.cs' | wc -l --files0-from=- | tail -n 1` (Counts all lines in C# production sources).
* **`modules_loc`**: `git ls-files -z 'modules/*.cs' | wc -l --files0-from=- | tail -n 1` (0 when `modules/` does not exist).
* **`test_loc`**: `git ls-files -z 'tests/*.cs' | wc -l --files0-from=- | tail -n 1` (Counts all lines in C# test sources).
* **`map_endpoints`**: Matches endpoint mapping calls in `src/` using the single-sourced ratchet regex:
  `\.Map(Get|Post|Put|Delete|Patch|Methods|Group|Hub|GraphQL)\s*\(` (excluding comment lines).
* **`application_folders`**: Count of distinct top-level directories in `src/Autheris.Application` excluding `bin`, `obj`, and `Properties`.
* **`options_classes`**: `class\s+[A-Za-z0-9_]+Options\b` in `src/`.
* **`enabled_flags`**: `public\s+bool\s+[A-Za-z0-9_]*Enabled\b` in `src/`.
* **`hosted_services`**: `AddHostedService<` in `src/`.
* **`di_registrations`**: `\.(AddSingleton|AddScoped|AddTransient|TryAdd[A-Za-z0-9_]*)\s*(<|\()` in `src/`.
* **`substitute_for`**: `Substitute\.For\b` in `tests/`.
* **`received`**: `\.Received\(` in `tests/`.
* **`sleeps`**: `(Thread\.Sleep|Task\.Delay)\s*\(` in `tests/`.
* **`container_test_files`**: Test files containing `Testcontainers` or `IClassFixture<.*(Postgres|SqlServer|Oracle)`.
* **`container_share_pct`**: `container_test_files / total_test_files * 100`.

#### Reconciled Deltas against Initial Plan Estimates
* **Map* Endpoints**: The initial plan table noted 275 based on a heuristic scanner; the exact ratchet regex finds 306 active mapping call sites.
* **DI Registrations**: Broad method-call pattern finds 636 registrations in `src/` (compared to 549 estimate).
* **Substitute.For**: 4,112 calls in tests.

---

### 4.2 Binary & Runtime Footprint (`benchmarks/scripts/footprint.sh`)
Measures uncompressed and compressed image footprint, cold-start latency, warm health-probe latency, and lazy-loading assertions. No governed query is measured: the latency figures cover `GET /health/ready` only (no SQL parsing, grant evaluation or source query).

#### Protocol
1. **Container Image Build**:
   ```bash
   dotnet publish src/Autheris.Api/Autheris.Api.csproj -c Release -p:AutherisIncludeTestAuth=false -o ./dist/publish
   $CONTAINER_ENGINE build -f Dockerfile -t autheris:measure .
   ```
2. **Uncompressed Size**:
   ```bash
   $CONTAINER_ENGINE image inspect --format '{{.Size}}' autheris:measure
   ```
3. **Compressed Transfer Size**:
   ```bash
   $CONTAINER_ENGINE save autheris:measure | gzip -c | wc -c
   ```
4. **Cold-Start Latency**:
   * 20 fresh container invocations (`podman run -d --rm` / `docker run -d --rm`).
   * Polling `/health/ready` every 50 ms (60 s timeout).
   * Elapsed time measured from container run launch to first HTTP 200 OK.
   * Reports $P_{50}$ (median) and $P_{95}$.
5. **Warm Health-Probe Latency**:
   * 200 sequential warm-up requests to `/health/ready`.
   * 2,000 sequential measurement requests to `/health/ready` (the budget key `warmP99Milliseconds` and the result field `warm_p99_ms` keep their names for compatibility).
   * Reports $P_{50}$ and $P_{99}$.
6. **Lazy-Loading Verification (OD-12 / OD-15)**:
   * In a cold-started container with no federated query and no configured Oracle data source, native assemblies must not be loaded into memory.
   * Verified by inspecting `/proc/1/maps` in the container:
     ```bash
     $CONTAINER_ENGINE exec <id> cat /proc/1/maps | grep -c -i duckdb # must be 0
     $CONTAINER_ENGINE exec <id> cat /proc/1/maps | grep -c -i oracle # must be 0
     ```
   * Recorded as boolean values in `values.lazy_duckdb` and `values.lazy_oracle`.

---

### 4.3 CI Duration (`benchmarks/scripts/ci-duration.sh`)
Measures the critical path of CI: the compute time of the longest chain of dependent jobs in a `ci.yml` run, excluding runner queue time and contention between independent jobs.

#### Protocol
* Evaluates the newest successful `ci.yml` runs (`pull_request` and `push` events, `--runs` per event, optional `--since`) via the GitHub Actions API (read-only: `gh run list` and the jobs API).
* The job graph is the `needs:` graph of the checked-out `.github/workflows/ci.yml` (`ci-duration.sh --print-dag` prints it). Jobs of the jobs API are mapped to graph nodes by display name (`name:`, or the job id when unnamed); all matrix instances of a job (a `${{ ... }}` name template or the default ` (a, b)` suffix) form one node.
* Each node is weighted with its compute time `completed_at - started_at`; for a matrix node the longest instance counts. Skipped and never-started jobs weigh 0. The critical path is the longest weighted chain through the graph (`benchmarks/scripts/ci-duration.jq`). Queue time before a job starts, waits behind other jobs of the same run and parallel lanes off the chain are not counted.
* A job the graph does not know (renamed or removed since the run) is treated as a root without dependencies, so the value remains a lower bound of the true critical path.
* Reports the median and nearest-rank p90 of the critical paths per event type. `ciPrCriticalPathMedianMinutes` is the pull request median and the only budgeted value.
* Informational, not budgeted: the active run time (length of the union of the job intervals `[started_at, completed_at]`, `pr_active_median_minutes` / `main_active_median_minutes`) and the classic wall clock (`updatedAt - createdAt`, including queue time, `pr_wall_clock_median_minutes` / `main_wall_clock_median_minutes`).
* Fail closed: without a token every value is `null`, never `0.0`, and `check-budgets.sh` reports the metric as missing. With a token, a failing API call, an unexpected response or a workflow without jobs ends the script with a non-zero exit code and no result file. Result files with only the former keys (`ciPrWallClockMedianMinutes`, `pr_median_minutes`) do not feed the critical-path metric.

#### Calibration
The budget is the median pull request critical path of recent successful runs plus 20 %, rounded up to the next multiple of 5 minutes, with `tolerancePercent: 0` and `"comparison": "lessThan"`. Reference measurement: [`../results/ci-duration-2026-12-10-c6c0f9f.json`](../results/ci-duration-2026-12-10-c6c0f9f.json), 30 pull request runs (2026-12-10): median critical path 13.88 minutes (p90 42.07), budget 20 minutes.

---

### 4.4 Fix-of-Fix Ratio (`benchmarks/scripts/fix-of-fix.sh`)
Measures, per release, the share of merged pull requests that remediate a defect introduced by a recent change (issue #1589). The metric is informational: it has no budget and no CI gate, and it runs locally only.

#### Definitions
* **Release unit**: published GitHub releases (drafts and pre-releases excluded), ordered by publication date. Release *k* covers `tag[k-1]..tag[k]` on the first-parent history, so a tag without a release is folded into the next release.
* **Merged PR**: a first-parent commit whose subject ends with `(#<pr>)`. Other `#<n>` references in the subject are the PR's issues. Commits without a trailing `(#<pr>)` are counted as `unattributed_commits` and are not part of the denominator.
* **Fix PR**: subject matches `fix(...)!:`, `revert(...)!:` or `Revert "..."`.
* **Fix-of-fix PR**, first matching rule wins:
  * **Rule A (`explicit`)**: the PR, or one of its issues, carries the label `regression`, and the PR body, an issue body or the commit body contains a line `Regression-of: #N` or the text `regression from #N`. Any PR type qualifies. No window check applies.
  * **Rule B (`heuristic`)**: a fix PR not matched by rule A changes lines (old side of `git diff -U0 -M`) that `git blame -w --first-parent` attributes to a PR merged inside the lookback window. The window is the current release up to the fix plus the `--lookback N` previous releases (default 2). Lines from before the window, pure additions, and files under the excluded paths (`tests/`, `docs/`, `benchmarks/`, `.github/`, `*.md`, `*packages.lock.json`, `*baseline*.txt`; override with `--exclude`) are ignored. A hit on a PR that shares an issue with the fix PR (staged delivery of one issue) is not counted and is tallied in `excluded_same_issue`.
* **Ratios**: `ratio = fix_of_fix.total / merged_prs` and `ratio_of_fixes = fix_of_fix.total / fix_prs`, four decimals, `0` when the denominator is `0`.

Rule B is a heuristic: it can overcount (a fix touching lines that merely sit next to an unrelated recent change) and undercount (a regression fixed in a different file). It is therefore reported separately (`explicit` and `heuristic` counts, `confidence` per pair) and must not be summed into claims without that caveat. Rule A depends on the convention in `.github/PULL_REQUEST_TEMPLATE.md` (label `regression` plus `Regression-of: #N`), so it only has data for work merged after the convention was introduced.

#### How to Run
```bash
git fetch --tags origin
bash benchmarks/scripts/fix-of-fix.sh --last 2 --lookback 2
bash benchmarks/scripts/fix-of-fix.sh --tags "v2.4.0 v2.5.0 v2.6.1" --last 2 --offline
```
* Needs `git`, `jq` and, unless `--offline` is given, an authenticated `gh`. The script is read-only against GitHub and makes exactly three calls (`gh release list`, `gh pr list --label regression`, `gh issue list --label regression`). Any `gh` failure, invalid JSON or truncated listing exits with code `2` and writes no file.
* `--offline` requires `--tags` (ordered oldest to newest) and cannot satisfy the label condition of rule A, so only rule B contributes.
* Options: `--last K` (1..20), `--lookback N` (1..10), `--tags`, `--exclude PATTERN` (repeatable; trailing `/` is a directory prefix, otherwise a shell glob), `--repo-dir`, `--out-dir`.
* Release tags taken from `gh` that are not semver (`vX.Y.Z[-suffix]`, for example `nightly`) are skipped; an invalid entry in `--tags` is an error. A failing `git` command is an error (exit `2`), never a silent "no match".
* Per fix, at most 200 files and 5000 hunks are blamed; beyond that the PR is listed in `truncated_fixes` instead of being dropped silently. The environment variables `FOF_MAX_BLAME_FILES` and `FOF_MAX_HUNKS` may lower these caps (used by the self-test), never raise them.
* The label is created manually by a maintainer (`gh label create regression`); the script never writes to GitHub. `Regression-of: #N` is data only: do not put secrets in PR or issue bodies. The script reads only the numbers and never stores body text.
* `FOF_GH_FIXTURE=<json>` replaces the `gh` calls for the self-test (`benchmarks/scripts/fix-of-fix.test.sh`). Such output is named `...-fixture.json`, marked `explicit_source: "fixture"` and refused in CI unless `--out-dir` is given. Committed results must have `explicit_source: "gh"`.

#### Output
`benchmarks/results/fix-of-fix-<yyyy-mm-dd>-<sha7>.json`, with `values` keyed by release tag:
```json
{
  "metric": "fix-of-fix",
  "date": "YYYY-MM-DD",
  "sha": "7-char-sha",
  "host": { "os": "string", "arch": "string", "cpus": 0 },
  "parameters": {
    "lookback_releases": 2,
    "release_tags": ["v2.4.0", "v2.5.0", "v2.6.1"],
    "explicit_source": "gh | fixture | commit-body",
    "excludes": ["tests/"]
  },
  "values": {
    "v2.6.1": {
      "range": "v2.5.0..v2.6.1",
      "window_start": "v2.4.0",
      "window_truncated": false,
      "merged_prs": 0,
      "fix_prs": 0,
      "unattributed_commits": 0,
      "excluded_same_issue": 0,
      "fix_of_fix": { "total": 0, "explicit": 0, "heuristic": 0 },
      "ratio": 0.0,
      "ratio_of_fixes": 0.0,
      "truncated_fixes": [],
      "pairs": [
        { "fix_pr": 0, "fix_sha": "7-char-sha", "rule": "heuristic", "confidence": "heuristic",
          "truncated": false, "introducing": [ { "pr": 0, "lines": 0 } ] }
      ]
    }
  },
  "method": "bash benchmarks/scripts/fix-of-fix.sh --last 2 --lookback 2"
}
```
For `explicit` pairs, `introducing` holds `{ "ref": N }` (the linked PR or issue number) and has no `lines`.

### 4.5 Audit-Chain Lock Load Test (`benchmarks/load/run_audit_lock.sh`)
Measures whether the PostgreSQL advisory lock that serializes the audit hash chain (`pg_advisory_xact_lock(4707761654796207188)`) limits write throughput when several gateway replicas share one governance database.

#### Scenario
* A compose stack (`benchmarks/load/docker/docker-compose.audit-lock.yml`) runs one PostgreSQL and K gateway replicas (K = 1..3). All replicas and the verifier resolve the same audit HMAC key (`BENCH_AUDIT_HMAC_KEY`, generated per run by `lib_secrets.sh`).
* The k6 script `benchmarks/load/configs/k6/audit_lock.js` submits `SELECT 1` as an async job (`ASYNC_JOB_SUBMITTED`), polls its status and downloads the result (`ASYNC_JOB_DOWNLOADED`). Both ALLOW records are Tier A and take the chain lock synchronously. Job state is per replica, so there is no load balancer: iteration *n* goes to replica *n mod K* and stays on it.
* The offered load is `K x rate` iterations per second (`--rate` is per replica), so scaling efficiency is measured under a load that grows with K. A warm-up phase precedes the measurement window.
* `--scenario slow-tx` additionally holds the chain lock for `--hold-ms` every `--hold-every-s` seconds from a separate session (`configs/audit-lock/slow_tx_holder.sql`, `--hold-ms` below 10000).

#### Metrics
Latency is derived database-side because the gateway does not emit an audit-write latency metric. PostgreSQL runs with `track_commit_timestamp=on`.
* `auditWriteMs` per ALLOW job row = `pg_xact_commit_timestamp(xmin) - occurred_at` (P50 and P99 over the measurement window).
* `auditRecordsPerSecond` = ALLOW job rows in the window divided by the window length; `auditRowsPerSecondAll` counts every chain row (status reads included).
* `advisoryLockWaitSeconds` = sum over 100 ms samples of the number of sessions waiting for the lock (`pg_locks`, `granted = false`) times 0.1 s (`configs/audit-lock/lock_sampler.sql`); `maxAdvisoryWaiters` is the largest sample.
* `auditWriteSeconds` = sum of the per-row audit write latencies; `advisoryLockWaitRatio = advisoryLockWaitSeconds / auditWriteSeconds`.
* `scalingEfficiency = auditRecordsPerSecond(K) / (K x auditRecordsPerSecond(1))`.

#### Validity
A run is valid only if all of the following hold, otherwise the verdict is `invalid`:
* `seqContiguous`: the chain sequence has no gaps or duplicates (`chain_check.sql`).
* `chainLinked`: every `prev_hash` equals the `entry_hash` of the preceding row.
* `inAppVerify == "succeeded"`: a verifier gateway ran the HMAC chain verification over the whole chain after the load and logged success.
* `countMatch`: the ALLOW job rows in the chain equal the submissions plus downloads that k6 counted.
* The error rate is at most 1% of the requests.

#### Interpretation rule (`benchmarks/load/scripts/audit_lock_verdict.sh`)
The verdict compares the K=1 and K baseline runs: `bottleneck` if `scalingEfficiency < 0.6` or `advisoryLockWaitRatio(K) > 0.30`, otherwise `no-bottleneck`. Exit codes: 0 no bottleneck, 3 bottleneck, 2 invalid or unreadable input. The slow-transaction run is reported (P99, `maxAdvisoryWaiters`) and never changes the verdict. Status reads (`BestEffort`, also Tier A) add chain rows that take the lock but are not counted as records, so the ratio is an approximation.

#### Running
* Locally (Docker with the compose plugin, k6 via `benchmarks/load/scripts/install_k6.sh`, `jq`, `curl`):
  ```bash
  bash benchmarks/load/run_audit_lock.sh --replicas 1 --rate 20 --duration 300 --warmup 60 --scenario baseline
  bash benchmarks/load/run_audit_lock.sh --replicas 3 --rate 20 --duration 300 --warmup 60 --scenario baseline
  bash benchmarks/load/run_audit_lock.sh --replicas 3 --rate 20 --duration 300 --warmup 60 --scenario slow-tx
  bash benchmarks/load/scripts/audit_lock_verdict.sh \
    benchmarks/load/results/audit-chain-load-<date>-<sha7>-k1-baseline.json \
    benchmarks/load/results/audit-chain-load-<date>-<sha7>-k3-baseline.json \
    benchmarks/load/results/audit-chain-load-<date>-<sha7>-k3-slow-tx.json
  ```
* On GitHub Actions: dispatch the `Audit Chain Load` workflow (`.github/workflows/audit-chain-load.yml`). Inputs: `replicas`, `rate` (per replica), `duration`, `warmup`, `scenarios` (`baseline` or `both`) and `runner` (a `runs-on` label). The workflow runs the scenarios, writes the summary and uploads `audit-chain-load-*.json` as the `audit-chain-load-results` artifact. It has no other trigger.
* Meaningful numbers need at least 16 vCPUs for the replicas, PostgreSQL and k6 together; the runner's CPU count is recorded in every result.

#### Result files
Per run: `benchmarks/load/results/audit-chain-load-<YYYY-MM-DD>-<sha7>-k<K>-<scenario>.json` with `metric`, `schemaVersion`, `sha`, `date`, `scenario`, `runner` (`label`, `cpus`, `memGb`), `params` (`replicas`, `ratePerReplica`, `offeredRate`, `durationS`, `warmupS`, `holdMs`, `holdEveryS`), `values` (`requestsPerSecond`, `auditRecordsPerSecond`, `auditRowsPerSecondAll`, `requestLatencyP50Ms`, `requestLatencyP99Ms`, `auditWriteP50Ms`, `auditWriteP99Ms`, `advisoryLockWaitSeconds`, `auditWriteSeconds`, `advisoryLockWaitRatio`, `maxAdvisoryWaiters`, `errors`, `requests`, `droppedIterations`), `verification` (`seqContiguous`, `chainLinked`, `inAppVerify`, `expectedRecords`, `actualRecords`, `countMatch`) and `valid`. The summary file `audit-chain-load-<date>-<sha7>-summary.json` carries `values.scalingEfficiency`, `values.lockWaitRatioK`, `values.bottleneck`, `values.verdict` (`bottleneck`, `no-bottleneck` or `invalid`), the applied `rule` and the projected runs. The files contain no credentials, hostnames or request data; `runner.label` is one of `github-hosted`, `self-hosted`, `local`.

#### Caveats
* The commit timestamp and `occurred_at` come from the same host clock in this stack; with a database on another host the latency includes clock skew.
* The measurement window is placed from the k6 start marker; the lock samples and the audit rows use the database host clock.
* The load driver, the replicas and PostgreSQL share one machine, so CPU contention of the driver can lower the measured scaling efficiency.

### 4.6 Governed-Query Latency (`benchmarks/scripts/governed-query.sh`)
Measures the latency of one governed `SELECT` on the paid request path: SQL parsing, catalog lookup, grant evaluation, row-level security, column masking and a read of the source database. Health-probe latency (section 4.2, `GET /health/ready`) and governed-query latency are distinct metrics with separate budgets; neither replaces the other.

#### Fixture (generated per run, never checked in)
* **Gateway**: the production image `autheris:measure` (built as in section 4.2) with `ASPNETCORE_ENVIRONMENT=Production`, plus a PostgreSQL 18 sidecar with verified TLS (the digest-pinned image of `footprint.sh`). One PostgreSQL instance hosts the governance database and the source database `benchdata`.
* **Source**: database `benchdata`, read-only role `bench_reader`, data source `bench` (`Provider=PostgreSql`, `DefaultSchema=public`, `SSL Mode=VerifyFull`).
* **Tables**: 5,000 in total. 4,999 empty filler tables `t0001..t4999` (`id integer` primary key, `label text`, `value numeric(12,2)`) and the target table `gq_orders` (`id`, `region`, `email`, `amount`) with 200 rows: odd ids are region `EU`, even ids `US`, `email = customer<id>@example.com`.
* **Catalog**: one `PUT /api/v1/catalog/datasets/bench.public.<table>/definition` per table (8 in parallel). Every answer must be HTTP 200 with `"status":"SAVED"` (compared case-insensitively); the number of saved tables is recorded as `fixture.catalogTables`.
* **Grant**: one declarative consent manifest (`POST /api/v1/governance/consent-manifests/apply?mode=apply`) to a group SID with `validUntil` 30 days ahead: `id`, `region` and `amount` are `Clear`, `email` is `Mask`, and the row filter is `region EQ ["EU"]` (`LITERAL`).

#### Authentication (benchmark-only setup)
The Mode=Both setup (BasicAuth seeding admin plus ForwardAuth caller) exists only for this benchmark and is not a recommended deployment configuration. Test authentication exists only in Development, which changes defaults and would not be representative, so the instance runs in Production with `Gateway:Authentication:Mode=Both`:
* **Seeding admin**: BasicAuth user `gq-admin` with the role `GovernanceAdmin` and a random per-run password, stored as a PBKDF2 hash made by the image's `hash-password` CLI (read from stdin). It performs the catalog push and the manifest apply only.
* **Measured caller**: ForwardAuth headers (`X-Forwarded-User`, `X-Forwarded-Secret`, `X-Forwarded-Groups` with the grantee group SID, `X-Forwarded-Roles: Consumer`). The caller holds only the `Consumer` role. Authentication cost is one constant-time header check; no identity provider is involved. It is part of the measured time.
* **Trusted peer**: the Docker network uses the fixed subnet `192.168.250.0/24`, which is the only entry in `ForwardAuth:TrustedNetworks`. The gateway port is published as `127.0.0.1:18081:8080` only and PostgreSQL is not published. Secrets are random per run, passed to containers as exported variables (`-e NAME` without a value), never printed, and redacted from any log the script dumps. The throwaway instance enables BasicAuth with its own `Basic` realm (`AllowedGatewayRoles: GovernanceAdmin`), sets `RequireKerberosOnly=false`, and relaxes only rate and quota values so they cannot interfere with sequential measurement: the pre-auth IP and post-auth SID rate limits and the `Standard` client-tier token bucket (`ClientTiers:TierLimits:Standard`, capacity 1,000,000, refill 100,000 per second, because the Consumer caller maps to the Standard tier). No governance setting is relaxed.

#### Measured request
`POST /api/v1/sql` with `{"sql":"SELECT id, region, email, amount FROM bench.public.gq_orders ORDER BY id","resultCache":{"maxAgeSeconds":0,"store":false}}`. The result-cache bypass only skips cache lookup and store; parse, grant, row filter, mask and the source read run on every request.

#### Governance proof (fail closed)
A benchmark of an ungoverned query is invalid, so the script proves governance before and after measuring and writes no result file on any failed check:
1. **Validation A** (same body plus `"datasetFacts": true`): `rowFilterApplied` is `true` for `bench.public.gq_orders`. Retried for up to 120 s, only on HTTP 403 or 404 while the catalog and consent snapshot load; any other answer, including a 200 that fails validation, fails at once.
2. **Validation B** (the exact measured body): `rowCount` is exactly 100 (half of the 200 source rows), every row has `region = "EU"`, the column `email` is reported `masked: true`, and no `email` value matches `^customer[0-9]+@example\.com$`.
3. Every warm-up and measured transfer must answer HTTP 200 with a body of exactly the size of the validated response.
4. Validation B is repeated after the loop (`governance.validatedAfter`).

#### Sampling
* **Client**: one `curl` process, sequential requests over one keep-alive connection, driven by a generated config file; per transfer `%{http_code} %{size_download} %{time_total}` is recorded.
* **Warm-up**: 200 requests, discarded (`--quick`: 50).
* **Measured requests**: N = 2,000 (`--quick`: 1,000). Values of `--requests` below 1,000 are refused before the container engine is touched, because a P99 needs enough samples.
* **Statistics**: nearest-rank percentiles (section 3) from the raw per-request samples, never from averages. The result records P50, P99 and additionally min, P90, P95, max and mean.

#### Result file
`benchmarks/results/governed-query-<date>-<sha7>.json` (schema in section 5). It is built with `jq --arg/--argjson` only and carries no hostname, address, password or connection string.

#### Reproducing locally
```bash
bash benchmarks/scripts/governed-query.sh --allow-dirty [--quick]
```
Needs Docker (set `CONTAINER_ENGINE=docker`; the benchmark network and port binding are written for Docker's port publishing) or an equivalent engine, `openssl`, `jq` and the .NET SDK; it takes about 10 minutes. The offline helper tests need only bash, jq and awk: `bash benchmarks/scripts/governed-query.test.sh`.

#### Workflow
`.github/workflows/governed-query-budget.yml` runs the offline self-tests, the measurement and the budget check. It is triggered by `workflow_dispatch` and `workflow_call` only; the nightly workflow `footprint-budget-nightly.yml` calls it. It does not run on pull requests or pushes, and the release workflow does not call it.

---

### 4.7 Audited-Write Benchmark (`benchmarks/load/run_audit_append.sh`)
Measures audited-write throughput and latency directly against the governance store (no HTTP layer) on PostgreSQL and SQL Server, for N concurrent writers on R replicas that share one database. Every replica is its own `GovernanceRepository` (own process-wide append lock and connection pool), so the database audit-chain lock is the only serialization point between replicas.

#### Scenarios
* `tier-a`: every operation is one synchronous Tier-A append (`RecordAuditEventAsync`). Concurrent appends of one replica are group-committed: one chain-lock acquisition and one commit per batch.
* `enrolled`: every operation is a governance transaction that enlists its audit entry first, then does `--business-ms` of further work inside the transaction, then commits through `CommitTransactionAsync`. The entry is appended right before the commit, so the chain lock does not cover the business work.

#### Metrics and validity
One CSV line per run: `engine,scenario,replicas,writers,business_ms,ops,ops_per_s,p50_ms,p95_ms,p99_ms,max_ms,errors,chain`. Latency is the client-side duration of one operation. A one-second warm-up precedes every run. After every run the chain is checked: `chain=valid` needs a gap-free and duplicate-free `seq` and a successful full hash-chain verification by a fresh repository (`GAP` or `INVALID` otherwise).

#### Running
* Starts a fresh PostgreSQL and SQL Server container with the pinned test images and removes them afterwards (`CONTAINER_CLI` selects `podman` or `docker`). Alternatively `AUTHERIS_BENCH_POSTGRES` and `AUTHERIS_BENCH_SQLSERVER` point at existing servers whose login may create databases. Each run uses a fresh database that is dropped afterwards.
  ```bash
  bash benchmarks/load/run_audit_append.sh --engine both --scenario both --replicas 1,3 --writers 1,8,24 --business-ms 0,20 --seconds 10
  ```
* In a pasta-networked dev container set `BENCH_BIND=0.0.0.0 BENCH_DB_HOST=169.254.1.2`. `BENCH_DLL` runs a prebuilt `Autheris.Benchmarks.dll`, for example one built from the base commit for a before/after comparison on the same containers.
* Keep the writers per replica times the replicas below the PostgreSQL `max_connections` (default 100).

## 5. Result File JSON Schema

All measurement outputs conform to the following schema:

```json
{
  "metric": "repo-metrics | footprint | ci-duration | fix-of-fix",
  "date": "YYYY-MM-DD",
  "sha": "7-char-sha",
  "host": {
    "hostname": "string",
    "os": "string",
    "kernel": "string",
    "arch": "string",
    "cpu": "string"
  },
  "values": {
    /* Metric-specific numeric and boolean values */
  },
  "method": "Command line and arguments used"
}
```

For `fix-of-fix`, `host` carries only `os`, `arch` and `cpus`, and `values` is keyed by release tag (see section 4.4).

The governed-query result (`source: "governed-query"`) delivers its gated values in a top-level `metrics` object and carries no `hostname`:

```json
{
  "schemaVersion": 1,
  "source": "governed-query",
  "metric": "governed-query",
  "date": "YYYY-MM-DD",
  "sha": "7-char-sha",
  "method": "bash benchmarks/scripts/governed-query.sh",
  "host": { "os": "string", "kernel": "string", "arch": "string", "cpu": "string", "cpuCount": 0, "memTotalMb": 0 },
  "runner": { "name": "$RUNNER_NAME or local", "imageOs": "string", "imageVersion": "string" },
  "fixture": { "catalogTables": 5000, "dataSource": "bench", "table": "bench.public.gq_orders", "sourceRows": 200, "visibleRows": 100, "rowFilter": "region = 'EU'", "maskedColumns": ["email"] },
  "request": { "channel": "rest-websql", "method": "POST", "path": "/api/v1/sql", "auth": "forward-auth", "resultCache": "bypass" },
  "sampling": { "warmup": 200, "requests": 2000, "percentileMethod": "nearest-rank", "client": "curl, sequential, keep-alive" },
  "metrics": { "governedQueryWarmP50Milliseconds": 0.0, "governedQueryWarmP99Milliseconds": 0.0 },
  "stats": { "minMs": 0.0, "p90Ms": 0.0, "p95Ms": 0.0, "maxMs": 0.0, "meanMs": 0.0 },
  "governance": { "rowFilterApplied": true, "rowsVisible": 100, "rowsHidden": 100, "maskedColumns": 1, "validatedBefore": true, "validatedAfter": true }
}
```

---

## 6. Budgets

Budgets for container image footprint, startup, warm health-probe latency, governed-query latency and the pull-request CI critical path are defined in [`../budgets.json`](../budgets.json) and enforced by [`../scripts/check-budgets.sh`](../scripts/check-budgets.sh) against the measured artifacts. A metric passes when it is at most `budget` plus the tolerance (`tolerancePercent`, 10 % globally); a metric with `"comparison": "lessThan"` must be strictly below its budget. A missing, non-numeric or unreadable value fails the gate.

Footprint reference runs: baseline ("before") [`../results/footprint-2026-11-05-7900268.json`](../results/footprint-2026-11-05-7900268.json); latest recorded ("after", nightly job on `main`) [`../results/footprint-2026-11-18-feeab35.json`](../results/footprint-2026-11-18-feeab35.json).

Every metric carries a `source`. `check-budgets.sh [--source <name>]... <budgets.json> <result.json>...` gates only the metrics whose `source` is in the given set (the option is repeatable); without `--source` every metric is gated. A `--source` without a value, or one that selects no metric, is an error, so a typo cannot skip a gate.

| Source | Metrics | Gated by |
|---|---|---|
| `footprint` | `coreImageUncompressedMB`, `coldStartP50Seconds`, `warmP99Milliseconds` (health probe) | `footprint-budget.yml` (`--source footprint --source ci-duration`), nightly and on release |
| `ci-duration` | `ciPrCriticalPathMedianMinutes` | `footprint-budget.yml` |
| `governed-query` | `governedQueryWarmP50Milliseconds`, `governedQueryWarmP99Milliseconds` | `governed-query-budget.yml` (`--source governed-query`), on dispatch and nightly |

### Calibrating the governed-query budgets
The governed-query budgets are derived from recorded runs on the GitHub runner, never from a single run or from a local machine:
1. Dispatch `governed-query-budget.yml` three times (`gh workflow run governed-query-budget.yml --ref <branch>`) and download the three `governed-query-*.json` results.
2. Each budget is the maximum of the three runs' value for that key, multiplied by 1.25 and rounded up to 0.1 ms. The 1.25 factor is the headroom between the worst observed run and the budget; the gate adds the global 10 % tolerance on top.
3. The three result files are committed to `benchmarks/results/` in the same change that sets the budgets in `budgets.json` and the pinned values in `FootprintBudgetTests`.
4. A budget is raised again only by repeating this procedure with newly recorded runs.

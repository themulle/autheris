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
Measures the active run time of CI: how long the jobs of a `ci.yml` run actually executed, excluding runner queue time.

#### Protocol
* Evaluates the newest successful `ci.yml` runs (`pull_request` and `push` events, `--runs` per event, optional `--since`) via the GitHub Actions API.
* For each run the jobs API is read and the active run time is computed as the length of the union of the job execution intervals `[started_at, completed_at]`. Skipped jobs and jobs without both timestamps are ignored; overlapping jobs are counted once and idle gaps between stages are excluded (`benchmarks/scripts/ci-duration.jq`).
* Reports the median and nearest-rank p90 of the active run times per event type. `ciPrWallClockMedianMinutes` is the pull request median.
* The classic wall clock (`updatedAt - createdAt`, including queue time) of the same runs is kept as the informational values `pr_wall_clock_median_minutes` and `main_wall_clock_median_minutes`; it is not budgeted.
* Fail closed: when no run could be measured (no token, API failure, empty sample) the affected values are `null`, never `0.0`, and `check-budgets.sh` reports the metric as missing.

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

### 4.4 Audit-Chain Lock Load Test (`benchmarks/load/run_audit_lock.sh`)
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

---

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

---

## 6. Budgets

Target budgets for container image footprint, startup, warm health-probe latency, and pull-request CI wall-clock duration are defined in [`../budgets.json`](../budgets.json) and enforced nightly and on release by [`../scripts/check-budgets.sh`](../scripts/check-budgets.sh) against the measured artifacts. Baseline ("before"): [`../results/footprint-2026-11-05-7900268.json`](../results/footprint-2026-11-05-7900268.json); latest recorded ("after", nightly job on `main`): [`../results/footprint-2026-11-18-feeab35.json`](../results/footprint-2026-11-18-feeab35.json).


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
Measures wall-clock CI execution duration from push to completion of the last required check (including runner queue time, per OD-6 and Issue #523).

#### Protocol
* Evaluates successful workflow runs of `ci.yml` via GitHub Actions API.
* Only counts runs created after the fix for CI hangs (#516/#517).
* Computes:
  $$\text{duration} = \text{last\_job.completed\_at} - \text{run.created\_at}$$
* Reports median overall duration across 10 runs for `main` branch pushes as well as `pull_request` events.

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
  "metric": "repo-metrics | footprint | ci-duration",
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

---

## 6. Budgets

Target budgets for container image footprint, startup, warm health-probe latency, and pull-request CI wall-clock duration are defined in [`../budgets.json`](../budgets.json) and enforced nightly and on release by [`../scripts/check-budgets.sh`](../scripts/check-budgets.sh) against the measured artifacts. Baseline ("before"): [`../results/footprint-2026-11-05-7900268.json`](../results/footprint-2026-11-05-7900268.json); latest recorded ("after", nightly job on `main`): [`../results/footprint-2026-11-18-feeab35.json`](../results/footprint-2026-11-18-feeab35.json).


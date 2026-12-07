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

### 4.4 Governed-Query Latency (`benchmarks/scripts/governed-query.sh`)
Measures the latency of one governed `SELECT` on the paid request path: SQL parsing, catalog lookup, grant evaluation, row-level security, column masking and a read of the source database. Health-probe latency (section 4.2, `GET /health/ready`) and governed-query latency are distinct metrics with separate budgets; neither replaces the other.

#### Fixture (generated per run, never checked in)
* **Gateway**: the production image `autheris:measure` (built as in section 4.2) with `ASPNETCORE_ENVIRONMENT=Production`, plus a PostgreSQL 18 sidecar with verified TLS (the digest-pinned image of `footprint.sh`). One PostgreSQL instance hosts the governance database and the source database `benchdata`.
* **Source**: database `benchdata`, read-only role `bench_reader`, data source `bench` (`Provider=PostgreSql`, `DefaultSchema=public`, `SSL Mode=VerifyFull`).
* **Tables**: 5,000 in total. 4,999 empty filler tables `t0001..t4999` (`id integer` primary key, `label text`, `value numeric(12,2)`) and the target table `gq_orders` (`id`, `region`, `email`, `amount`) with 200 rows: odd ids are region `EU`, even ids `US`, `email = customer<id>@example.com`.
* **Catalog**: one `PUT /api/v1/catalog/datasets/bench.public.<table>/definition` per table (8 in parallel). Every answer must be HTTP 200 with `"status":"saved"`; the number of saved tables is recorded as `fixture.catalogTables`.
* **Grant**: one declarative consent manifest (`POST /api/v1/governance/consents/apply?mode=apply`) to a group SID with `validUntil` 30 days ahead: `id`, `region` and `amount` are `Clear`, `email` is `Mask`, and the row filter is `region EQ ["EU"]` (`LITERAL`).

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

Budgets for container image footprint, startup, warm health-probe latency, governed-query latency and pull-request CI wall-clock duration are defined in [`../budgets.json`](../budgets.json) and enforced by [`../scripts/check-budgets.sh`](../scripts/check-budgets.sh) against the measured artifacts. A metric passes when it is at most `budget` plus the tolerance (`tolerancePercent`, 10 % globally); a metric with `"comparison": "lessThan"` must be strictly below its budget. A missing, non-numeric or unreadable value fails the gate.

Footprint reference runs: baseline ("before") [`../results/footprint-2026-11-05-7900268.json`](../results/footprint-2026-11-05-7900268.json); latest recorded ("after", nightly job on `main`) [`../results/footprint-2026-11-18-feeab35.json`](../results/footprint-2026-11-18-feeab35.json).

Every metric carries a `source`. `check-budgets.sh [--source <name>]... <budgets.json> <result.json>...` gates only the metrics whose `source` is in the given set (the option is repeatable); without `--source` every metric is gated. A `--source` without a value, or one that selects no metric, is an error, so a typo cannot skip a gate.

| Source | Metrics | Gated by |
|---|---|---|
| `footprint` | `coreImageUncompressedMB`, `coldStartP50Seconds`, `warmP99Milliseconds` (health probe) | `footprint-budget.yml` (`--source footprint --source ci-duration`), nightly and on release |
| `ci-duration` | `ciPrWallClockMedianMinutes` | `footprint-budget.yml` |
| `governed-query` | `governedQueryWarmP50Milliseconds`, `governedQueryWarmP99Milliseconds` | `governed-query-budget.yml` (`--source governed-query`), on dispatch and nightly |

### Calibrating the governed-query budgets
The governed-query budgets are derived from recorded runs on the GitHub runner, never from a single run or from a local machine:
1. Dispatch `governed-query-budget.yml` three times (`gh workflow run governed-query-budget.yml --ref <branch>`) and download the three `governed-query-*.json` results.
2. Each budget is the maximum of the three runs' value for that key, multiplied by 1.25 and rounded up to 0.1 ms. The 1.25 factor is the headroom between the worst observed run and the budget; the gate adds the global 10 % tolerance on top.
3. The three result files are committed to `benchmarks/results/` in the same change that sets the budgets in `budgets.json` and the pinned values in `FootprintBudgetTests`.
4. A budget is raised again only by repeating this procedure with newly recorded runs.

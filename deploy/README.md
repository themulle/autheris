# Autheris Simulation and Benchmark Environment

> **BENCHMARK-ONLY STACK - do not deploy to production or to any shared / Internet-facing host.**
> It runs a deliberately simplified topology (nginx ForwardAuth proxy that maps a client header to identities,
> demo data, mock enterprise systems).
>
> **Security setup**
> - Secrets are not committed. Run `./scripts/generate-env.sh` (also done by `make up` / `run-benchmark.sh`)
>   to create an untracked `.env` (in this directory) with random values, or copy `.env.example` to `.env` and fill it in.
> - The script also creates a gitignored `certs/` directory with a benchmark CA and a SQL Server certificate (SAN `sqlserver`);
>   the gateway verifies it (`Encrypt=Mandatory`, `TrustServerCertificate=False`, pinned `ServerCertificate`). Existing checkouts
>   must re-run `./scripts/generate-env.sh` once. The reverse proxy runs with a read-only root filesystem.
> - All published ports bind to `127.0.0.1` (override with `BIND_ADDR` only if you understand the exposure).
> - The `X-Benchmark-Role` header (which selects the ForwardAuth identity, including `GovernanceAdmin`) is only
>   honoured by nginx for loopback only; other clients always get `FinanceUser`.
> - Gateway trust lists (`TrustedNetworks`, `KnownNetworks`) are limited to the compose subnet `10.89.77.0/24`.
> - No secrets are baked into the container images; they are injected at runtime from `.env`.
>   for the local mock server only.

Reproducible load and latency benchmark environment for **Autheris** (a .NET 11 GraphQL gateway with consent, row-level security and column-masking governance), built on **Podman Compose**. The stack is defined in `podman-compose.yaml` and driven by `run-benchmark.sh` / `run-benchmark.ps1` or the `Makefile`.

---

## 1. Architecture

```
                  [ k6 load generator ]
                           |
                  [ nginx reverse proxy ]   ForwardAuth ingress, identity headers, shared secret
                           |
                  [ gqlgateway-api (.NET 11) ]
              /------------+------------\
     [ PostgreSQL ]    [ Redis ]    [ optional: SQL Server, MinIO, Azurite, mock extensions ]
```

### Services in `podman-compose.yaml`

Container and service names still carry the historical prefix `gqlgateway-`.

| Service | Purpose |
| :--- | :--- |
| `gqlgateway-api` | Autheris API built from `containers/gqlgateway-api/Containerfile` on the .NET 11 ASP.NET runtime image (port 5050). ForwardAuth is active and the test auth handler is disabled. |
| `postgres` | Finance data (`invoices`, line items) with sensitive columns (`email`, `iban`, `salary`), seeded with `SEED_ROW_COUNT` rows (default 200000). Also hosts the governance store (`Gateway__GovernanceDb__*`, provider `PostgreSql`); demo roles, owners, masking rules and row filters are created by `Gateway__GovernanceDb__SeedDemoData` (`SEED_DEMO_DATA`, default `true`). |
| `redis` | Rate limiter, consent cache invalidation and idempotency store. |
| `sqlserver` | CRM data on Azure SQL Edge (profiles `relational`, `full`), TLS enabled with the benchmark CA. |
| `minio`, `lakehouse-seed` | S3 object storage and a seed container that uploads the sample Iceberg table from `containers/lakehouse-seed/sample_iceberg` (profile `lakehouse`). |
| `azurite` | Azure Blob Storage emulator (profile `azure`). |
| `mock-extensions` | Mock server (`containers/mock-extensions/mock_server.py`) for dbt manifest delivery and webhooks (profile `enterprise`). |
| `reverse-proxy` | nginx ForwardAuth proxy on host port 8082 (`REVERSE_PROXY_PORT`). Maps `X-Benchmark-Role` to `X-Forwarded-User` / `X-Forwarded-Roles` and injects `X-Forwarded-Secret`. |
| `load-generator` | k6 container running `containers/load-generator/k6-benchmark.js`. |
| `prometheus`, `grafana` | Metrics scraping and the dashboard in `containers/monitoring/dashboards` (profile `monitoring`). |

The stack needs a decision before it starts as shipped: with `ASPNETCORE_ENVIRONMENT=Development` in a container, startup is refused unless `AUTHERIS_ALLOW_DEV_IN_CONTAINER` is set, and the Development environment does not load `appsettings.Benchmark.json`, which holds the ForwardAuth settings described here. Either run the gateway with `ASPNETCORE_ENVIRONMENT=Benchmark` (TLS PostgreSQL), or set the opt-in and supply the ForwardAuth settings through environment variables.

`ASPNETCORE_ENVIRONMENT=Development` is set for the gateway container; it disables production TLS, auth and secret enforcement (`ConnectionTlsPolicy`). Never copy this block into a shared, staging or production deployment; use PostgreSQL with `SSL Mode=VerifyFull` there.

---

## 2. Scenarios

Select a scenario with `--scenario` (Bash) or `-Scenario` (PowerShell). The RAM figures are the estimates printed by `run-benchmark.sh`.

| Scenario | Containers | Estimated RAM |
| :--- | :--- | :---: |
| `minimal` (alias `core`) | postgres, redis, gateway, reverse proxy | ~1.5 GB |
| `lakehouse` | minimal + minio + lakehouse-seed | ~1.8 GB |
| `azure` | minimal + azurite + mock-extensions | ~1.7 GB |
| `enterprise` | minimal + mock-extensions | ~1.8 GB |
| `relational` | minimal + sqlserver | ~2.0 GB |
| `full` (default) | sqlserver, minio, lakehouse-seed, mock-extensions, prometheus, grafana and the minimal set | ~3.5 GB |

`azure` is available through `run-benchmark.sh` and the `Makefile`; the PowerShell script accepts `minimal`, `core`, `lakehouse`, `enterprise`, `relational` and `full`.

---

## 3. Requirements

- Linux, macOS or Windows with Podman Desktop / WSL2; Podman with `podman compose` or `podman-compose`.
- Hardware: 4 CPU cores and 4 to 8 GB RAM for the smaller scenarios; 8 cores and 12 to 16 GB RAM for `full`.
- CPU instruction set x86-64-v2 or newer (SSE4.2, POPCNT) is required by the .NET 11 runtime on x64; ARM64 hosts are unaffected.
- Outbound TLS: the .NET 11 runtime no longer downloads missing intermediate certificates (AIA) for TLS server authentication and fetches at most two on Linux; data sources and identity providers must present or have installed their complete certificate chain.
- Configuration values: an empty string supplied by a later configuration provider (for example an empty environment variable) overrides the earlier value; an empty value for a boolean setting stops the startup with a binding error naming the key.

---

## 4. Quick start

```bash
# Bash
./run-benchmark.sh --scenario minimal
./run-benchmark.sh --scenario full --vus 100 --duration 5m --seed-rows 500000 --keep-running

# Makefile
make bench-minimal   # also: bench-lakehouse, bench-azure, bench-enterprise, bench-relational, bench-om-real, bench-full
make test-ext        # scripts/test_extensions.py against a running stack
make up / make down  # start or stop the core stack
```

```powershell
# PowerShell
.\run-benchmark.ps1 -Scenario minimal -Duration "1m"
.\run-benchmark.ps1 -Scenario full -VUs 100 -Duration "5m" -SeedRows 500000 -Chaos $true -KeepRunning $true
```

| Parameter | PowerShell | Bash | Default |
| :--- | :--- | :--- | :---: |
| Virtual users | `-VUs` | `--vus` | `50` |
| Steady-state duration | `-Duration` | `--duration` | `3m` |
| Rows in `invoices` | `-SeedRows` | `--seed-rows` | `200000` |
| Redis outage test | `-Chaos` | `--no-chaos` disables it | enabled |
| Keep containers | `-KeepRunning` | `--keep-running` | off |

---

## 5. Podman notes

1. Containers run rootless; the gateway runs as `appuser` (UID 10001).
2. Private volumes and read-only SQL scripts use SELinux labels (`:Z` / `:z`).
3. No service uses `privileged: true`.
4. Health checks chain the startup: the gateway waits for `postgres` and `redis`, the reverse proxy for the gateway, and the load generator for the reverse proxy.

---

## 6. k6 query mix

`containers/load-generator/k6-benchmark.js` selects one request class per iteration:

| Share | Class |
| :---: | :--- |
| 40 % | Paged `finance_public_invoices` queries (row-level security pushdown and column masking); with the lakehouse scenario some iterations query the Iceberg table. |
| 25 % | Cross-database queries (PostgreSQL finance tables, plus SQL Server CRM when enabled). |
| 15 % | Complex nested queries with relations and masking. |
| 10 % | Consent requests (`requestTableAccess`) and replays with an identical `Idempotency-Key`. |
| 10 % | Invalid or oversized requests: `first: 99999` (`RESPONSE_TOO_LARGE`), a blocked user (`X-Benchmark-Role: Blocked`), and rate-limit bursts. |

---

## 7. Chaos test: Redis outage

`deploy/scripts/chaos_test.py` stops the Redis container during operation and verifies that:

- the rate limiter fails open (requests proceed through the in-memory fallback),
- governance fails closed (unauthorized access is still rejected),
- `/health/ready` stays `200` while Redis is down: a dependency that all replicas share never fails readiness (see the operations runbook). The script records a differing answer but does not fail on it.

---

## 8. Monitoring

- Grafana on `http://localhost:3000`, user `admin`, password from `GRAFANA_ADMIN_PASSWORD` in `.env`. The provisioned dashboard is `containers/monitoring/dashboards/autheris-dashboard.json` (request rate, latency and 5xx rate, consent cache, rate limits, audit dead letters, Redis cluster state, .NET runtime); its series names are explained in `docs/operations-runbook.md` (Monitoring).
- Prometheus on `http://localhost:9090`.

---

## 9. Result artifacts

Each run writes to `results/`: `benchmark-report.md` (generated by `deploy/scripts/generate_report.py`), `benchmark-summary.json`, `benchmark-summary.csv` and `chaos-test-result.json`.

---

## 10. Releasing

Releases are published by [`release.yml`](../.github/workflows/release.yml) from git tags matching `v*`; the container image is published by [`docker-publish.yml`](../.github/workflows/docker-publish.yml) from the same tag. Neither workflow re-runs the test suites. Both look up green runs of the exact tagged commit through `.github/scripts/release-gate.py` (read-only, fails closed) and then only build, validate, scan, sign and publish. The gate requires:

- a completed, successful `ci.yml` push run on `main` for the commit, with the `Build & Test All Suites`, `SQL Compiler Gate` and all six `Integration Tests (shard n/6)` jobs green in the latest attempt;
- a successful `parity-nightly.yml` run on `main` for the commit (scheduled or dispatched, never a filtered dispatch);
- a successful `sql-compiler-gate-nightly.yml` run on `main` for the commit with the `cutover` profile (`SQL Compiler Gate (cutover)` and `SQL Compiler Gate G7 aggregate (cutover)`).

Release procedure:

1. Update `CHANGELOG.md` with release notes under `## [X.Y.Z] - YYYY-MM-DD` and move unreleased items to the version section.
2. Evening freeze: merge nothing more into `main` until the release is tagged. Confirm that the `ci.yml` push run on the frozen `HEAD` is green.
3. The same evening, start the SQL compiler gate once for the frozen commit: `gh workflow run sql-compiler-gate-nightly.yml --ref main -f profile=cutover` (it runs `main` HEAD, which is the frozen commit). This dispatch is mandatory: the scheduled SQL gate run uses the `nightly` profile and does NOT satisfy the release gate, which accepts only `SQL Compiler Gate (cutover)` and `SQL Compiler Gate G7 aggregate (cutover)`. The scheduled parity run of the night (02:00 cron) does run on that commit and does satisfy the parity gate; a parity run dispatched with a filter never does.
4. Next morning: wait until the runs have completed (`gh run list --workflow parity-nightly.yml --commit <sha>`, same for `sql-compiler-gate-nightly.yml`; scheduled runs can start hours after the cron time), then tag that commit and push the tag.
5. Approve the `release` environment of `docker-publish.yml` before the one of `release.yml`: the release validation checks that the image tag exists in GHCR. If it ran first and failed on a missing image, re-run it with `gh run rerun <id> --failed` once the image is pushed.
6. The latest qualifying run of each gate decides, not any green run: an older green run never masks a newer failed or still running one on the same commit. After a red run, re-run it (`gh run rerun <id>`) or dispatch it again on the same commit and wait until it is green. For the SQL gate only runs of the `cutover` profile count; runs of other profiles are ignored. If a gate fails: fix forward, or re-run the failed run (`gh run rerun <id>`) and re-run the release. Start a missing run manually only while `main` HEAD is still the commit being released; never skip a gate.
7. Release cadence: maximum of one planned release per week, plus out-of-band security patches as needed.

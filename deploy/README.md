# Autheris Compose Test Stack

> **TEST STACK - do not deploy to production or to any shared / Internet-facing host.**
> It runs a deliberately simplified topology (nginx ForwardAuth proxy that maps a client header to identities,
> demo data).
>
> **Security setup**
> - Secrets are not committed. Run `./scripts/generate-env.sh` (also done by `make up`)
>   to create an untracked `.env` (in this directory) with random values, or copy `.env.example` to `.env` and fill it in.
> - The script also creates a gitignored `certs/` directory with a benchmark CA and a SQL Server certificate (SAN `sqlserver`);
>   the gateway verifies it (`Encrypt=Mandatory`, `TrustServerCertificate=False`, pinned `ServerCertificate`). Existing checkouts
>   must re-run `./scripts/generate-env.sh` once. The reverse proxy runs with a read-only root filesystem.
> - All published ports bind to `127.0.0.1` (override with `BIND_ADDR` only if you understand the exposure).
> - The `X-Benchmark-Role` header (which selects the ForwardAuth identity, including `GovernanceAdmin`) is only
>   honoured by nginx for loopback only; other clients always get `FinanceUser`.
> - Gateway trust lists (`TrustedNetworks`, `KnownNetworks`) are limited to the compose subnet `10.89.77.0/24`.
> - No secrets are baked into the container images; they are injected at runtime from `.env`.

Local test environment for **Autheris** (a .NET 11 GraphQL gateway with consent, row-level security and column-masking governance) behind a ForwardAuth proxy, built on **Podman Compose**. The stack is defined in `podman-compose.yaml`. For measurements use the comparison benchmark in [`benchmarks/load`](../benchmarks/load/README.md).

---

## 1. Architecture

```
                  [ nginx reverse proxy ]   ForwardAuth ingress, identity headers, shared secret
                           |
                  [ gqlgateway-api (.NET 11) ]
              /------------+------------\
     [ PostgreSQL ]    [ Redis ]    [ optional: SQL Server ]
```

### Services in `podman-compose.yaml`

Container and service names still carry the historical prefix `gqlgateway-`.

| Service | Purpose |
| :--- | :--- |
| `gqlgateway-api` | Autheris API built from `containers/gqlgateway-api/Containerfile` on the .NET 11 ASP.NET runtime image (port 5050). ForwardAuth is active and the test auth handler is disabled. |
| `postgres` | Finance data (`invoices`, line items) with sensitive columns (`email`, `iban`, `salary`), seeded with `SEED_ROW_COUNT` rows (default 200000). Also hosts the governance store (`Gateway__GovernanceDb__*`, provider `PostgreSql`); demo roles, owners, masking rules and row filters are created by `Gateway__GovernanceDb__SeedDemoData` (`SEED_DEMO_DATA`, default `true`). |
| `redis` | Rate limiter, consent cache invalidation and idempotency store. |
| `sqlserver` | CRM data on Azure SQL Edge (profile `relational`), TLS enabled with the benchmark CA. |
| `reverse-proxy` | nginx ForwardAuth proxy on host port 8082 (`REVERSE_PROXY_PORT`). Maps `X-Benchmark-Role` to `X-Forwarded-User` / `X-Forwarded-Roles` and injects `X-Forwarded-Secret`. |
| `prometheus`, `grafana` | Metrics scraping and the dashboard in `containers/monitoring/dashboards` (profile `monitoring`). |

The compose file also defines `minio`, `lakehouse-seed`, `azurite`, `mock-extensions` and `load-generator`. The gateway image of this stack contains no modules, and the demo data does not register the table `public.invoices` in the catalog, so the lakehouse and dbt services and the queries of the load generator (`run-benchmark.sh`) have no counterpart in the gateway.

`ASPNETCORE_ENVIRONMENT=Development` is set for the gateway container; it disables production TLS, auth and secret enforcement (`ConnectionTlsPolicy`). The container opts in with `AUTHERIS_ALLOW_DEV_IN_CONTAINER=true` and mounts `containers/gqlgateway-api/appsettings.Benchmark.json` (ForwardAuth realm, trust lists, data sources) in place of the development defaults. The image is built from this checkout: `scripts/stage_sources.sh` copies the sources to `src_build/`. Never copy this block into a shared, staging or production deployment; use PostgreSQL with `SSL Mode=VerifyFull` there.

---

## 2. Requirements

- Linux, macOS or Windows with Podman Desktop / WSL2; Podman with `podman compose` or `podman-compose`.
- Hardware: 4 CPU cores and 4 GB RAM.
- CPU instruction set x86-64-v2 or newer (SSE4.2, POPCNT) is required by the .NET 11 runtime on x64; ARM64 hosts are unaffected.
- Outbound TLS: the .NET 11 runtime no longer downloads missing intermediate certificates (AIA) for TLS server authentication and fetches at most two on Linux; data sources and identity providers must present or have installed their complete certificate chain.
- Configuration values: an empty string supplied by a later configuration provider (for example an empty environment variable) overrides the earlier value; an empty value for a boolean setting stops the startup with a binding error naming the key.

---

## 3. Quick start

```bash
make up      # secrets, sources, image build, then PostgreSQL, Redis, gateway, reverse proxy, Prometheus and Grafana
curl http://127.0.0.1:8082/health/ready
make down
```

`scripts/smoke-compose.sh` starts PostgreSQL, Redis and the gateway with random secrets, waits up to 120 s for `/health/ready` and removes everything again.

---

## 4. Podman notes

1. Containers run rootless; the gateway runs as `appuser` (UID 10001).
2. Private volumes and read-only SQL scripts use SELinux labels (`:Z` / `:z`).
3. No service uses `privileged: true`.
4. Health checks chain the startup: the gateway waits for `postgres` and `redis`, and the reverse proxy for the gateway.

---

## 5. Monitoring

- Grafana on `http://localhost:3000`, user `admin`, password from `GRAFANA_ADMIN_PASSWORD` in `.env`. The provisioned dashboard is `containers/monitoring/dashboards/autheris-dashboard.json` (request rate, latency and 5xx rate, consent cache, rate limits, audit dead letters, Redis cluster state, .NET runtime); its series names are explained in `docs/operations-runbook.md` (Monitoring).
- Prometheus on `http://localhost:9090`.

---

## 6. Releasing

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

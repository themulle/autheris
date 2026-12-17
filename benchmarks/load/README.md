# Autheris Comparison Benchmark (Hetzner)

This directory contains the scripts, configurations, Dockerfiles and instructions to benchmark **Autheris** reproducibly against **Hasura**, **Apollo Server 5** and **PostGraphile** on Hetzner Cloud servers, or on a single host.

The workload is modeled on [`hasura/graphql-bench`](https://github.com/hasura/graphql-bench) with the **Chinook** PostgreSQL database; load is generated with **k6**. Published results and the measurement protocol are in [`../results`](../results) and [`../protocol`](../protocol).

---

## 1. Overview

| Component | Details |
|---|---|
| Gateways under test | Autheris (.NET 11, container `bench-gqlgateway`, port 5000), Hasura GraphQL Engine v2 (port 8085), Apollo Server 5 (port 4000), PostGraphile 5 (port 5001) |
| Database | PostgreSQL with the Chinook data set (`configs/chinook.sql`) |
| Load generator | k6 (`configs/k6/load_test.js`), plus the `graphql-bench` configuration in `configs/graphql-bench/config.yaml` |
| Metrics | Throughput, latency percentiles, error rate |

All gateway containers in `docker/docker-compose.yml` are limited to `cpus: 4.0` and `memory: 4G`; PostgreSQL gets `cpus: 4.0` and `memory: 6G`.

---

## 2. Topologies

- **Single host** (`run_single_host.sh`): all components run in Docker Compose on one machine.
- **Three hosts** (`run_multi_host.sh`): `hcloud/provision_3tier_cluster.sh` creates a database host, a gateway host and a client host on a private Hetzner network (`10.0.1.10`, `10.0.1.20`, `10.0.1.30`). Server types default to `cpx42` (database), `ccx33` (gateway) and `cpx32` (client) and can be overridden with `TYPE_DB`, `TYPE_GATEWAY` and `TYPE_CLIENT`.

---

## 3. Directory layout

```
benchmarks/load/
  configs/
    chinook.sql                 Chinook schema and data
    governance-db.sql           Governance database setup for Autheris
    gql-gateway/                appsettings.bench.json (high rate limits, test auth)
    apollo-server/, postgraphile/   Node.js benchmark runners
    hasura-metadata/            Hasura table and relationship tracking
    graphql-bench/config.yaml   graphql-bench query configuration
    k6/load_test.js             k6 test script
    k6/audit_lock.js            k6 script of the audit-chain lock load test (round-robin over replicas)
    audit-lock/                 SQL probes: lock_sampler.sql, slow_tx_holder.sql, audit_metrics.sql, lock_sample_aggregate.sql, chain_check.sql
  docker/                       docker-compose.yml, docker-compose.gateway.yml, docker-compose.audit-lock.yml and the Dockerfiles
  hcloud/                       cloud-init.yaml, provision_hetzner_servers.sh, provision_3tier_cluster.sh
  scripts/
    01_hetzner_setup.sh         Host provisioning (Docker, k6, .NET, Node.js) and kernel tuning
    02_init_database.sh         Starts PostgreSQL and verifies the Chinook tables
    03_start_gateways.sh        Builds and starts the gateways, sets Hasura metadata, warms up
    04_run_benchmarks.sh        Runs the k6 matrix over all gateways
    05_analyze_results.py       Produces Markdown and CSV reports
    lib_secrets.sh              Per-run random credentials (database, Hasura, audit HMAC key)
    install_k6.sh               Installs the pinned k6 release after a sha256 check
    audit_lock_result.sh        Assembles the per-run result JSON of the audit-chain lock load test
    audit_lock_verdict.sh       Bottleneck verdict over the k=1 and k=K results (exit 0, 3 or 2)
    audit_lock_*.test.sh, run_audit_lock.test.sh, audit_lock_static_check.sh   Shell self-tests and static checks of that harness
    cold-start.sh, measure-r2r-impact.sh, run_autheris_ramp10k.sh   Additional measurement scripts
  results/                      JSON results and reports
  run_single_host.sh, run_multi_host.sh, run_multi_host.ps1
  run_audit_lock.sh             Audit-chain lock load test for 1..3 replicas (see benchmarks/protocol/README.md, section 4.5)
  run_audit_append.sh           Audited-write benchmark against PostgreSQL and SQL Server (see benchmarks/protocol/README.md, section 4.7)
```

---

## 4. Running

### Single host

```bash
cd benchmarks/load
./run_single_host.sh --full     # 30 s, 1000 RPS (default)
./run_single_host.sh --quick    # 10 s, 500 RPS
./run_single_host.sh --deep     # 60 s, 2500 RPS
./run_single_host.sh --ramp     # ramp from 100 to 5000 RPS
```

Further options: `--duration <time>`, `--rps <number>`, `--vus <number>` (default 50), `--skip-setup`; see `--help`.

### Three hosts on Hetzner Cloud

```bash
cd benchmarks/load
export HCLOUD_TOKEN="<hetzner-cloud-api-token>"
./run_multi_host.sh --full
./run_multi_host.sh --full --auto-destroy   # delete the servers afterwards
```

Options include `--quick`, `--deep`, `--duration`, `--rps` and `--skip-provision`; see `--help`.

### Manual steps

```bash
./scripts/01_hetzner_setup.sh     # host setup and kernel tuning (somaxconn, tcp_tw_reuse, nofile limit)
./scripts/02_init_database.sh     # PostgreSQL with Chinook, VACUUM ANALYZE
./scripts/03_start_gateways.sh    # build, start, 20 warmup requests per gateway
./scripts/04_run_benchmarks.sh    # DURATION=30s RPS=1000 VUS=50 SCENARIO=rps by default
DURATION=60s RPS=2500 VUS=100 ./scripts/04_run_benchmarks.sh
SCENARIO=ramp DURATION=70s ./scripts/04_run_benchmarks.sh
python3 ./scripts/05_analyze_results.py   # re-run the analysis
```

`SCENARIO` is one of `rps`, `vus` or `ramp`. Reports are written to `results/report_<timestamp>.md` and `results/report_<timestamp>.csv`.

---

## 5. Workloads

The Chinook workloads are `pk` (primary key lookup), `filter` (`LIKE` filter), `join` (one-level relation) and `deep` (albums with tracks and genre). Each gateway receives the equivalent query in its own dialect; Autheris additionally runs a `table(domain, name, first)` query on a governed finance table (see `configs/k6/load_test.js`).

---

## 6. Fair-comparison rules

1. Equal resources: identical container CPU limits (see section 1).
2. Warmup: at least 20 warmup requests per gateway before measurement so that .NET tiered compilation and V8 are active.
3. Logging: the Autheris benchmark configuration uses log level `Warning`.
4. Connection pools: Hasura (`HASURA_GRAPHQL_PG_CONNECTIONS`), Apollo and PostGraphile (`PG_MAX_POOL`) are set to 100 connections.

## Security notes (benchmark-only environment)

The benchmark stack intentionally runs the gateway in Development mode with the test auth
handler and `danger_bypass_consent_checks`. It must never be reachable from the public Internet.

* Credentials are not committed. `benchmarks/load/scripts/lib_secrets.sh` generates a random Postgres password
  and Hasura admin secret per run (`openssl rand`) and stores them in the untracked
  `.bench-secrets.env` in this directory. Override via `BENCH_DB_PASSWORD` / `BENCH_HASURA_ADMIN_SECRET`.
* Published ports bind to `127.0.0.1` by default. The multi-host orchestrators set
  `DB_BIND_IP` / `GATEWAY_BIND_IP` to the private network addresses (10.0.1.x).
* `hcloud/provision_3tier_cluster.sh` creates an hcloud firewall (`bench-fw`) that allows only
  SSH (tcp/22) from your IP (auto-detected, or set `ALLOWED_SSH_CIDRS`). The private network is not
  filtered by hcloud firewalls, so inter-host traffic keeps working.
* SSH uses `StrictHostKeyChecking=accept-new` with a per-run `known_hosts_<timestamp>` file in `results/`.
* Host setup downloads the NodeSource and dotnet-install scripts to a file before executing them;
  neither publishes a stable checksum, so review them if you need stronger supply-chain guarantees.

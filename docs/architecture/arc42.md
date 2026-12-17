# Architecture Documentation (arc42) - GraphQL Enterprise Gateway with Data-Owner-Consent

## 1. Introduction and Goals

### 1.1 Requirements Overview
The GraphQL Enterprise Gateway acts as a centralized, secure data access layer across diverse enterprise databases (SQL Server, PostgreSQL, Oracle, Databricks). In contrast to conventional role-based access control, this gateway enforces **Data-Owner-Consent**:
- Data Owners hold sovereign governance over their tables and schemas.
- Access requires explicit, approved consents granted to users or Active Directory security groups (SIDs).
- Granular column-level access controls (PLAIN, MASKED with format preservation / HMAC pseudonymization, NULLIFIED, REDACTED) and row-level SQL filters.
- Zero-Trust default: Any access without an active, non-expired, non-revoked consent results in immediate `FORBIDDEN` rejection.

### 1.2 Quality Goals
1. **Security & Zero Trust**: Strict least-privilege, tamper-evident audit logging (keyed HMAC-SHA256 hash chaining), out-of-process credential protection.
2. **Performance & Low Latency**: Low-latency consent resolution via two-tier caching (L1 MemoryCache + L2 Redis) with policy epoch invalidation.
3. **High Availability & Zero-Downtime**: Seamless rolling deployments with a 6-phase graceful drain protocol and dual-probe Kubernetes health checks (`/health/live`, `/health/ready`).
4. **Developer Experience**: Local development against a PostgreSQL governance store (compose stack) with demo data and test authentication simulation.

### 1.3 Stakeholders
- **Data Owners**: Define security policies, approve or reject access requests, delegate authority.
- **Data Consumers / Analysts**: Request access and query unified GraphQL schemas.
- **Security Officers & Auditors**: Inspect tamper-evident audit logs and monitor policy changes.
- **Operations / DevOps**: Manage gateway lifecycle, rolling updates, monitoring, and Redis/database connectivity.

---

## 2. Architecture Constraints

- **Platform**: .NET 11 (`net11.0`), ASP.NET Core Minimal API.
- **GraphQL Engine**: Hot Chocolate 16.7.5 with dynamic schema generation from the table catalog.
- **Multi-Protocol Authentication**:
  - **Kubernetes Ingress ForwardAuth**: Offloaded authentication via Traefik Ingress (Authelia, Keycloak, Authentik, OAuth2-Proxy) with proxy CIDR filtering and pre-shared secrets (`X-Forwarded-Secret`).
  - **Enterprise Identity Providers**: Microsoft Entra ID (Azure AD) and AD FS JWT Bearer tokens with normalized claims transformation (`EnterpriseClaimsTransformation`).
  - **HTTP Basic Authentication**: Direct Basic Auth headers on queries and dedicated verification endpoint (`/api/v1/auth/login`).
  - **Kerberos / SPNEGO Negotiate**: Windows Integrated Authentication extracting Windows Security Identifiers (`Sid`); experimental and not tested end to end.
  - **Development Simulation**: Header-based SID simulation (`X-Test-User-Sid`), strictly restricted to `Development` mode.
- **Database Dialects & Real Execution**: Native ADO.NET execution with RLS pushdown across Microsoft SQL Server (T-SQL), PostgreSQL and Oracle (native driver `Oracle.ManagedDataAccess.Core`), plus Databricks through the SQL Statement Execution API (`DatabricksStatementExecutionClient`). The governance store is PostgreSQL (default) or SQL Server; SQLite is rejected at startup.
- **Optional Redis**: Redis is not required for development; caches and rate limiters fall back to in-process implementations. The governance store needs a PostgreSQL or SQL Server instance.

---

## 3. Context and Scope

```mermaid
flowchart TD
    Client[GraphQL Client / Browser / BI Tool] -->|HTTPS| Ingress[Traefik Ingress Controller]
    IdP[Identity Provider: Keycloak / Authelia / Entra ID] <-->|ForwardAuth / JWT| Ingress
    Ingress -->|ForwardAuth Headers + Secret| Gateway[GraphQL Enterprise Gateway]
    AD[Active Directory / Kerberos / Entra ID] -.->|Direct Bearer / Kerberos / Basic| Gateway

    Gateway <-->|Redis PubSub & Distributed State| Redis[(Redis Cluster)]
    Gateway -->|Read/Write Governance Catalog| GovDB[(Governance Database / PostgreSQL / SQL Server)]
    Gateway -->|Parameterized Dynamic SQL with RLS Pushdown| TargetDB1[(Finance DB - SQL Server)]
    Gateway -->|Parameterized Dynamic SQL with RLS Pushdown| TargetDB2[(HR DB - PostgreSQL)]
    Gateway -->|Parameterized Dynamic SQL with RLS Pushdown| TargetDB3[(Analytics DB - Oracle)]
```

### 3.1 Business Context
The Gateway mediates all queries to enterprise data stores. The caller's identity (SID and group SIDs) is authenticated at the transport or ingress layer, mapped against active consents in the governance database, and combined into a resolved access policy for the requested target entity.

### 3.2 Technical Context
- Inbound: HTTP/HTTPS GraphQL queries, mutations, Basic Auth login (`/api/v1/auth/login`), OpenMetadata webhooks, and health probes.
- Outbound: Direct parameterized SQL queries with RLS pushdown against target databases (`ISqlConnectionFactory`), OpenMetadata REST API, and Redis Pub/Sub.

---

## 4. Solution Strategy

1. **Layered projects**: a domain core (`Autheris.Domain`) without project references (its only package is MemoryPack; options classes use DataAnnotations attributes), application use cases and governed query paths (`Autheris.Application`), the in-house SQL engine (`TrinoSqlEngine`), infrastructure persistence, connectors and security handlers (`Autheris.Infrastructure`), Hot Chocolate GraphQL mapping (`Autheris.GraphQL`), and the ASP.NET Core host (`Autheris.Api`). Optional modules build against `Autheris.Modules.Abstractions` (section 5).
2. **Multi-Protocol Authentication & Ingress Trust**:
   - Traefik Kubernetes ForwardAuth Handler validates proxy IP addresses against CIDR ranges (`TrustedNetworks`) and verifies HMAC pre-shared secrets (`X-Forwarded-Secret`).
   - `EnterpriseClaimsTransformation` maps heterogeneous token claims (Entra ID `oid`, AD FS `primarygroupsid`, etc.) into unified `Sid` value objects.
   - Dynamic Scheme Selector routes requests to ForwardAuth, Bearer, Basic, or Negotiate schemes.
3. **Real SQL Execution & RLS Pushdown**:
   - `SqlTableReadExecutor` plans each table read (`IGovernedTableReadPlanner`) and runs it through `IGovernedSqlExecutionService` (AST compiler, dialect binder, `ISqlConnectionFactory`). The selection tree, procedures, bounded writes and OLAP use their own statement builders (section 6.3).
   - Row-level security policy and column masks are applied by the compiler inside the statement sent to the database.
4. **Consent Resolution Engine (F-CONS-07 Truth Table)**:
   - Evaluates direct user consents and all transitive group memberships.
   - Enforces Hard DENY: Any explicit DENY immediately revokes access.
   - Computes column access levels as maximum privilege over all active ALLOW consents.
   - Combines row filters using disjunction (`OR`) across ALLOW consents, constrained by conjunction with any DENY row filters (`AND NOT`).
5. **Multi-Instance Redis Clustering**:
   - `RedisEventBus` propagates monotonic table policy epoch increments across pods to invalidate local L1 memory caches.
   - Distributed sliding-window rate limiters and token buckets protect against cluster-wide DoS attacks.
   - Distributed mutation idempotency deduplicates governance operations across replicas.
6. **Tamper-Evident Audit Hash Chaining (F-DATA-09)**:
   - Every mutation and policy transition generates an audit record whose keyed HMAC-SHA256 hash incorporates the previous record's hash, forming an unbroken cryptographic chain. Outside Development, HMAC keys require at least 32 UTF-8 bytes (minimum 256 bits of entropy, recommended as Base64, R-DEP-2).
7. **Enforced Four-Eyes Lifecycle & Separation of Duties (F-CONS-05)**:
   - High-sensitivity tables require two distinct approvers (`RequiresFourEyes = true`). Under D-4 (ADR-010), high sensitivity applies to `CONFIDENTIAL` and higher (rank >= 3) as well as unknown values; `MEDIUM` is not high sensitivity.
   - Self-approval by requesters and duplicate approvals by the same approver are strictly prohibited.

---

## 5. Building Block View

The level-1 view follows the project reference graph that `ProjectReferenceGraphArchitectureTests` pins in `tests/Autheris.Tests.Architecture/Baselines/project-edges.txt`. An arrow means "references".

```mermaid
flowchart TD
    Api[Autheris.Api<br/>host, endpoints, middleware, MCP HTTP, module host]
    GraphQL[Autheris.GraphQL<br/>Hot Chocolate schema, resolvers, Fusion, subscriptions]
    Infra[Autheris.Infrastructure<br/>persistence, Redis state, connectors, Databricks, plugins, module trust]
    Ext[Autheris.Extensions<br/>data catalog sync]
    Abs[Autheris.Modules.Abstractions<br/>module contract]
    App[Autheris.Application<br/>PDP, governed query services, channels, governance]
    Engine[TrinoSqlEngine<br/>in-house SQL parser and compiler]
    Domain[Autheris.Domain<br/>model, options, value objects]
    Modules[modules/Autheris.Modules.*<br/>Dbt, OpenMetadata, Events, Lakehouse, Lineage]

    Api --> GraphQL
    Api --> Infra
    Api --> Ext
    Api --> Abs
    Api --> App
    GraphQL --> App
    Infra --> App
    Ext --> App
    App --> Engine
    App --> Domain
    GraphQL --> Domain
    Infra --> Domain
    Ext --> Domain
    Abs --> Domain
    Modules --> Abs
    Modules --> App
    Modules --> Domain
```

The modules are not referenced by any `src/` project: the host discovers and loads them at runtime (5.6). `ModuleBoundaryArchitectureTests` keeps them on `Autheris.Modules.Abstractions`, `Autheris.Application` and `Autheris.Domain`.

### 5.1 Autheris.Domain
Domain model (`Table`, `Consent`, grant records, `AuditLogEntry`, `PolicyEpoch`, data owners, products), value objects (`Sid`, `TableIdentifier`, `ColumnAccessLevel`) and the typed options classes. It has no project references; its only package is MemoryPack (cache serialization), and the options classes use `System.ComponentModel.DataAnnotations` attributes for validation. The interfaces `IConsentResolutionService` and `IColumnMaskingProvider` are declared here. Besides a few pure helpers (for example the audit anchor signing in `Audit`), it contains no services: consent resolution (`ConsentResolutionService`) and masking (`ColumnMaskingProvider`) live in `Autheris.Application/Services`.

### 5.2 Autheris.Application
Use cases and every governed data path. Main areas (folders):
- **Policy:** the access decision point (`IAccessDecisionPoint`, `Policy/Pdp`), grant and consent resolution, row policies and virtual filters, masking, HitL step-up.
- **Query paths:** `Sql` (governed SQL rewriter, executor, selection-tree compiler, statement sessions), `DataSources` (REST table reads, streaming, change detection), `OData`, `Analytics`, `Olap` (DuckDB staging), `Procedures`, `Products`, `Runtime/Jobs` (async jobs), `Streaming` (CDC), `Federation` (cross-source reads and Fusion subgraph result authorization).
- **Channels without their own project:** `Mcp` (tools, resources, prompts, AI guardrails), `Mesh` (Envoy ext_authz).
- **Identity:** the identity pipeline (realms, claims normalization, groups, caller attributes).
- **Governance and catalog:** consent requests, catalog discovery and search, governance store interfaces, Unity Catalog provisioning planning, audit, compliance, lineage, usage, webhooks, plugins contracts (`Plugins`, `Extensibility`).

### 5.3 TrinoSqlEngine
The in-house SQL engine; the name refers to the Trino SQL grammar it parses (`SqlBase.g4`, ANTLR4), not to a Trino server, which Autheris neither needs nor calls. `FastSqlEngine` implements `ISqlEngine`: it parses into a typed AST, rejects unsupported constructs, applies the governance input (row filters, masks, policy key queries) to AST nodes and emits SQL for the governed dialects (SQL Server, PostgreSQL, Oracle, Databricks) and the DuckDB staging engine, with every value bound as a parameter. It also hosts the Trino client protocol paging helpers.

### 5.4 Autheris.Infrastructure
Governance persistence over ADO.NET (PostgreSQL and SQL Server), caches and cluster state (Redis, policy epoch validation and reconciliation), data source connectors and connection factories, the Databricks clients (statement execution, on-behalf-of token exchange, Unity Catalog permissions), identity providers and secret resolution, plugin loading (`PluginManager`, `PluginTrustList`) and module trust (`Modules/Trust`: manifest signature and file hash verification), telemetry and rate limiting.

### 5.5 Autheris.GraphQL and Autheris.Api
`Autheris.GraphQL` builds the Hot Chocolate schema from the catalog, its resolvers, cost and quota middleware, Fusion subgraph integration and subscriptions. `Autheris.Api` is the ASP.NET Core host: authentication schemes and middleware order, the HTTP channels (REST data `/api/v1/data`, OData `/odata/v4`, WebSQL `/api/v1/sql`, the Trino client protocol `/v1/statement`, procedures, analytics, OLAP, async jobs, Arrow export, MCP `/mcp`, SCIM, webhooks), the control-plane endpoints, error sanitization, health probes and the module endpoint registrar.

### 5.6 Modules and extensions
- **Modules** (`modules/Autheris.Modules.*`) are separately built packages implementing `IAutherisModule` from `Autheris.Modules.Abstractions`: `Dbt`, `OpenMetadata`, `Events` (CDC event delivery), `Lakehouse` (Delta Lake and Iceberg metadata) and `Lineage` (OpenLineage export). They are enabled through `Gateway:Modules:Enabled` (or shipped in the `autheris-full` image), loaded only after their signed manifest and file hashes verify, and may register endpoints only through the module host; they open no data source connections of their own.
- **Module contract:** modules are in-tree and versioned in lockstep with the host ([ADR-021](../adr/ADR-021-in-tree-lockstep-modules.md)); the loader requires the exact host version, and `abstractionsVersion` is informational. Module-specific background work (for example the OpenMetadata permission sync) is registered by the module.
- **`Autheris.Extensions`** is a core project, not a module and not a module package: it holds the vendor-neutral data catalog synchronization (`DataCatalogSyncService` over `IDataCatalogClient`, which a module such as `openmetadata` provides) and registers no module services.
- **Plugins** are operator-supplied assemblies (HTTP data source, authentication and action plugins) loaded into a collectible `PluginAssemblyLoadContext`; outside Development every file hash must be listed in `Plugins:TrustedPluginHashes`. `PluginManager` and `AuthPluginHost` share one trust gate (`TrustedPluginDirectory`).

---

## 6. Runtime View

### 6.1 Consent Resolution Workflow
```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant GW as GraphQL Gateway
    participant Cache as L1/L2 Consent Cache
    participant Repo as Governance Repository
    participant Engine as ConsentResolutionEngine
    participant DB as Target Database

    Client->>GW: POST /graphql (query field of a cataloged table)
    GW->>Cache: GetOrCreateResolvedPolicy(UserSid, GroupSids, TableId)
    alt Cache Hit (Epoch Valid)
        Cache-->>GW: Return ResolvedConsent
    else Cache Miss / Epoch Expired
        GW->>Repo: FetchConsents(UserSid, GroupSids, TableId)
        Repo-->>GW: Return Active Consents
        GW->>Engine: ResolveConsent(UserSid, GroupSids, TableId, Consents)
        Engine-->>GW: ResolvedConsent (Columns, RowFilters)
        GW->>Cache: Store ResolvedConsent (Keyed by Sids + Table + Epoch)
    end
    GW->>DB: Execute Parameterized SQL (with Row Filters)
    DB-->>GW: Raw Data Rows
    GW->>GW: Apply Column Masking (HMAC / Regex / Redaction)
    GW-->>Client: Filtered & Masked GraphQL Response
```

### 6.2 Zero-Downtime HA Traffic Drain Protocol
```mermaid
sequenceDiagram
    autonumber
    participant K8s as Kubernetes / Load Balancer
    participant Host as Gateway Host (TrafficDrainController)
    participant Active as Active Request Counter

    K8s->>Host: SIGTERM Signal
    Host->>Host: Phase 1: Set State = Draining (ready = false)
    Note over Host: /health/ready returns HTTP 503<br/>/health/live continues returning HTTP 200
    K8s->>Host: GET /health/ready -> 503
    Note over K8s: Removes Pod from Load Balancer Endpoints
    Host->>Host: Phase 2: Sleep DrainDelay (e.g. 5 seconds)
    Host->>Active: Phase 3: Wait for in-flight requests to complete (Count == 0)
    Host->>Host: Phase 4: Stop GraphQL request listener
    Host->>Host: Phase 5: Flush Audit Logs & Release DB Connections
    Host->>K8s: Process Termination Exit Code 0
```

### 6.3 Query Pipeline

Every data-plane request is authenticated by the identity pipeline, limited by the per-scope guard (`IScopeQueryExecutionGuard`: `MaxResultRows`, `MaxConcurrentQueries`, `MaxQueryDurationSeconds`, counted per replica) and decided by `IAccessDecisionPoint`. The SQL that reaches a data source is produced on one of several paths.

```mermaid
flowchart LR
    subgraph Channels
        WS[WebSQL / Trino protocol / SQL endpoints / async jobs]
        RD[REST / OData / flat GraphQL / analytics / Arrow / stream]
        MCP[MCP tools]
        TREE[GraphQL selection tree]
        PROC[Procedures]
        WR[Bounded row writes]
        OLAP[OLAP]
    end
    PDP{{IAccessDecisionPoint}}
    PLAN[GovernedTableReadPlanner]
    RW[GovernedSqlRewriter<br/>1 analyse and statement policy<br/>2 identity resolution<br/>3 governance resolution<br/>4 rewrite options<br/>5 ISqlEngine.Compile]
    EXE[GovernedSqlExecutor]
    FED[FederatedDuckDbExecutionService<br/>CrossSourcePlanner]
    TSC[TreeSqlCompiler]
    INV[ProcedureInvoker]
    BW[BoundedWriteSqlBuilder]
    STG[OlapStagingService<br/>DuckDB]
    CF[ISqlConnectionFactory]
    DB[(Data sources)]

    WS --> RW
    RD --> PLAN --> RW
    MCP --> PLAN
    MCP --> RW
    RW --> EXE --> CF --> DB
    RW -. cross-source .-> FED --> DB
    TREE --> TSC --> CF
    PROC --> INV --> DB
    WR --> BW --> CF
    OLAP --> STG
    STG -. governed reads .-> PLAN
    PDP -.-> RW
    PDP -.-> TSC
    PDP -.-> INV
    PDP -.-> BW
    PDP -.-> STG
```

- **Main path.** Client SQL (WebSQL, Trino protocol, SQL endpoints, async jobs) and planned table reads (`GovernedTableReadPlanner` for REST, OData, flat GraphQL fields, analytics, Arrow export, streaming and MCP `query_dataset`) go through the five `GovernedSqlRewriter` stages. Stage 3 asks the decision point; stage 5 compiles with `ISqlEngine.Compile`, which injects row filters, virtual filters and masks as typed AST nodes and binds every value. `GovernedSqlExecutor` opens the connection with `ISqlConnectionFactory.CreateOpenConnectionAsync(DataSourceConnectionOptions, CancellationToken)`; DML runs only on the data source's write connection.
- **Cross-source.** A statement that spans data sources is handed to `FederatedDuckDbExecutionService`: `CrossSourcePlanner` compiles each source subtree with the engine and joins the governed results in DuckDB.
- **GraphQL selection tree.** `GovernedTreeQueryService` compiles a nested selection into one statement per source with `TreeSqlCompiler` (JSON aggregation per dialect) after deciding every table of the tree.
- **Procedures.** `GovernedProcedureExecutionService` decides the procedure and its result table, `ProcedureInvoker` calls it on the EXECUTE login, and a consent row scope is enforced afterwards by a key lookup on the governed read connection.
- **Bounded writes.** `BoundedRowWriteService` checks the write grant and builds parameterized INSERT/UPSERT statements with `BoundedWriteSqlBuilder`.
- **OLAP.** `OlapStagingService` analyzes the user SQL with the engine, stages the referenced tables through governed reads into an isolated DuckDB database and runs the query there.
- **No SQL.** Change detection reads change versions; GraphQL subscriptions filter CDC events per subscriber in memory (`StreamRlsPolicyEnforcer`).

The per-channel differences are listed in the [channel coverage matrix](../reference/channel-coverage.md).

---

## 7. Deployment View

### 7.1 Kubernetes Pod Architecture
- **Replicas**: Multi-node deployment behind Kubernetes Service or Ingress Controller.
- **Readiness Probe**: HTTP GET `/health/ready` (InitialDelay: 5s, Period: 3s).
- **Liveness Probe**: HTTP GET `/health/live` (InitialDelay: 10s, Period: 10s).
- **Termination Grace Period**: Set to 60s, allowing `DrainDelay` (5s) + `ShutdownTimeout` (30s) + safety margin.

---

## 8. Cross-Cutting Concepts

### 8.1 Security & Authentication
- Authenticated SID extraction from `WindowsIdentity`, Traefik Ingress ForwardAuth headers, Entra ID / AD FS Bearer JWTs, and Basic Authentication.
- **Enterprise Basic Auth**: Salted PBKDF2 (`$pbkdf2$...`) enforced in production; plaintext and unsalted SHA-256 strictly rejected outside Development; dummy-PBKDF2 iteration parity to thwart username enumeration timing attacks.
- **SSRF Defense for REST Data Sources**: Destination hostname DNS resolution checking against RFC 1918 private IP subnets, loopback, link-local, and cloud metadata endpoints; hop-by-hop HTTP redirect re-validation (`AllowAutoRedirect = false`).
- **Tamper-Evident HMAC-SHA256 Audit Hash Chain**: Transactional audit logging chained with keyed `HMACSHA256` and verified via `CryptographicOperations.FixedTimeEquals`.
- **Inbound webhooks**: the four anonymous webhook routes (OpenMetadata, dbt Cloud, product sync, virtual-filter sync) verify an HMAC signature in constant time, deduplicate deliveries and cap the body size; the per-route details are in the [threat model](../threat-model/threat-model.md) (TB-6).
- Dual-layer rate limiting: Pre-Auth by Client IP, Post-Auth by User SID using Token Bucket algorithms. Redis rate limiter fails over automatically to local in-memory token bucket if Redis is degraded.
- AST query depth and complexity limits to defend against denial-of-service GraphQL queries.

### 8.2 Error Sanitization & Table Oracle Defense
- `ErrorSanitizingFilter` prevents database connection strings, internal stack traces, and SQL syntax details from leaking to clients.
- Masks `TableNotFoundException` as generic `FORBIDDEN` in non-development environments to prevent schema probing and table oracle attacks.
- Sanitized responses return standardized domain codes: `FORBIDDEN`, `UNAUTHENTICATED`, `NOT_FOUND`, `INVALID_REQUEST`.

### 8.4 Enterprise Data Catalog Federation & Lineage Analysis
- **OpenMetadata Catalog Integration**: `IDataCatalogClient` integration synchronizing metadata, descriptions, and classifications from **OpenMetadata** into local governance storage.
- **Automated GDPR Art. 9 & PII Tagging**: Automatic detection of special categories of data under GDPR Art. 9 (health, biometrics, genetics, religious, political) enforcing `HIGH` sensitivity, mandatory four-eyes approval (`RequiresFourEyes = true`), and `REDACT` masking.
- **Static & Operational Lineage Traversal**: Iterative BFS graph traversal over BI Dashboards, ETL Pipelines, and External Services combined with cryptographic audit log correlation to assess breaking change blast radius before schema modifications.
- **GDPR Art. 15 Right of Access Reporting**: Aggregates all disclosed recipients, access timestamps, purposes, and masking rules over up to 365 days.

### 8.5 Modern Identity Abstraction, M2M Service Principals & Insecure Modes
- **Hybrid Identity Abstraction (`IIdentityPipeline`)**: Allows simultaneous operation of on-prem Active Directory (Kerberos) and cloud-native Microsoft Entra ID (Azure AD / OIDC) without coupling domain components to concrete IdPs.
- **Machine-to-Machine (M2M) Service Principals**: Client-credentials and mTLS authentication for background batch jobs and downstream services, issuing dedicated service principal consents (`SP-<client_id>` SIDs).
### 8.6 Apache Iceberg Lakehouse Connector & Parquet Metadata Pruning
- **Apache Iceberg v2 Lakehouse Module**: Reads table metadata of datasets stored in open table formats on object storage (Amazon S3 with SigV4, Azure Blob, and local filesystems). Reading Parquet data files is not implemented (see the [lakehouse connector guide](../extensions/lakehouse-connector-guide.md)).
- **Vectorized Partition & Stats Pruning**: Evaluates table snapshot manifests and column min/max statistics to prune unneeded Parquet files prior to data loading.
- **Lakehouse Metadata Caching**: Two-tier caching of table metadata and manifest lists with configurable TTL (`MetadataCacheTtlMinutes`).
- **Zero-Trust Governance**: Applies row filters and column-level masking to lakehouse scans.

### 8.7 Realtime Event Subscriptions & In-Stream RLS
- **GraphQL Subscriptions Engine**: WebSocket (`graphql-transport-ws`) and Server-Sent Events (SSE) streaming.
- **In-Stream RLS Policy Enforcement**: `StreamRlsPolicyEnforcer` asks the access decision point and applies its row filters per emitted event; unconsented events are dropped in real-time.
- **Debezium & Kafka CDC Ingestion**: `DebeziumCdcParser` decodes relational change-data-capture payloads (`op: c, u, d`) into typed subscription channels that are authorized per subscriber.

### 8.8 Hot Chocolate Fusion Subgraph Federation
- **Federated Query Router**: Composes distributed microservice subgraphs into a unified supergraph schema.
- **Zero-Trust Context Forwarding**: `SubgraphSecurityDelegatingHandler` securely forwards caller identity and SIDs to downstream subgraphs.
- **Subgraph Result Authorization**: `SubgraphFieldMaskingTypeInterceptor` decides every leaf of a governed subgraph type (`Federation:TypeMappings`, type to catalog table) through `IAccessDecisionPoint` (transport `Federation`) via `SubgraphResultAuthorizer`: a denied table, a row-level restriction or a failed decision returns no value, a field without a mapped column is redacted. Leaves of other types are masked by `SubgraphResultMasker` (configured classification, catalog column names, name heuristic). No role is exempt from either.

### 8.9 Model Context Protocol (MCP) AI Gateway & Semantic Guardrails
- **Model Context Protocol Server**: Exposes GraphQL schemas and parameterized queries as AI Agent Tools via Stdio and Streamable HTTP (`/mcp`, official MCP C# SDK, stateless, OAuth protected resource metadata).
- **Semantic Prompt Injection Defense**: `SemanticPromptGuardrail` inspects tool arguments against OWASP LLM01 prompt injection patterns, ChatML delimiters, and Base64 evasion techniques.
- **AI Data Guardrail Engine**: Dynamic PII scrubbing, token consumption budgeting, query cost limits, and session ownership enforcement.

### 8.10 dbt Data Mesh & Contract Governance
- **Streaming Artifact Parsing**: High-throughput zero-buffer parser for `manifest.json`, `catalog.json`, and `run_results.json`.
- **Data Health Circuit Breaker**: Tables with failing upstream `dbt test` executions are quarantined (`CircuitBreaker: Open`) to prevent serving dirty data.
- **Model Contract Breaking-Change CI Gate**: Validates dbt model contracts against active schemas before deployment.

### 8.11 Enterprise Extensibility Framework
- **In-process plugins**: operator-supplied assemblies (HTTP data source, authentication and action plugins) run in the gateway process. They load into a collectible `PluginAssemblyLoadContext`; outside Development every file's SHA-256 hash must be listed in `Plugins:TrustedPluginHashes` (a `manifest.json` next to the files is never a trust anchor). Plugin calls run behind an execution bulkhead and reach HTTP targets only through the SSRF-protected client factory. A plugin runs with the gateway's privileges, so the trust list is the security boundary (see the [threat model](../threat-model/threat-model.md)).

### 8.12 Data Governance and MCP
- **Zero-Assumption Ingestion & Dynamic Sensitivity Classification**: Incoming schemas and documentation are ingested with fail-closed sensitivity tagging. Sensitive classifications (e.g. GDPR Art. 9, PII) trigger automated masking rules and four-eyes approval workflows. Every classification code and column protection row records its provenance (`ADMIN`/`OWNER` manual, `PROPOSAL`, `INGESTION`); a write of lower rank never overrides a manual decision, and metadata ingestion (dbt, OpenMetadata) only fills columns without a manual or proposal row.
- **Enterprise Model Context Protocol (MCP)**: AI agents access catalog metadata, schema definitions, and governed datasets exclusively through typed MCP tools (`search_catalog`, `describe_dataset`, `query_dataset`). All agent tool invocations are checked against row-level security and column masking before query compilation.
- **Offline & Air-Gapped Operation**: In-memory catalog discovery and local rule evaluation operate without outbound internet access, ensuring sensitive schema metadata never leaves the perimeter.
- **Tamper-Evident Audit Trails**: All agent interactions, governance changes, and schema discovery operations are recorded in HMAC-SHA256 hash-chained audit logs.

---

## 9. Architecture Decisions
- [ADR-001: Trusted Subsystem Pattern](../adr/ADR-001-trusted-subsystem.md)
- [ADR-002: Multi-Tier Consent Caching with Policy Epochs](../adr/ADR-002-epoch-cache-validation.md)
- [ADR-003: Dynamic GraphQL Schema from the Table Catalog](../adr/ADR-003-dynamic-object-type-mapping.md)
- ADR-004 (a GraphQL filter-to-SQL provider) was superseded by the AST compiler of ADR-017 and removed; the number is not reused.
- [ADR-005: Tamper-Evident HMAC-SHA256 Audit Log Hash Chain](../adr/ADR-005-sha256-hash-chain-audit.md)
- [ADR-006: Kerberos-Only HA Cluster Traffic Drain](../adr/ADR-006-kerberos-only-ha-cluster.md)
- [ADR-007: Permissive Union Semantics](../adr/ADR-007-permissive-union-semantics.md)
- [ADR-008: Parameter Budgeting & Four-Eyes Approval Lifecycle](../adr/ADR-008-composite-keys-and-four-eyes.md)
- [ADR-009: Advanced RLS Subqueries & Temporal Validity Predicates](../adr/ADR-009-advanced-rls-subqueries-and-temporal-intervals.md)
- [ADR-010: Enterprise Data Catalog Abstraction & GDPR Art. 9 Sensitivity](../adr/ADR-010-data-catalog-abstraction-and-sensitivity-classification.md)
- [ADR-011: Modern Hybrid Identity Abstraction & M2M Service Principals](../adr/ADR-011-modern-identity-abstraction-and-service-principals.md)
- [ADR-012: Insecure Modes & Pragmatic Onboarding Governance](../adr/ADR-012-insecure-modes-and-getting-started-governance.md)
- [ADR-013: Graph Lineage Downstream Impact & GDPR Art. 15 Disclosure](../adr/ADR-013-data-lineage-and-gdpr-art15-disclosure.md)
- [ADR-014: Enterprise Model Context Protocol & AI Data Guardrails](../adr/ADR-014-enterprise-model-context-protocol-and-ai-data-guardrails.md)
- [ADR-015: Apache Iceberg Lakehouse Connector & Zero-Trust Enforcement](../adr/ADR-015-apache-iceberg-lakehouse-connector-and-zero-trust-pushdown.md)
- [ADR-016: Security Findings Remediation & Hardening](../adr/ADR-016-security-findings-remediation.md) (a record of the hardening decisions taken in one review remediation, not a single design decision)
- [ADR-017: Multi-Node State, AST Dialect Generator and Role Check Consolidation](../adr/ADR-017-distributed-state-ast-generator-and-rbac.md)
- [ADR-018: Governed Stored Procedures](../adr/ADR-018-governed-stored-procedures.md)
- [ADR-019: SQL Engine Build vs. Buy](../adr/ADR-019-sql-engine-build-vs-buy.md)
- [ADR-020: Unified Authorization Model](../adr/ADR-020-unified-authorization-model.md)

---

## 10. Quality Requirements
- **Quality Gate 1 (Zero Warnings & Strict Typing)**: Solution compiles with zero warnings under `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.
- **Quality Gate 2 (Architecture Integrity)**: NetArchTest asserts Domain and Application have zero inward or improper dependencies, isolating Hot Chocolate to GraphQL.
- **Quality Gate 3 (TDD Verification)**: All unit, architecture, integration and module tests pass in CI.
- **Quality Gate 4 (Walking Skeleton End-to-End)**: Integration tests verify full request pipeline, Traefik ForwardAuth Ingress, Basic Auth login, consent resolution, and graceful drain.

---

## 11. Risks and Technical Debt
- **Direct ADO.NET vs ORM**: Handled via typed parameter mapping and whitelisting to maximize performance and avoid ORM impedance mismatches.
- **Degradation model (shared dependencies)**: readiness (`/health/ready`) reflects only pod-local conditions: draining, warm-up, GraphQL executor gate, MCP schema discovery, governance store initialization, a governance schema newer than the binary (or not verified yet), DANGER switches outside Development and a readiness probe that cannot finish within 5 s. Dependencies shared by all replicas (governance database, Redis, audit store, data sources) never fail readiness, because that would remove every replica from the load balancer at once. They are reported as degraded components (`/api/v1/governance/system/health`, gauge `autheris.health.component.healthy`, one log line per state change), and each request that needs them fails closed on its own: `503 GOVERNANCE_STORE_UNAVAILABLE` for the governance database, `503` for the audit store and data sources, `503 TOKEN_REVOCATION_UNAVAILABLE` for revocation lookups. No request is served with weaker authorization. The per-dependency matrix is in the [operations runbook](../operations-runbook.md#4ab-health-probes-and-the-degradation-model). Several replicas without shared cluster state are detected at runtime through heartbeat rows in the governance database and fail closed (start abort or `503 CLUSTER_TOPOLOGY_CONFLICT`, see the runbook, section 12.1).
- **Redis High Availability & Resilience**: If Redis fails, the gateway falls back to L1 caches with database re-evaluation and to the per-node in-memory rate limiter (reduced budget). Security-relevant lookups that need cluster-wide state fail closed per request (token revocation, cluster-state operations); replicas stay ready.

---

## 12. Glossary
- **SID**: Windows Security Identifier representing a user or security group.
- **Data Owner**: The authoritative user or security group accountable for data access governance on a table.
- **Consent**: A grant or denial record authorizing access to specific columns and rows of a table.
- **Policy Epoch**: A monotonically increasing integer tracking policy revisions per table to invalidate stale caches.

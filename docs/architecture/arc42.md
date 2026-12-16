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

1. **Clean Architecture Separation**: Pure domain core (`Autheris.Domain`) with no external dependencies, application use cases and execution engine (`Autheris.Application`), infrastructure persistence and security handlers (`Autheris.Infrastructure`), Hot Chocolate GraphQL mapping (`Autheris.GraphQL`), and ASP.NET Core API host (`Autheris.Api`).
2. **Multi-Protocol Authentication & Ingress Trust**:
   - Traefik Kubernetes ForwardAuth Handler validates proxy IP addresses against CIDR ranges (`TrustedNetworks`) and verifies HMAC pre-shared secrets (`X-Forwarded-Secret`).
   - `EnterpriseClaimsTransformation` maps heterogeneous token claims (Entra ID `oid`, AD FS `primarygroupsid`, etc.) into unified `Sid` value objects.
   - Dynamic Scheme Selector routes requests to ForwardAuth, Bearer, Basic, or Negotiate schemes.
3. **Real SQL Execution & RLS Pushdown**:
   - `SqlTableReadExecutor` plans each table read (`IGovernedTableReadPlanner`) and runs it through `IGovernedSqlExecutionService` (AST compiler, dialect binder, `ISqlConnectionFactory`).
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

```mermaid
classDiagram
    direction TB
    namespace Domain {
        class IConsentResolutionService {
            <<interface>>
            +ResolveConsent(request, consents) ResolvedConsent
        }
        class IColumnMaskingProvider {
            <<interface>>
            +Mask(value, rule, hmacKey) object
        }
        class Table
        class Consent
        class PolicyEpoch
        class AuditLogEntry
    }

    namespace Application {
        class IGatewayExecutionService {
            <<interface>>
            +ExecuteTableQueryAsync(...)
        }
        class GatewayExecutionService
        class IGovernanceRepository {
            <<interface>>
            +GetConsentsForUserAsync(...)
        }
        class ISqlConnectionFactory {
            <<interface>>
            +CreateConnection(sourceName) DbConnection
        }
        class SqlTableReadExecutor
    }

    namespace Infrastructure {
        class GovernanceRepository
        class SqlConnectionFactory
        class ConsentCacheService
        class RedisEventBus
        class ForwardAuthAuthenticationHandler
        class BasicAuthenticationHandler
        class EnterpriseClaimsTransformation
    }

    namespace GraphQL {
        class CatalogGraphQlTypeModule
        class Query
        class Mutation
    }

    IGatewayExecutionService <|.. GatewayExecutionService
    IGovernanceRepository <|.. GovernanceRepository
    ISqlConnectionFactory <|.. SqlConnectionFactory
```

### 5.1 Autheris.Domain
Contains domain models (`Table`, `Consent`, `AuditLogEntry`, `PolicyEpoch`, `DatasourceAuthDto`, `PrincipalResolutionItem`, `AccessPlanTicket`), value objects (`Sid`, `TableIdentifier`, `ColumnAccessLevel`), and pure domain services (`ConsentResolutionService`, `ColumnMaskingProvider`).

### 5.2 Autheris.Application
- Core orchestration and access planning: `IGatewayExecutionService`, `IGovernanceRepository`, `IConsentCacheService`, ``IEventBus`, `ITrafficDrainController`.
- **Catalog & Ingestion:** `CatalogDiscoveryService`, `OpenApiIngestionService`, `DatasourceOnboardingService`, `IKeyVaultSecretProvider`.
- **Governed REST Data API:** `GovernedDataQueryService`, `VirtualSystemTablesHostedService` (protocol symmetry across REST, WebSQL, GraphQL, OData).
- **Two-Factor Authentication & HitL:** `TotpVerificationService` (RFC 6238 TOTP with replay cache), `HitLStepUpService`.
- **Model Context Protocol (MCP):** `GatewayMcpServer`, dataset tools (`search_catalog`, `describe_dataset`, `query_dataset`, `query_sql`), native resources `autheris://*`, and `AccessPlanningService`.

### 5.3 TrinoSqlEngine
Implements high-performance multi-target SQL AST compiler pipeline:
- `SqlAstBuilder`: ANTLR4-based parser with FAIL-LOUD validation on advanced SQL constructs (`TABLESAMPLE`, `PIVOT`, `MATCH_RECOGNIZE`).
- `AstSecurityVisitor`: Deep tree injection of RLS predicates and column masking rules.
- `ISqlDialectGenerator`: Native dialect emitters for governed data sources (SQL Server, PostgreSQL, Oracle, Databricks) and federated staging (DuckDB).

### 5.4 Autheris.Infrastructure
Implements governance persistence using ADO.NET (`GovernanceRepository` for PostgreSQL and SQL Server), in-memory and Redis caching (`ConsentCacheService`), pub/sub event channels (`InProcessChannelEventBus`), policy epoch validation (`EpochValidationService`), and secret reference resolution (`DefaultEnvironmentSecretProvider`).

### 5.5 Autheris.GraphQL, Autheris.Api & WebHost
Configures Hot Chocolate schema, dynamic query resolvers, mutations, REST Data API (`/api/v1/data/*`), OData v4 (`/odata/v4/*`), Trino client protocol (`/v1/statement`), Catalog endpoints (`/api/v1/catalog/*`), TOTP endpoints (`/api/v1/me/2fa/*`), MCP server (`/mcp`), rate-limiting middlewares, error sanitization, and traffic drain lifecycle.

### 5.6 Optional Modules (`Autheris.Extensions` / Module Packages)
Capabilities outside the core access-enforcement pipeline are packaged as optional modules enabled via `Gateway:Modules:Enabled` (or shipped in the `autheris-full` image):
- **Lakehouse (`Lakehouse`)**: Delta Lake and Apache Iceberg v2 connectors and metadata pruning.
- **dbt & OpenMetadata (`Dbt`, `OpenMetadata`)**: Streaming dbt artifact ingestion, model contracts, and OpenMetadata catalog synchronization.
- **Events (`events`)**: CDC event delivery and event webhooks (the CDC stream and consent workflow webhooks remain in core).
- **Lineage (`lineage`)**: OpenLineage export (lineage impact analysis and GDPR Art. 15 disclosure reporting remain in core).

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
- **Webhook Replay Defense**: OpenMetadata webhook ingestion (`/api/v1/webhooks/openmetadata`) verifies HMAC-SHA256 signatures, deduplicates event IDs, and enforces a 5-minute replay window on timestamps fail-closed.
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
- **In-Process C# Middlewares**: High-performance `.dll` / NuGet middlewares plugged into ASP.NET Core DI pipeline with direct AST access, zero IPC latency, and zero-copy `ReadOnlySpan<T>`.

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
- [ADR-016: Security Findings Remediation & Hardening](../adr/ADR-016-security-findings-remediation.md)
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
- **Degradation model (shared dependencies)**: readiness (`/health/ready`) reflects only pod-local conditions: draining, warm-up, GraphQL executor gate, MCP schema discovery, governance store initialization, a governance schema newer than the binary (or not verified yet), DANGER switches outside Development and a readiness probe that cannot finish within 5 s. Dependencies shared by all replicas (governance database, Redis, audit store, data sources) never fail readiness, because that would remove every replica from the load balancer at once. They are reported as degraded components (`/api/v1/governance/system/health`, gauge `autheris.health.component.healthy`, one log line per state change), and each request that needs them fails closed on its own: `503 GOVERNANCE_STORE_UNAVAILABLE` for the governance database, `503` for the audit store and data sources, `503 TOKEN_REVOCATION_UNAVAILABLE` for revocation lookups. No request is served with weaker authorization. The per-dependency matrix is in the [operations runbook](../operations-runbook.md#4ab-health-probes-and-the-degradation-model).
- **Redis High Availability & Resilience**: If Redis fails, the gateway falls back to L1 caches with database re-evaluation and to the per-node in-memory rate limiter (reduced budget). Security-relevant lookups that need cluster-wide state fail closed per request (token revocation, cluster-state operations); replicas stay ready.

---

## 12. Glossary
- **SID**: Windows Security Identifier representing a user or security group.
- **Data Owner**: The authoritative user or security group accountable for data access governance on a table.
- **Consent**: A grant or denial record authorizing access to specific columns and rows of a table.
- **Policy Epoch**: A monotonically increasing integer tracking policy revisions per table to invalidate stale caches.

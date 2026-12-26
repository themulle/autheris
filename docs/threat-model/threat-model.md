# STRIDE Threat Model: Autheris Gateway

**Classification:** Public architecture documentation
**Scope:** the Autheris gateway (core, optional modules, plugins) as built from this repository, one governance domain per deployment.

This model is organised by trust boundary. Each section names the assets behind the boundary, the threats by STRIDE category (S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege), the controls in the code, the residual risk an operator has to handle, and the architecture tests that keep the controls in place. The tests live in `tests/Autheris.Tests.Architecture`; most carry `[Trait("Category", "Security")]`, and `SecurityTraitCoverageTests` keeps that inventory complete. Section 12 lists them per boundary.

Related reference: [arc42](../architecture/arc42.md) (building blocks, query pipeline, degradation model), [channel coverage matrix](../reference/channel-coverage.md), [ADR-020](../adr/ADR-020-unified-authorization-model.md) (one grant model, one decision point), [operations runbook](../operations-runbook.md) (key provisioning, HA checklist).

---

## 1. System and Trust Boundaries

```mermaid
flowchart LR
    C[Clients: apps, BI tools, browsers] -->|TB-1 edge| E[Ingress / proxy / Envoy]
    A[AI agents via MCP] -->|TB-1 edge| E
    IDP[Identity providers, SCIM clients] -.->|TB-2 identity| G
    E -->|TB-2 identity| G[Autheris gateway]
    W[Webhook senders: dbt Cloud, Git] -->|TB-6 inbound webhooks| G
    G -->|TB-7 outbound credentials| DS[(Data sources: SQL Server, PostgreSQL, Oracle, Databricks, HTTP)]
    G -->|TB-7| UC[Databricks Unity Catalog]
    G -->|TB-7 outbound webhooks| SUB[CDC webhook targets]
    M[Modules and plugins] -->|TB-8 code trust| G
    G -->|TB-9 state and keys| ST[(Governance DB, Redis, key ring, audit anchor, secrets)]
```

Inside the gateway, TB-3 (control plane) and TB-4/TB-5 (data plane, AI agents) separate what an authenticated principal may change from what it may read.

| Boundary | Between | Main assets |
|---|---|---|
| TB-1 Edge | Network and the gateway process | Request integrity, forwarded identity headers, availability |
| TB-2 Identity | Credentials and the gateway principal | Subject, groups, roles, functional rights |
| TB-3 Control plane | Authenticated administrators and governance state | Grants, consents, row policies, virtual filters, catalog, configuration |
| TB-4 Data plane | Authenticated callers and governed data | Rows, columns, masks, row filters per channel |
| TB-5 AI agents | MCP clients and governed data | Same as TB-4, plus agent output |
| TB-6 Inbound webhooks | Unauthenticated senders and catalog, product and filter sync | Catalog and governance metadata |
| TB-7 Outbound | The gateway and external systems | Data source credentials, delegated tokens, Unity Catalog grants, webhook deliveries |
| TB-8 Code trust | Module and plugin code and the gateway process | Everything the process can reach |
| TB-9 State and keys | The gateway and its stores | Audit chain, key ring, HMAC keys, KEKs, cache and epoch state |

Autheris has no tenant dimension: one deployment is one governance domain. A request carrying `X-Tenant-ID` (or `?tenant=`, `?tenantId=`) is rejected with `400` before authorization, and removed tenancy configuration keys fail startup.

---

## 2. TB-1 Edge

| | Threat | Control |
|---|---|---|
| S | A client sends identity headers that only a trusted proxy may set (`X-Forwarded-User`, `X-Forwarded-Groups`, `X-Autheris-*`). | `EdgeHeaderStrippingMiddleware` removes the gateway's internal headers (`X-Autheris-Principal`, `-Roles`, `-Groups`, `-Decision`, `-Signature` and others) from every request, and in direct mode all ForwardAuth headers. `UntrustedProxyHeaderStrippingMiddleware` drops `X-Forwarded-*` from connections without a peer address. The exported Envoy filter removes every `x-autheris-` request header at the mesh ingress before `ext_authz`; only headers returned by the check reach the upstream. |
| S | Forwarded client IPs are forged to evade lockout and rate limits. | The client IP is resolved by `IClientIpResolver` from trusted proxies only. |
| T | Smuggled tenant selectors. | `TenantHeaderRejectionMiddleware` answers `400` and never echoes the value (the Envoy check route is exempt because it forwards the headers of the checked request). |
| D | Floods before authentication. | A pre-authentication rate limiter per client IP runs before the authentication middleware; a request with a credential is charged after authentication, to its caller or, when it is refused before a caller is known, to its client IP. Refused anonymous requests are audited as one row per route, status and minute plus a summary; webhook, SCIM and upload bodies are size-capped. |

Residual risk: TLS termination and network policies belong to the operator. Every `danger_*` switch, including `danger_allow_insecure_transport`, blocks startup outside Development and Test.

Tests: `AuthenticationPipelineOrderTests` (stripping and the pre-auth limiter run before authentication), `IngressExemptionsReaderTests`, `ApiRouteContractTests`, `ApiRouteNamespaceTests`.

---

## 3. TB-2 Identity

### 3.1 Realms and schemes

Every authenticated request belongs to one realm of `Authentication:Realms`. Realm kinds: `EntraWorkforce`, `EntraExternalId`, `AzureAdB2C`, `Customer`, `GenericOidc`, `Adfs`, `Kerberos`, `ForwardAuth`, `Basic` and `Pat`.

| | Threat | Control |
|---|---|---|
| S | A token from a foreign issuer or for another audience is accepted. | Issuer, audience, lifetime and signature are always validated (clock skew 2 minutes); an empty issuer or audience list accepts nothing. Signing keys come from HTTPS metadata outside Development or from a bounded static JWKS. `AllowedClientIds` restricts `azp`/`appid`. `AgentBlueprints` admits an Entra Agent ID agent identity without an `AllowedClientIds` entry only when `idtyp=app`, `xms_act_fct` lists `11`, `xms_par_app_azp` names a configured blueprint, issuer and `tid` are the configured tenant and an application role is present; such a token is read-only and a restricted caller unless its blueprint entry says otherwise, and it is authorized on its own subject only. A workforce and a customer realm configured together fail startup unless `Authentication:Realms:AllowMixedAudiences=true`. |
| S | A realm admits users from other directories or customers. | `Realms:<id>:Admission:{ClaimName,AllowedValues}`: the principal must carry exactly one value of the claim and it must be listed; otherwise the request is denied without echoing the value. |
| S | Spoofed proxy identity (ForwardAuth). | The connection peer (never `X-Forwarded-For`) must be a trusted proxy (`TrustedProxies`, `TrustedNetworks`); outside Development the shared secret is mandatory, at least 32 bytes, and compared in constant time. |
| S | Password guessing and user enumeration (Basic). | Outside Development only PBKDF2-HMAC-SHA256 with at least 210,000 iterations is accepted (the `hash-password` CLI emits 600,000); unknown users run a dummy verification; failed attempts lock `(user, client IP)` out, cluster-wide when Redis or an `IDistributedCache` is available, otherwise per replica. |
| S | NTLM relay or connection-bound credentials (Kerberos). | `RequireKerberosOnly` rejects non-Kerberos Negotiate identities and credentials are not persisted (`NegotiateHardening`). Inbound Kerberos is experimental. |
| S | The test authentication handler reaches a production build. | `TestAuthHandler` is compiled only with `-p:AutherisIncludeTestAuth=true`; release builds do not contain it. |
| S | A revoked token keeps working. | `TokenRevocationMiddleware` answers `401` for revoked tokens (matching raw and mapped `sub`/`oid` claim names) and `503 TOKEN_REVOCATION_UNAVAILABLE` when the revocation store cannot be read. A revocation by an administrator without `GatewayAdmin` never matches a `GatewayAdmin` token. |

Residual risk: the lockout has no global per-user limit and is per replica without a shared cache; a timing difference remains when users with different hash types are configured; the number of stored revocations is not bounded (they expire with the token lifetime).

### 3.2 Identity pipeline, roles and functional rights

| | Threat | Control |
|---|---|---|
| E | A token or proxy injects pipeline claims (groups, resolved roles, rights, subject kind). | `IdentityPipeline` strips every pipeline-only claim from the inbound principal, normalises claims once (only the pipeline calls `ClaimsNormalizer`) and stamps the subject kind (service principals are marked as such; Windows SID claims are removed for non-Windows realms). A principal without a user key claim is unauthenticated. |
| E | An identity provider or proxy sends a privileged role. | A gateway role counts only when the realm's `AllowedGatewayRoles` lists it; ForwardAuth never yields `GatewayAdmin`. Role and scope values that are neither an admitted `GatewayRole` nor a functional right from an approved mapping confer nothing, and a prefixed value (`x:Role`) grants nothing. `GenericOidc` subject-role mappings grant privileged roles only with `AllowPrivilegedSubjectRoles`. |
| E | A role grants data. | Roles govern the control plane only (ADR-020). `GatewayRole`: `GatewayAdmin` (aliases `TenantAdmin`, `PlatformAdmin`, `ClusterAdmin`), `GovernanceAdmin`, `SecurityAuditor`, `SchemaPublisher`, `Consumer`, `FilterAdmin`, `FilterSync`, `CallerAttributeApprover`, `CallerAttributeInspector`, `CatalogArtifactUploader`, `DataProductAdmin`, `DataProductSync`, `DeputySync`, `ConsentReviewer`, `MetricsScraper`, `CdcIngestionService`, `DbtAdmin`. `GatewayAdmin` implies neither `GovernanceAdmin` nor any data access; the roles from `FilterAdmin` on are implied by no other role. |
| E | Group membership is incomplete, so a deny attached to a group is missed. | When group resolution is incomplete the pipeline clears the groups and marks the principal degraded; the decision point denies degraded principals. |

### 3.3 SCIM provisioning (`/scim/v2/{realmId}/...`)

SCIM writes users and groups into the group store that the identity pipeline reads (effective groups are token groups plus SCIM groups), so it is an identity boundary of its own.

| | Threat | Control |
|---|---|---|
| S | An attacker provisions themselves into a privileged group. | `ScimAuthenticationHandler`: a per-realm bearer secret (primary and secondary for rotation, at least 32 characters) compared in constant time, plus a source IP allowlist (`Scim:AllowedIpRanges`) that is mandatory outside Development. A realm without SCIM provisioning or secrets rejects every call. |
| T | Users are matched to the wrong identity. | `RequireCorrelation` (default on); UPN correlation only with `AllowUpnCorrelation`. |
| D, E | Stale or mass-deleted groups. | A sync older than `MaxSyncAgeMinutes` (default 180) degrades the realm's principals, which denies data access; mass deprovisioning is refused with `429`; removing at least 5 members (and more than 10 percent) of a privileged group within the mass-change window, deleting it or changing its SID is refused with `409`; a POST never overwrites an existing id, ids cannot contain the realm separator and an `objectSid` is accepted only in workforce realms; a PATCH applies the supported operations, skips valid RFC 7643 attributes that are not stored (for example `name`, `title`, `phoneNumbers`, enterprise and custom extensions) and answers `400` with a `scimType` for an unknown path, an invalid value or a read-only attribute; requests are size- and rate-limited and SCIM filters are validated. |

Tests: `IdentityPipelineArchitectureTests`, `AuthenticationSchemeInventoryTests`, `RealmBoundSidArchitectureTests`, `IdentityGroupClaimWriterTests`, `GatewayRoleEnumRatchetTests`, `GatewayAdminRoleCheckArchitectureTests`, `LegacyRoleStringRatchetTests`, `LiteralPrivilegeCheckRatchetTests`, `SubjectRoleImmutabilityArchitectureTests`, `RoleGranteeRemovalRatchetTests`, `ReadOnlyTokenGetRouteTests`, `GraphQlPrincipalResolutionArchitectureTests`, `NoDebugSecuritySeamsArchitectureTests`.

---

## 4. TB-3 Control Plane

| | Threat | Control |
|---|---|---|
| E | An administrator widens their own access. | Data access comes only from grant records approved by the data owner (or the product owner). Self-approval and repeated approval are refused, decided on the resolved data owner id rather than on string equality. High-sensitivity tables (ADR-010) need two distinct approvers (ADR-008). Functional-right mappings, virtual filters and caller attributes are saved through `SelfWideningGuard`: a writer can never grant or widen access for their own identifiers or groups, and the audit row is written in the same transaction. For a virtual filter this covers every grantee that depends on it: the profiles that bind it, and the active consents (row scopes and write-rule row filters) and access profiles that name it as a row policy; a lookup that fails refuses the change. |
| R | Governance changes without a trace. | Required audit events are written through `IAuditWriter.RecordRequiredAsync`; a failed required audit fails the operation (TB-9). |
| I | Policy details leak to callers who may not see them. | `POST /api/v1/authz/explain` and `GET /api/v1/grants` return only what the caller's view allows (self, owner or delegate, auditor, administrator); hidden and unknown objects return one uniform 404, row-filter values of other subjects are never returned, and every call is audited. The generated OpenAPI documents are not filtered per caller and need `GovernanceAdmin`/`GatewayAdmin`; `$metadata` is caller-filtered. Declarative SQL listings show the SQL text only to administrators. |
| T | Cross-site requests. | Same-origin checks apply to selected cookie-session paths only and a missing `Origin` header is accepted; they are not a general protection of all mutations. Token-authenticated clients do not depend on ambient cookies. |

Tests: `ConsentAuthorityArchitectureTests`, `ConsentMaterializationGuardArchitectureTests`, `GrantWriterArchitectureTests`, `GrantKindIsolationArchitectureTests`, `SecretFourEyesArchitectureTests`, `PermissionRequestEngineArchitectureTests`, `JustificationPolicyArchitectureTests`, `GovernanceCapabilityArchitectureTests`, `CallerAttributeArchitectureTests`, `RequiredAuditArchitectureTests`, `AuditDetailsArchitectureTests`, `RejectionDetailsExposureArchitectureTests`.

---

## 5. TB-4 Data Plane

### 5.1 One decision point, one enforcement point per channel

`IAccessDecisionPoint` (`AccessDecisionPoint`) is the only component that decides data access (ADR-020): preconditions (resolved identity, groups not degraded, active object, transport allowed), then explicit deny, then the union of grants (row scopes ORed, hard row policies ANDed, column state per cell, masks), then default deny. It returns allow or deny, column levels, masks and row filters, and marks transient failures, which fail the request closed. Every channel has an enforcement point that applies the decision:

| Channel | Enforcement point |
|---|---|
| REST table reads and row writes | `GatewayExecutionService`, `GovernedDataQueryService`, `BoundedRowWriteService` |
| OData `/odata/v4` | `ODataQueryPolicyEnforcer` |
| GraphQL (fields, selection tree, cost) | `GraphQlDataSecurityMiddleware`, `CostAndQuotaMiddleware` |
| GraphQL Fusion subgraphs | `SubgraphResultAuthorizer` (transport `Federation`; no role changes what a result reveals) |
| WebSQL, Trino protocol `/v1/statement`, SQL endpoints | `GovernedSqlRewriter` (read and write grants), `WebSqlStatementManager` |
| Cross-source reads | `FederatedDuckDbExecutionService` |
| Procedures | `GovernedProcedureExecutionService` |
| Analytics and semantic metrics | `GovernedAggregationService`, `SemanticMetricQueryService` |
| OLAP | `OlapStagingService` with `DefaultCrossDomainAccessResolver` |
| Async jobs | `AsyncQueryJobManager` (at submit) and the job worker (at run) |
| Arrow export, stream and bulk | `ArrowExportEndpoints`, `TableStreamEndpoints` (refused when no decision point is registered) |
| Change detection | `GovernedChangeDetectionService` |
| GraphQL subscriptions and CDC webhooks | `StreamRlsPolicyEnforcer` (per event and subscriber) |
| MCP | `AiDataGuardrailService`, `McpToolExecutionHandler` (TB-5) |
| Envoy ext_authz | `EnvoyExtAuthzService` |
| Iceberg REST catalog (Lakehouse module) | `IcebergRestCatalogFederationService` |
| Discovery and catalog search | `DiscoveryService`, `CatalogVisibilityService` |

The capabilities and remaining differences per channel are in the [channel coverage matrix](../reference/channel-coverage.md).

### 5.2 Threats

| | Threat | Control |
|---|---|---|
| E | A channel reads data without a decision, or decides on its own. | The enforcement points above depend on `IAccessDecisionPoint`; only the decision point constructs `TableAccessPolicy`; every row-returning path is covered. A grant is never derived from a role, a tag or a catalog classification. |
| T | SQL injection through client SQL, filters or arguments. | Client SQL is parsed into a typed AST by the in-house engine; row filters, virtual filters and masks are AST nodes; every value is a bind parameter, only validated structural integers and keywords are emitted inline, and the emitted text is checked for stray quotes and comments. Identifiers are validated against the catalog. For SQL Server targets, tokens that T-SQL lexes differently (brackets, and comment or bracket sequences inside strings and quoted identifiers) are rejected before compilation. The paths outside the AST engine (selection tree, procedures, bounded writes, OLAP; arc42 §6.3) build parameterised statements from catalog identifiers. |
| T | Unfiltered or unbounded writes. | DML runs only on the data source's write connection and needs a write grant; the checked DML executor enforces the row-count check, the unfiltered-DML guard and the write protection of policy and masked columns. Procedures with dynamic SQL need an explicit annotation and DBA review; `validation: declared` endpoints (contract-first) are not inspected by the gateway and rely on that review. |
| I | Masking fails open. | A regex mask that does not match or does not change the value falls back to full redaction. Use anchored patterns: a partial match leaves the unmatched remainder in clear text. HMAC pseudonymisation uses the masking key (TB-9). |
| I | Errors reveal schema, SQL or existence. | Endpoint responses carry fixed messages and stable codes; missing and denied objects answer alike outside Development; driver exception text stays in the server log. |
| I | Procedure results escape the row scope. | A consent row filter on a procedure's result table is enforced after the call by a key lookup on the governed read connection; the key must be a primary key or a unique, unfiltered index, verified in the database catalog. Values aggregated over several rows of one key cannot be verified. |
| I | Raw lakehouse metadata reveals restricted data. | The Iceberg REST catalog releases raw table metadata only when the caller's effective access to the whole table is clear (no row filter and no masked, denied or unconsented column); credential vending is not offered. |
| D | Expensive queries exhaust a replica. | Per-scope limits (`MaxResultRows`, `MaxConcurrentQueries`, `MaxQueryDurationSeconds`) on every channel, a cost token bucket for client-supplied SQL, GraphQL depth and cost analysis (unpaginated lists counted with a multiplier) with an optional persisted-operations allowlist, statement and session caps for the Trino and WebSQL protocols, async job caps, OLAP concurrency and memory caps. Concurrency counters are per replica, so the cluster-wide limit is the configured value times the replica count. |
| E | HitL step-up is skipped. | `HitLStepUpEnforcer` requires a single-use approval ticket for step-up tables on every channel, whatever the token scope; tickets stay single use across replicas, and approvals are refused while the cluster state is unreachable. |

Tests: `AuthorizationArchitectureTests` (`Every_Transport_Entry_Depends_On_IAccessDecisionPoint`, `Only_Pdp_Constructs_TableAccessPolicy`, `Subgraph_result_path_is_decided_by_the_decision_point_without_role_exemption`), `ProtectionGateCoverageArchitectureTests`, `TransportGateArchitectureTests`, `TransportGateCoverageTests`, `DecisionTraceCoverageArchitectureTests`, `RowPolicyArchitectureTests`, `RequiredFilterArchitectureTests`, `TagsCarryNoPermissionArchitectureTests`, `ColumnSensitivityDropArchitectureTests`, `DiscoveryArchitectureTests`, `CatalogVisibilityServiceArchitectureTests`, `WholeCatalogReadArchitectureTests`, `OlapEntryPointArchitectureTests`, `ProcedureArchitectureTests`, `ProductArchitectureTests`, `ProductDefinerArchitectureTests`, `CdcRoutesReachNoSourceReaderTests`, `CompilerSeamArchitectureTests`, `CutoverArchitectureTests`, `DmlWriteDecisionArchitectureTests`, `DialectParityGateTests`, `DialectSqlGoldenArchitectureTests`, `NoRawExceptionMessageInEndpointResponsesTests`, `NoNewBareErrorBodiesTests`, `ChannelCoverageDocTests`.

---

## 6. TB-5 AI Agents (MCP)

MCP clients reach governed data through `/mcp` (tools such as `search_catalog`, `describe_dataset`, `query_dataset` and `query_sql`, plus resources and prompts). An agent acts for a user or a service principal; it has no access of its own.

| | Threat | Control |
|---|---|---|
| S | Anonymous agents. | `/mcp` requires gateway authentication (with the MCP OAuth scheme and RFC 9728 protected-resource metadata when enabled); anonymous access exists only with `danger_bypass_mcp_auth`, which blocks startup outside Development and Test. |
| E | An agent reads more than its user. | Every tool call is decided by the decision point through `AiDataGuardrailService` and the governed services (TB-4); `Mcp:MaxResultRows` (default 100) and a token budget per call cap results. |
| T | Prompt injection through tool arguments or returned data. | `SemanticPromptGuardrail` inspects arguments and prompts before execution and flags results. For agent tokens, `AgentOutputGuardMiddleware` sanitises injection markers and scrubs PII on every data-bearing route; responses it cannot inspect are refused (`406`/`413`), Arrow export is refused for agent tokens, and streams are withheld. |
| I | Errors reveal internals to the model. | MCP errors carry fixed text and codes. |
| E | An agent completes a step-up on its own. | Step-up tickets need a human approval (`X-Autheris-HitL-Ticket`); `call_procedure` and `CALL` inside `query_sql` cannot complete a challenge. |

Residual risk: the guardrails reduce, but cannot exclude, instructions hidden in governed data that a model follows; what the agent can see is bounded by the user's grants, not by the guardrail.

Tests: `AgentOutputGuardCoverageTests`, `McpErrorDetailArchitectureTests`, `AuthorizationArchitectureTests` (MCP guardrail entry).

---

## 7. TB-6 Inbound Webhooks

Three routes accept unauthenticated senders; their authenticity rests on a shared secret. Module endpoints can never be anonymous, so the module webhooks are served by core routes.

| Route | Verification |
|---|---|
| `POST /api/v1/webhooks/dbt-cloud` | HMAC (`X-Dbt-Signature` or `X-Hub-Signature-256`); timestamp within 5 minutes and event-id deduplication (rejected without the store); 2 MB cap. |
| `POST /api/v1/products/sync/webhook` | HMAC over `timestamp.body`, timestamp within 5 minutes, replay cache keyed on the digest of the signed `timestamp.body` (the unsigned delivery id is never the key), 256 KiB cap, throttled audit of rejections. |
| `POST /api/v1/governance/virtual-filters/sync/webhook` | `X-Hub-Signature-256` HMAC and a required delivery id; deduplication after verification (`503` without the store); 2 MB cap. |

Threats: S (forged events), T (replayed or altered events), D (large or repeated bodies). Signature checks can be switched off only for the dbt Cloud webhook with `danger_bypass_dbt_cloud_webhook_signature`, which blocks startup outside Development and act only in the Development host environment; product sync and the virtual-filter route have no bypass. Webhooks only trigger metadata synchronisation; they never grant data access.

Residual risk: rotate the shared secrets together with the sender.

Tests: `ModuleBoundaryArchitectureTests` (`Dbt_webhook_handler_referenced_only_by_core_webhook_endpoint`, `Signature_verifier_uses_fixed_time_compare`).

---

## 8. TB-7 Outbound

### 8.1 Data source credentials (trusted subsystem)

The gateway connects to data sources with its own service credentials (ADR-001) and enforces the caller's decision in the statement. Connection secrets are references (`kv://`, `vault://`, `file:`, `datasource:`, Key Vault URLs) resolved by `SecretReferenceResolver`, which fails closed outside Development and never logs values; stored HTTP data source secrets are AES-256-GCM ciphertext under a KEK (`datasource-secret-kek`). Read, write and procedure (EXECUTE) logins are separate connection strings; see [least-privilege source roles](../operations/source-least-privilege-roles.md). Only data sources on `DataSources:Allowlist` are reachable; unknown or empty sources are denied.

Threats: I and E when the gateway login is broader than needed (a compromised gateway reads everything its logins reach), T through DML on a read login. Residual risk: the gateway process holds every source credential; least-privilege source roles and network isolation limit the impact.

### 8.2 Databricks on-behalf-of

With OBO the gateway exchanges the caller's Entra token for a Databricks token (`DatabricksOboTokenProvider`, `jwt-bearer` grant, Azure Databricks scope), so Databricks authorises the user as well. A missing, empty or expired assertion or an unresolvable secret fails the request; there is no fallback to the service principal. The token cache is keyed by a hash of the assertion, so tokens are never shared between callers. Autheris decisions still apply on top.

### 8.3 Unity Catalog provisioning

The provisioning reconciler mirrors active consents into Unity Catalog grants, which makes Databricks a second enforcement plane for direct Databricks access.

| | Threat | Control |
|---|---|---|
| E | The provisioning principal grants more than intended. | It changes only `SELECT` on tables and `USE_SCHEMA` on schemas inside a configured, non-empty schema allowlist of one catalog; catalogs are read only. It uses a dedicated OAuth M2M principal whose secret reference differs from every query principal and that holds `MANAGE` on the allowed schemas only. |
| E | A grant is provisioned where Autheris would restrict access. | Eligibility fails closed: a consent with a deny, a row filter or a classified column is not provisioned, because Unity Catalog cannot express the restriction. |
| T | Drift or foreign grants. | Drift is reported or, with `DriftMode=Revert` in `Enforce` mode and verified preconditions (no overlapping schemas, no PAT or OBO sources), reverted table by table. Revokes run before grants; a ledger row is written before each grant. |
| R | Unrecorded changes. | Every grant, failure and drift is audited (`GrantProvisioned`, `GrantProvisioningFailed`, `GrantProvisioningDrift`); `DryRun` plans and audits without changing anything; `Off` still revokes what was applied earlier. |
| I, T | The permissions client is redirected or flooded. | Fixed API paths, no redirects, bounded responses, strict securable names; one replica runs the reconciler under a cluster lease. |

### 8.4 Outbound HTTP and SSRF

HTTP data sources, plugins, catalog integrations and webhook deliveries go through `SsrfProtectionHandler` and a pinned connect callback: metadata, loopback, link-local, CGNAT and multicast addresses are always blocked, every resolved address is checked, DNS failures reject, redirects are not followed automatically (at most 3 re-validated same-origin hops where redirects are allowed), and HTTPS is required outside Development. Internal hosts are reachable only for trusted integrations (`Egress:TrustedInternalHosts`, `Egress:TrustedInternalNetworks`; never for the Lakehouse module). The system proxy is not used unless `Egress:AllowSystemProxy=true`, in which case the proxy itself must enforce the egress policy.

### 8.5 Outbound CDC webhooks

| | Threat | Control |
|---|---|---|
| I | Events leak to a subscriber that may not see them. | Each event is authorised as the subscription creator's frozen principal against the current policy (`StreamRlsPolicyEnforcer`); only the masked result is enqueued and denied events are dropped. The snapshot expires after `CreatorSnapshotMaxAgeDays`. |
| S, T | Receivers cannot tell genuine deliveries. | Deliveries are signed (`X-Autheris-Signature-256` over `timestamp.body`, with `X-Autheris-Timestamp`); custom headers cannot override signature, forwarding or hop-by-hop headers; with `Webhooks:RequireSecret` unsigned deliveries are dropped. |
| I | The target URL points inside the network. | The URL is validated at registration and every delivery attempt re-validates the resolved address. |
| E | Anyone registers a subscription. | Registration needs `GovernanceAdmin` or `GatewayAdmin` and HitL step-up; secrets are 32 to 512 characters outside Development and stored encrypted under `cdc-webhook-kek`. |

Tests: `DataSourceAllowlistArchitectureTests`, `DataSourceMappingResolverArchitectureTests`, `ArchitectureNoSourceMetadataReadsTests`, `WebhookEgressArchitectureTests`, `NoExceptionTextInFederatedLogsTests`.

---

## 9. TB-8 Modules and Plugins

Module and plugin code runs inside the gateway process with its privileges, so the load decision is the boundary.

| | Threat | Control |
|---|---|---|
| T, E | A tampered or foreign module is loaded. | `ModuleLoader` loads only the modules named in `Gateway:Modules:Enabled`, verifies the manifest signature (ECDSA P-256 release keyring embedded in the host, revoked key ids honoured), the exact host version (modules are released in lockstep with the host, ADR-021) and the SHA-256 hash of every file, and loads the verified bytes. Unsigned modules are allowed only in Development; module directories are checked for ownership and writability and must not overlap plugin directories. |
| E | A module reaches data or governance state directly. | Modules reference only `Autheris.Modules.Abstractions`, `Autheris.Domain` and `Autheris.Application`, open no data source connections, get no governance connection from the host context, have no GraphQL extension point and cannot register anonymous endpoints. |
| T, E | A tampered plugin is loaded. | Outside Development every plugin file must be listed by SHA-256 in `Plugins:TrustedPluginHashes`; a `manifest.json` next to the files is never a trust anchor. The verified bytes are loaded into a collectible `PluginAssemblyLoadContext`; plugin calls run behind a bulkhead and reach HTTP only through the SSRF-protected client factory. |

Residual risk: a signed module or a trusted plugin is trusted code. Protect the module and plugin directories and the configuration that lists trusted hashes like the gateway binary.

Tests: `ModuleBoundaryArchitectureTests`, `ModuleBoundaryTests`, `ModuleParityTests`, `ModuleVolumeReadOnlyTests`, `PackageBoundaryArchitectureTests`, `StreamingProducersModuleIsolationTests`.

---

## 10. TB-9 State and Key Custody

### 10.1 Keys

| Key | Purpose | Custody |
|---|---|---|
| Audit HMAC key (`GovernanceDb:AuditHmacKeyVaultRef`, `AuditHmacKeyId`, `AuditHmacNextKeyVaultRef`, `AuditHmacNextKeyId`, `AuditHmacRetiredKeyVaultRefs`) | Hash chain of the audit log; derived keys for the chain anchor and WebSQL page tokens | Secret reference in the process environment, at least 32 bytes outside Development. Entries record their key id and verify with the key that id names (an unknown id fails), so the key rotates in two phases without breaking older entries; a retired key verifies only its own range of the chain (keys never return along the chain) |
| Anchor signer (`Audit:ChainAnchorSignerKeyVaultRef`, `Audit:ChainAnchorVerifyKeyVaultRef`) | Asymmetric signature of the chain anchor (`AsymmetricAuditAnchorSigner`) | Separate trust domain only with a versioned Azure Key Vault / Managed HSM key identifier (remote sign, the private key never enters the process) or a custom `IAuditAnchorSigner`; any other reference is a PEM loaded into the process next to the HMAC key. A signer never replaces a persistent anchor store |
| Grant-record signer (`Governance:GrantRecords:SigningKeyVaultRef`) | ES256 signatures of the grant ledger, verified by key id | Same choice as the anchor signer: a versioned Key Vault EC P-256 key signs remotely, any other reference is a PEM in process |
| Masking HMAC key (`HmacSecretKeyVaultRef`) | HMAC pseudonymisation | At least 32 bytes outside Development |
| Data Protection key ring | Discovery and product cursors, TOTP secrets, notification webhook URLs, Basic-auth session cookies | Shared directory (`Gateway:DataProtection:KeyDirectory`) required with more than one replica; key files encrypted with an RSA certificate outside Development; checked at startup |
| `cdc-webhook-kek`, `datasource-secret-kek` (+ `datasource-secret-kek-secondary` / `datasource-secret-kek-previous` during a rotation) | Encryption of webhook secrets and stored data source secrets (AES-256-GCM, bound to the subscription or reference; data source rows carry their key id, the secondary and previous keys are read-only and the maintenance job moves rows under the previous key to the primary key, runbook 10.1) | Secret provider, at least 32 bytes, the same keys on all replicas |
| Shared secrets (ForwardAuth, SCIM, inbound webhooks) | Authenticity of proxies, provisioning clients and senders | Secret references, minimum lengths enforced at startup |

The secret provider resolves references from configuration, environment variables and files under `/run/secrets`; an `https://<vault>.vault.azure.net/secrets/<name>` reference is mapped to the name `<name>` and is not fetched from Azure. Until the anchor and grant-record signers are configured with Key Vault keys, every key above shares the custody of the process environment: an attacker who controls it holds the HMAC key and the anchor key together and can forge both the chain and its anchor (E-11 then rests on the operator keeping the anchor key out of that environment).

Cursor and page tokens are MAC-protected and bound to the caller and request they were issued for. Key provisioning and rotation are described in the [operations runbook](../operations-runbook.md) (sections 4.ab1, 4.ai and 10).

### 10.2 Audit trail

| | Threat | Control |
|---|---|---|
| T, R | Audit rows are altered or deleted. | Keyed HMAC-SHA256 hash chain; append-only triggers on both governance engines (UPDATE and TRUNCATE rejected, DELETE only inside the purge routine below a signed checkpoint); the runtime role holds INSERT/SELECT and EXECUTE on the purge routine only, and the schema is applied with a separate migration role (`GovernanceDb:MigrationConnectionString`). |
| T | The chain tail is truncated. | A signed anchor of the tail lives outside the database on persistent storage, optionally mirrored and in a WORM directory (the newest valid copy wins); the chain is verified periodically and on demand. |
| R | Events are lost. | Required events are written synchronously in group commits and fail their operation when they cannot be written; query events of requests are among them. Query events recorded by background work use an in-memory channel unless `Audit:SynchronousQueryAudit=true`, so a hard crash can lose up to `Audit:QueryAuditChannelCapacity` of those. Login events are not audited. |

### 10.3 Cluster state and node-local state

Policy epochs, token revocations, step-up tickets and MCP sessions are cluster-wide through Redis; the governance database epoch is the source of truth and every replica reconciles it periodically (ADR-002). When a shared dependency fails, replicas stay ready and each request that needs it fails closed with a typed `503`; no request is served with weaker authorization (arc42 §11). Some state is per replica: Trino and WebSQL statement sessions, async job queues and (without shared scratch) job results, concurrency counters and, without a shared cache, the login lockout (ADR-006). Async result files of all users share the scratch volume and are separated by the job owner check. More than one replica requires Redis and the shared key ring; startup and the Helm chart refuse such a deployment without them when the replica count is declared.

Residual risk: a multi-replica deployment that does not declare its replica count (`Gateway:HighAvailability:Replicas`) runs with per-replica security state.

Tests: `RequiredAuditArchitectureTests`, `NoRuntimeGovernanceDdlArchitectureTests`, `NoSqliteArchitectureTests`, `ShippedGovernanceProviderTests`, `GovernanceMigrationFreezeTests`, `GovernanceWriteInvalidationArchitectureTests`, `CatalogMutatingWritersBumpChangeVersionTests`, `BoundedCacheCallSiteArchitectureTests`, `MutableStaticStateRatchetTests`.

---

## 11. Configuration Hardening

Insecure behaviour is opt-in through `danger_*` switches, and every one of them blocks startup outside Development and Test. The secure defaults are pinned by `SecureDefaultsSnapshotTests`; removed configuration keys fail startup and name their replacement; shipped configuration and Helm values are checked by `ShippedConfigurationKeysTests`, `ConfigReferenceTests`, `HelmValuesTests` and `DeployHygieneTests`.

---

## 12. Security Architecture Tests per Boundary

| Boundary | Test classes in `tests/Autheris.Tests.Architecture` |
|---|---|
| TB-1 Edge | `AuthenticationPipelineOrderTests`, `IngressExemptionsReaderTests`, `ApiRouteContractTests`, `ApiRouteNamespaceTests`, `EndpointMetadataPreservationTests` |
| TB-2 Identity | `IdentityPipelineArchitectureTests`, `AuthenticationSchemeInventoryTests`, `RealmBoundSidArchitectureTests`, `IdentityGroupClaimWriterTests`, `GatewayRoleEnumRatchetTests`, `GatewayAdminRoleCheckArchitectureTests`, `LegacyRoleStringRatchetTests`, `LiteralPrivilegeCheckRatchetTests`, `SubjectRoleImmutabilityArchitectureTests`, `RoleGranteeRemovalRatchetTests`, `ReadOnlyTokenGetRouteTests`, `GraphQlPrincipalResolutionArchitectureTests`, `SidAndTenantComparisonArchitectureTests`, `NoDebugSecuritySeamsArchitectureTests` |
| TB-3 Control plane | `ConsentAuthorityArchitectureTests`, `ConsentMaterializationGuardArchitectureTests`, `GrantWriterArchitectureTests`, `GrantKindIsolationArchitectureTests`, `SecretFourEyesArchitectureTests`, `PermissionRequestEngineArchitectureTests`, `JustificationPolicyArchitectureTests`, `GovernanceCapabilityArchitectureTests`, `CallerAttributeArchitectureTests`, `ColumnClassificationWritePathTests`, `ProtectionStoreAccessArchitectureTests` |
| TB-4 Data plane | `AuthorizationArchitectureTests`, `ProtectionGateCoverageArchitectureTests`, `TransportGateArchitectureTests`, `TransportGateCoverageTests`, `DecisionTraceCoverageArchitectureTests`, `RowPolicyArchitectureTests`, `RequiredFilterArchitectureTests`, `RestrictedScopeResolveAccessArchitectureTests`, `TagsCarryNoPermissionArchitectureTests`, `ColumnSensitivityDropArchitectureTests`, `DiscoveryArchitectureTests`, `CatalogVisibilityServiceArchitectureTests`, `WholeCatalogReadArchitectureTests`, `GetAllTablesCallerRatchetTests`, `OlapEntryPointArchitectureTests`, `ProcedureArchitectureTests`, `ProductArchitectureTests`, `ProductDefinerArchitectureTests`, `CdcRoutesReachNoSourceReaderTests`, `CompilerSeamArchitectureTests`, `CutoverArchitectureTests`, `DmlWriteDecisionArchitectureTests`, `DialectParityGateTests`, `DialectSqlGoldenArchitectureTests`, `NoRawExceptionMessageInEndpointResponsesTests`, `NoNewBareErrorBodiesTests`, `NoNewBareStatusResultsTests`, `NoRawJsonErrorWritersTests`, `RejectionDetailsExposureArchitectureTests`, `ChannelCoverageDocTests` |
| TB-5 AI agents | `AgentOutputGuardCoverageTests`, `McpErrorDetailArchitectureTests` |
| TB-6 Inbound webhooks | `ModuleBoundaryArchitectureTests` (webhook handlers, fixed-time signature compare) |
| TB-7 Outbound | `DataSourceAllowlistArchitectureTests`, `DataSourceMappingResolverArchitectureTests`, `ArchitectureNoSourceMetadataReadsTests`, `WebhookEgressArchitectureTests`, `NoExceptionTextInFederatedLogsTests` |
| TB-8 Code trust | `ModuleBoundaryArchitectureTests`, `ModuleBoundaryTests`, `ModuleParityTests`, `ModuleVolumeReadOnlyTests`, `PackageBoundaryArchitectureTests`, `StreamingProducersModuleIsolationTests` |
| TB-9 State and keys | `RequiredAuditArchitectureTests`, `AuditDetailsArchitectureTests`, `NoRuntimeGovernanceDdlArchitectureTests`, `NoSqliteArchitectureTests`, `ShippedGovernanceProviderTests`, `GovernanceMigrationFreezeTests`, `GovernanceWriteInvalidationArchitectureTests`, `CatalogMutatingWritersBumpChangeVersionTests`, `BoundedCacheCallSiteArchitectureTests`, `MutableStaticStateRatchetTests` |
| Configuration | `SecureDefaultsSnapshotTests`, `OptionsAuditTests`, `ShippedConfigurationKeysTests`, `ConfigReferenceTests`, `HelmValuesTests`, `DeployHygieneTests` |
| Documentation | `DocsAdvisoryMarkerTests` (no advisory details in public docs) |

A change that adds a channel, an ingress route, an outbound integration or a key updates this model and the matching tests in the same pull request.

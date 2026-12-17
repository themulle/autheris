# ADR-006: Stateless Kerberos-Only Windows Authentication in an HA Cluster

## Status
Accepted

## Context
The gateway runs in a highly available cluster behind a load balancer. Windows authentication (`Negotiate`) supports Kerberos and NTLM by default. NTLM is connection-bound and requires sticky sessions at the load balancer. When nodes reboot or fail, NTLM connections break and cannot be taken over by neighbouring nodes.

## Decision
1. **Kerberos-only operation:** `RequireKerberosOnly = true` is the default. Negotiate identities whose authentication type is not Kerberos are rejected in `OnAuthenticated`, and `PersistNtlmCredentials` / `PersistKerberosCredentials` are disabled (`NegotiateHardening`).
2. **Shared SPN:** all gateway instances share the same service principal name and the same service account or keytab.
3. **Stateless execution:** authentication happens per Kerberos ticket. Resolved group SIDs are cached (`GroupCacheTtlMinutes`, default 5).
4. **Pre-auth IP rate limiter:** a limiter in front of the Negotiate middleware protects the domain controller from ticket flooding.

Inbound Kerberos/Negotiate is experimental and not tested end to end.

## Consequences
### Positive
- A fully stateless cluster without sticky sessions.
- Seamless load balancing and rolling updates.

### Negative
- A strict Kerberos setup (SPN registration, DNS, time synchronization) is required in Active Directory.

> **Addendum 2026-12-16 (#1853):** in the stateless HA cluster, readiness reflects only pod-local conditions. An outage of a dependency shared by all replicas (governance database, Redis, audit store, data sources) never makes the replicas unready; it is reported as a degraded health component and the affected requests fail closed with a typed 503. See arc42 §11 and the operations runbook (degradation model).

> **Addendum 2026-12-17 (#1863):** "stateless" applies to authentication: every request is authenticated from its own Kerberos ticket or token, and no authentication state is bound to a node. The gateway as a whole is not stateless. Some request state is owned by the replica that created it: Trino and WebSQL statement sessions (polled through `nextUri`) live in process memory, async job queues run per replica and job results are written to the node's scratch directory unless a shared scratch volume is configured (another replica answers `503 ASYNC_JOB_RESULT_NODE_LOCAL`), and concurrency counters such as `MaxConcurrentQueries` count per replica. A poll that reaches another replica gets no data of the session, so this state never widens access, but clients without affinity have to re-run the statement. The Helm chart therefore keeps session affinity enabled for multi-replica releases (cookie and ClientIP) and recommends a ReadWriteMany scratch claim; the shared Data Protection key ring and Redis are required for more than one replica. See ADR-017 for the cluster-wide state.

> **Addendum 2026-12-17 (#1854):** the number of replicas is no longer only what the operator declares. Every replica keeps a heartbeat row in the governance database; several live replicas without shared cluster state (Redis) are a topology conflict that aborts the start or fails every request closed with `503 CLUSTER_TOPOLOGY_CONFLICT` outside Development, after a rollout grace that covers a rolling update. Concurrency limits stay per replica and are documented as such. See the operations runbook, section 12.

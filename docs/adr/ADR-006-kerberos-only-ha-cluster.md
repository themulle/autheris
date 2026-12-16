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

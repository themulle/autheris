# ADR-001: Virtualised Permissions via Trusted Subsystem Instead of Individual Database Logins

## Status
Accepted

## Context
The gateway is the central access point to enterprise databases (PostgreSQL, SQL Server, Oracle, Databricks). Many users reach it through single sign-on. Managing individual database logins and RBAC roles in every source database does not scale organizationally or technically (connection pool exhaustion, administration cost, lack of flexibility).

## Decision
We use the **trusted subsystem pattern**:
1. The gateway connects to the source databases through a dedicated technical service account with strict least privilege (read-only `SELECT` on cataloged tables).
2. All authorization checks (data owner consent, column masking, row filters) are evaluated virtually in the gateway and the governance database, **before** a query reaches the source.
3. To keep attribution, the end-user context is passed to the source per session (SQL Server `SESSION_CONTEXT`, PostgreSQL `set_config`).

## Consequences
### Positive
- Connection pooling stays fully effective.
- Central, fine-grained governance (data owner consents) without changes in the source systems.
- No password or login management for business users at database level.

### Negative / Risks
- A larger blast radius if the service account is compromised. Mitigation: isolation, read-only rights, tamper-evident audit logging and the threat model.

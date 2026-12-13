# ADR-011: Modern Identity Abstraction (Entra ID/OIDC) and M2M Service Principals

## Status
Accepted

## Context
Traditional on-premises architectures rely on Windows Active Directory and Kerberos. Modern cloud and hybrid landscapes move to OpenID Connect (OIDC) and Microsoft Entra ID. Automated batch pipelines, ETL jobs and third-party systems also need impersonal machine-to-machine (M2M) access that is not bound to interactive user SIDs.

## Decision
1. **Identity source abstraction:** the gateway core is decoupled from Active Directory through an identity pipeline (`IIdentityPipeline`) and supports Kerberos and Entra ID / OIDC side by side.
2. **Standardized claims transformation (`EnterpriseClaimsTransformation`):** unifies claims (`oid`, `sub`, `appid`, `client_id`, `onprem_sid`) into typed `Sid` identifiers.
3. **M2M service principals:** a dedicated identifier prefix for OAuth2 client credentials and mutual TLS (mTLS), and a separate consent model for service accounts with technical justification, expiry date and data owner approval.
4. **Multi-tenancy:** two-level isolation through SQL predicates (`tenant_id = @tenant`) and native PostgreSQL row-level security (`app.tenant_id`).

## Consequences
### Positive
- A hybrid architecture that needs no refactoring for a cloud migration.
- Clean separation of interactive users and automated batch jobs.
- Full auditability of M2M data queries.

### Negative / Risks
- More complexity in validating and managing different token types. Mitigation: dynamic scheme selection and unified claims normalization.

> **Addendum 2026-12-13 (#1851):** the multi-tenancy isolation of decision 4 is removed; one deployment is one governance domain and the governance tables have no tenant column.

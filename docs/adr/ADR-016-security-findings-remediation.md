# ADR-016: Remediation of External Security Code Review Findings (Tenant Isolation, Invariants, Secret and ABAC Hardening)

## Status
Accepted and implemented

## Context
An external security code review identified five specific weaknesses:
1. **Finding 1 (critical): cross-tenant bypass via the `X-Tenant-ID` header.** The tenant claim was compared with the header tenant only when both were set, and the basic-auth and forward-auth handlers did not set tenant claims. An authenticated attacker could access other tenants through the header.
2. **Finding 2 (high): inconsistent security gates around `EnableTestAuthHandler` and anonymous access.** The options were handled differently in validation, DI registration and scheme selection, so outside Development the validation could be bypassed, leading to a runtime denial of service or privilege escalation.
3. **Finding 3 (medium): expression evaluation in dynamic policy matchers.** Evaluating policy sub-rules dynamically carries a remote code execution risk if rules come from untrusted sources. The policy engine concerned was removed later (see ADR-020), which retires this finding.
4. **Finding 4 (medium): broad alias derivation in `DefaultEnvironmentSecretProvider`.** Substring matching produced wildcard candidates, so generic environment variables could be bound unintentionally to sensitive HMAC or ITSM purposes.
5. **Finding 5 (medium): deterministic HMAC pseudonymization of low-entropy fields.** Deterministic hashing without a per-row salt allows statistical correlation and brute force over small value ranges (for example SSNs, phone numbers).

## Decision
### 1. Authoritative tenant claims and anti-spoofing guard (Finding 1)
- The basic-auth and forward-auth handlers always emit the tenant claims `tenant_id`, `tenant` and `tid` (forward-auth from a verified proxy header or a configured default).
- For authenticated requests the tenant claim is **strictly authoritative**. A client-supplied `X-Tenant-ID` that differs from the claim is rejected with `403 Forbidden` (`CROSS_TENANT_ACCESS_FORBIDDEN`).
- A user without a tenant claim cannot select a tenant through the header unless the user has administrative gateway rights.

### 2. One invariant for test and anonymous auth (Finding 2)
- `EnableTestAuthHandler` and `danger_allow_anonymous_access` are **restricted strictly to the Development environment**.
- Options validation throws outside Development, and registration and scheme selection use one shared condition. In production the test auth handler is neither registered nor selected.

### 3. Bounded candidate derivation and audit logging (Finding 4)
- `DefaultEnvironmentSecretProvider` derives candidates only for explicit prefixes or exact standard names, not by substring checks.
- Secret resolution is logged at `Debug` level for audit purposes (key name only, never the secret value).

### 4. Risk compensation for deterministic masking (Finding 5)
- Deterministic HMAC hashing (`IColumnMaskingProvider`) is required to preserve joins and grouping over pseudonymized attributes in federation scenarios.
- Compensating controls: secure key vault secrets outside Development, per-column and per-type key derivation (`hmacKeyId`), and regular rotation of the master keys.

## Consequences
### Positive
- The cross-tenant bypass is eliminated: tenant identities are anchored in identity provider claims.
- No discrepancies remain between options validation and scheme registration.
- Better transparency in the audit trail through structured secret resolution logs.

> **Addendum 2026-12-13 (#1851):** tenants are removed; tenant claims are no longer emitted or evaluated, and any `X-Tenant-ID` header is rejected before authentication with 400 `TENANT_HEADER_NOT_SUPPORTED`.

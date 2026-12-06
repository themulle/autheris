# ADR-005: Tamper-Evident Audit Logging with Keyed HMAC-SHA256 Hash Chain

## Status
Accepted (extended to keyed HMAC-SHA256)

## Context
Compliance requirements (GoBD, SOX, GDPR) demand tamper-evident proof of all authorization decisions, revocations and accesses to sensitive data. Plain text files or unprotected relational tables can be modified or deleted afterwards. An unkeyed hash such as plain SHA-256 could be recomputed completely by an attacker with direct write access to the database.

## Decision
We store audit events in the governance database as a **cryptographic HMAC-SHA256 hash chain**:
1. The table `AUDIT_LOG_ENTRIES` stores events immutably. Each entry contains the hash of the previous entry (`prev_hash`) and its own hash, computed as a keyed HMAC-SHA256 over the canonical entry payload (`AuditChainEngine`).
2. The HMAC key is resolved through the secret provider (a secret reference, see `GovernancePersistenceOptions.AuditHmacKeyVaultRef`), never stored in the database.
3. Integrity verification validates the chain using the timing-safe `CryptographicOperations.FixedTimeEquals`.
4. The tail of the chain is anchored outside the governance database in a signed anchor file, so truncation or replacement of the chain is detectable (`Gateway:Audit:ChainAnchorPath`).
5. After a restart the repository continues the chain from the last stored `entry_hash`.

## Consequences
### Positive
- Even with unauthorized direct write access to the governance database, an attacker without the HMAC key cannot forge the chain.
- Timing-safe validation prevents side-channel attacks during integrity checks.

### Negative
- Sequential dependency in the hash computation (coordinated by transaction locks in the write path).
- Key management is required (rotation and secure storage of the audit HMAC key).

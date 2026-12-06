# ADR-012: Explicit Insecure Modes for Developer Onboarding and Third-Party Systems

## Status
Accepted

## Context
Strict zero-trust and defense-in-depth requirements (mTLS, HMAC signatures, strict Kerberos, rate limiting, query depth limits) make quick proofs of concept, integration tests and onboarding of incomplete third-party systems or local webhook tunnels difficult. Developers tend to comment out security checks in code when configuration offers no controlled relaxation.

## Decision
We introduce an explicit, semantically prefixed configuration scheme:
1. **Risk-based prefixes:**
   - `warn_`: relaxes thresholds and network protection (for example `warn_allow_all_cors_origins`, `warn_disable_rate_limiting`, `warn_bypass_query_cost_limits`).
   - `danger_`: disables core security guarantees (for example `danger_allow_anonymous_queries`, `danger_bypass_authorization`, `danger_bypass_webhook_signature_validation`, `danger_allow_untrusted_certificates`).
2. **Safeguards and invariants:**
   - All insecure options default to `false` (fail-closed).
   - With a `danger_` flag enabled, the gateway emits prominent `CRITICAL SECURITY ALERT` log entries at startup and at runtime.
   - CI/CD pipelines forbid `danger_* = true` in production configurations.
3. **Single location:** all `warn_` / `danger_` switches exist only in `Gateway:Insecure`. A legacy domain-local key that is still set to `true` fails the start with a hint to the new key (`LegacySwitchGuard`). Details: [developer-guide.md](../developer-guide.md).

## Consequences
### Positive
- Faster prototyping and smooth onboarding of external partner and webhook systems.
- Transparent risk representation in configuration files without hidden bypasses.
- No uncontrolled source code changes for test purposes.

### Negative / Risks
- Accidental activation in staging or production. Mitigation: prominent log warnings, automated CI audits and runbook checklists.

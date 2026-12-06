# ADR-007: Permissive Union Semantics for Conflicting Consents (F-CONS-07 D1)

## Status
Accepted

## Context
A user can receive permissions through several paths: direct user grants, group memberships and business roles. Conflicting grants must be resolved (for example a group has `salary = MASK` while the user has unrestricted `salary = CLEAR`). The candidate models are specificity precedence (user > group > role) or union semantics (the most permissive result).

## Decision
We fix the **permissive union semantics of F-CONS-07**:
1. **Hard DENY:** if the set D of active deny consents contains a table DENY, access is denied. A column DENY in D blocks the column regardless of any ALLOW.
2. **Zero trust:** if the set A of active allow consents is empty, access is denied.
3. **Column level:** without a hard DENY, the **maximum over all consents in A** applies (`CLEAR (2) > MASK (1) > DENY (0)`). A consent without an explicit column rule yields `CLEAR`.
4. **Row filters:** conditions within one consent are combined with `AND`, different consents in A with `OR`. If at least one allow consent has no row filter, all rows are released.

## Consequences
### Positive
- A deterministic model that data owners and users can understand.
- No unexpected loss of rights from joining a more restrictive group.
- A formal truth table covered by TDD and property-based tests.

### Negative
- If row and column rules differ across consents on the same table, masked rows could be delivered in clear text. Decision D2 prevents this by validation at grant time.

# ADR: Governance SQL Dialect Abstraction

## Context

Autheris persists governance metadata on both PostgreSQL and SQL Server. Over time, engine-specific SQL differences leaked outside the dialect layer in two forms:

1. Runtime type checks against concrete dialect classes (such as `is PostgreSqlGovernanceDialect`) inside repository methods and standalone stores.
2. Private per-store dialect enums (previously duplicated across access profile, identity, rights, and consumer aggregation stores) mapped from runtime dialect type checks.

Both patterns duplicate dialect branching across stores, obscure which SQL constructs differ by engine, and make adding new dialect-safe builders harder to enforce.

## Decision

`IGovernanceSqlDialect` (under `src/Autheris.Infrastructure/Persistence/Dialects/IGovernanceSqlDialect.cs`) is the sole abstraction for engine-specific SQL behavior in governance persistence.

- **Structured builders first:** Engine-specific DML constructs are expressed as structured methods on `IGovernanceSqlDialect` (such as `UpsertBound`, `UpsertAccumulate`, `InsertReturning`, `JsonValue`, `StringAggregate`, `LimitWithoutOrder`, `LockRowsForUpdate`, and `UtcNow`).
- **Polymorphic dispatch for legacy SQL:** Where existing PostgreSQL and SQL Server statements differ structurally and have not yet been replaced by a structured builder, stores call `SelectSql(postgreSql, sqlServer)` or `Select(postgreSql, sqlServer)` on `IGovernanceSqlDialect` instead of checking the concrete dialect type.
- **Shared value codecs:** Stores that pass values to shared codecs convert through the internal `ToSqlDialect()` extension method on `IGovernanceSqlDialect`.
- **No private per-store dialect enums:** Governance stores depend directly on `IGovernanceSqlDialect` (normally via `IGovernanceDbSession.Dialect`) and never define private dialect enums.
- **Connection and error classification:** Connection creation, parameter budgets, unique-violation detection (`IsUniqueViolation`), and transient error detection (`IsTransient`) are owned by the dialect implementation.

## Consequences

- Concrete dialect types (`PostgreSqlGovernanceDialect` and `SqlServerGovernanceDialect`) are referenced only inside the dialect layer and composition root.
- Stores remain testable with any `IGovernanceSqlDialect` implementation without duplicating enum mapping logic.
- Engine-specific branching outside `src/Autheris.Infrastructure/Persistence/Dialects/` is bounded by a shrink-only architecture ratchet.

## Rules for New Persistence Code

1. Depend on `IGovernanceDbSession` and use `IGovernanceDbSession.Dialect` for all engine-specific SQL, error classification, and parameter budgets.
2. Prefer structured statement builders (for example `UpsertBound` for key-based single-row upserts) over hand-written `ON CONFLICT` / `MERGE` pairs.
3. Never introduce a per-store dialect enum or check concrete dialect types outside `src/Autheris.Infrastructure/Persistence/Dialects/`.
4. Validate all dynamic identifiers and separators through `GovernanceSqlInput` before assembling SQL fragments.
5. Pass all user-supplied and domain values as bound parameters; never interpolate values into SQL text.

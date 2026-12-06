# ADR-009: Advanced RLS Subqueries and Temporal Validity Predicates

## Status
Accepted

## Context
Real-world row-level security (RLS) rules often go beyond static column comparisons on the same table:
1. **Relationally dependent permissions:** access to rows of a table `T_A` depends on the existence of related rows in a table `T_B`.
2. **Temporal validity:** access is permitted only for records that fall inside a validity interval (for example `InvoiceDate >= ValidFrom AND (ValidTo IS NULL OR InvoiceDate < ValidTo)`).
3. **Cross-source dependencies:** when the dependent data lives in a different database, ID sets must be loaded in two stages and injected within the parameter budget.
4. **Protection of the database parameter budget (NF-SEC-01 / NF-PERF-01).**

## Decision
1. **Single-source correlated subquery pushdown:** if target and filter tables are in the same data source, the gateway generates a correlated `EXISTS (SELECT 1 FROM ... WHERE ...)` clause, evaluated by the database optimizer. This is implemented by virtual filters (`StructuredFilterSqlBuilder`).
2. **Temporal predicates:** a virtual filter can declare a validity window with `ValidFromColumn` and `ValidToColumn`, compared against a column of the target table.
3. **Cross-source filters:** virtual filters over several data sources are planned by the federation planner (`VirtualFilterFederationPlanner`), which loads key sets in two stages within the parameter budget.
4. **SQL injection guardrails:** all table, schema, alias and column identifiers are validated and quoted per dialect. An invalid identifier is rejected.

## Consequences
- Positive: complex rules such as temporal ownership changes are enforced efficiently without client influence.
- Positive: no parameter overhead in the single-source case.

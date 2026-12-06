# ADR-003: Dynamic GraphQL Schema Built from the Table Catalog

## Status
Accepted

## Context
Enterprise catalogs contain a very large number of database tables. A static C# class model or compile-time code-first generation is not feasible (build time, memory use, introspection schema size).

## Decision
1. **Runtime metadata catalog:** the GraphQL types are registered at runtime from the table catalog by a Hot Chocolate type module (`CatalogGraphQlTypeModule`), with one query field per cataloged table, plus filter and sort input types derived from the table's columns.
2. **Domain scoping:** requests can be scoped to a business domain through the `/graphql/{domain}` route, which avoids name collisions and keeps the schema small.
3. **Introspection protection:** schema introspection is disabled by default and rejected outside Development without an explicit opt-in (NF-SEC-02).

## Consequences
### Positive
- No application restart when metadata is added.
- Scales to very large catalogs.

### Negative
- No static compile-time type checking of entity models in the data path (compensated by metadata validation).

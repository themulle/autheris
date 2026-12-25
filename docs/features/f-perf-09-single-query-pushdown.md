# F-PERF-09: GraphQL-to-SQL AST Single-Query Compiler

**Components:** `src/Autheris.Application/Sql/Tree/TreeSqlCompiler.cs`, `src/Autheris.Application/Sql/Tree/GovernedTreeQueryService.cs` (the former `SingleQueryAstCompiler` was removed)

---

## 1. Overview & Problem Statement

Standard GraphQL gateways suffer from the notorious N+1 query problem when fetching nested relations: fetching 100 customers with orders results in 101 separate SQL database roundtrips. F-PERF-09 compiles nested GraphQL selection sets into a single, optimized SQL query using modern database JSON operators (`FOR JSON PATH` in T-SQL, `json_agg` in PostgreSQL). The entire nested graph resolves in a single database roundtrip.

---

## 2. Business Value

- **Deep Graph Resolution Pushdown**: A nested query needs one database roundtrip instead of one per parent row.
- **Connection Pool Relief**: Resolving a nested query uses one database connection.
- **Zero Client Modification**: Works transparently on standard GraphQL queries without requiring custom client syntax.

---

## 3. Architecture & Capabilities

- Dialect-aware compilation for SQL Server (`FOR JSON PATH`) and PostgreSQL (`json_build_object`, `json_agg`).
- Injects RLS filters and column masking directly into sub-select JSON projections.
- Queries beyond the configured row budget or offset are rejected (no silent fallback).

---

## 4. Usage Example

```graphql
# Complex nested GraphQL query:
query GetCustomersWithOrdersAndItems {
  customers(limit: 10) {
    id
    name
    orders {
      id
      orderDate
      items {
        productName
        quantity
      }
    }
  }
}

# Compiled into single PostgreSQL query:
# SELECT json_agg(json_build_object('id', c.id, 'name', c.name, 'orders', (...))) FROM customers c ...
# Executed in a single roundtrip!
```

---

## 5. Configuration

There is no separate switch: every GraphQL catalog query runs as one statement. Limits come from the `GraphQL` options
(`MaxResponseRows`, `MaxAggregateRowBudget`, `MaxAllowedOffset`, `MaxResponseBytes`).

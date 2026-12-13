# F-GOV-23: Row Filter Key-Set Cache (Retired — Consolidated into Virtual Filters)

**Retired:** key-set evaluation is configured per virtual filter (`VirtualFilter.EvaluationMode = KeySet`, `KeySetMaxAge`, `KeySetMaxKeys`, and `Gateway:VirtualFilters:Federation:*`); see [F-GOV-09](f-gov-09-virtual-filters.md) and [F-GOV-14](f-gov-14-federated-virtual-filters.md).

---

## 1. Removed Settings Model

The per-consent-rule, per-table and global key-set settings of correlated consent row filters no longer exist. The governance schema has no `key_set_*` columns on `CONSENT_ROW_FILTERS` and no `TABLE_ROW_FILTER_STRATEGIES` table, there is no `Gateway:RowFilters:KeySetCache` section, and no REST route, MCP tool or audit event administers such settings. Every correlated consent row filter is evaluated with the `EXISTS` form.

---

## 2. Key Query Compiler

The key query compiler remains as an engine building block (`IPolicyKeyQueryCompiler`, implemented by `PolicyKeyQueryCompiler` and exposed by `FastSqlEngine.CompileKeyQuery`). It derives, from a correlated `EXISTS`, the statement that lists the keys a key set is made of.

### 2.1 Key query derivation

The key query is derived from the body of the correlated `EXISTS` passed to the compiler. The derivation succeeds only if all of the following hold; otherwise `CompileKeyQuery` throws `KeyQueryNotDerivableException` with a reason code and a diagnostic rule name (never shown to users, never containing values):

1. The body is a plain `SELECT ... FROM ... WHERE`: no `WITH`, `ORDER BY`, `LIMIT`/`OFFSET`, `GROUP BY`, `HAVING` or set operation, a `FROM` and a `WHERE` are present, and the `WHERE` is a conjunction (an `OR` at the top level is rejected).
2. Exactly one conjunct is `dep.pk = autheris_target.fk` (two qualified column references, one of them on the reserved target alias). It is removed; zero such conjuncts, several, or a correlation through an expression (`dep.pk = t.fk + 0`) are not derivable.
3. No remaining conjunct, join condition or alias references `autheris_target`. This independence from the outer row is what makes `EXISTS (... dep.pk = t.fk AND P)` equal to `t.fk IN (SELECT dep.pk ... WHERE P AND dep.pk IS NOT NULL)`.
4. Every value of the body is a policy parameter of the filter definition with a value of its declared type. A client parameter, a parameter of another origin, an unqualified column reference or a node outside a small allowlist of scalar expression nodes makes the site not derivable, so a key set can never depend on the caller or on time.
5. The key and foreign key columns resolve in the catalog and form a bindable pair (section 2.3).

| Reason code (`KeyQueryNotDerivableReasons`) | Meaning |
| :--- | :--- |
| `NotDerivable` | A derivation rule above is violated |
| `TypeNotBindable` | Key type pair outside the allowlist, or differing collations |
| `DialectUnsupported` | The dialect has no production capability entry |

### 2.2 Key query compiler

`IPolicyKeyQueryCompiler.CompileKeyQuery(PolicyKeyQueryRequest, CancellationToken)` (implemented by `PolicyKeyQueryCompiler`, also exposed by `FastSqlEngine`) takes the registered `EXISTS`, the predicate's parameter values, the statement's catalog, the target table, the dialect and a row limit, and returns a `CompiledKeyQuery` (SQL text, binds, key and foreign key column types, foreign key column, compiler version `<engine version>+key-query/1`). The compiler is stateless and has no template cache. Controls applied, in order:

| Control | Behaviour |
| :--- | :--- |
| Policy subquery rewriter | The same `PolicySubqueryRewriter` that governs the `EXISTS` body: every physical table is wrapped as a derived table over its canonical catalog name, nested subqueries and tables outside the catalog are rejected |
| Single SELECT | The emitted statement is a single `SELECT` with one projection, the key column |
| `IS NOT NULL` | `dep.pk IS NOT NULL` is the first conjunct, so NULL keys never enter the set |
| `DISTINCT` / `ORDER BY` | `SELECT DISTINCT dep.pk ... ORDER BY dep.pk` (a deterministic order; SQL Server needs it for `OFFSET ... FETCH`) |
| Row limit | `MaxKeys + 1` rows, so a caller detects an overflow; the limit is checked on the final statement |
| Coverage proof | The `SecurityCoverageVerifier` proves, with the policy-subquery scope rules, that every physical table is covered by its catalog wrapper |
| Dialect validation | `DialectCapabilityValidator` and the dialect generator; only production-tier dialects are accepted |
| Emitted-text invariant check | The generator runs the emitted-SQL invariant checks; the compiled statement class and dialect must be a single `SELECT` of the requested dialect |
| Result re-check | After the injection hook the statement is re-checked: projection is the key column, no reference to the target remains, `IS NOT NULL` and the row limit are present |

A violation of a security control (`SecurityException`) or a limit (`SqlLimitExceededException`) propagates unchanged and is never converted into a `KeyQueryNotDerivableException`, so a failing control cannot degrade into a silent fallback to a weaker form.

### 2.3 Bindable key types and collation

`KeySetKeyTypes.IsBindablePair` is a closed allowlist over the catalog types of the dependent key and the target foreign key:

| Key type | Foreign key type |
| :--- | :--- |
| Integer | Integer of equal or wider range |
| Exact numeric with scale 0 (`decimal`/`numeric`, `number` on Oracle) | Exact numeric with scale 0 |
| Bounded non-Unicode text (`char`, `varchar`, `varchar2`) | Bounded non-Unicode or Unicode text |
| Bounded Unicode text (`nchar`, `nvarchar`, `nvarchar2`; all bounded text on PostgreSQL) | Bounded Unicode text |
| `uniqueidentifier` (SQL Server) / `uuid` (PostgreSQL) | The same |

Everything else is not bindable: LOB and `MAX` types, unbounded text, floating point, dates, binary, unknown types, and `nvarchar` to `varchar` (it would convert lossily and could match unrelated values). **Collation rule:** when both columns expose a collation and the two differ (case-insensitive comparison of the names), the pair is not bindable; a missing collation on either side does not reject.

## 3. Reserved Parameter Prefix

`__rls_ks` is reserved for key-set parameters. `GovernedSqlRewriter` rejects raw SQL text that contains it (case-insensitive), and `GovernedSqlExecutor` rejects request parameter names that start with it (after an optional `@`), next to the `__gql_`, `p_rls_` and `rls_` checks. Both rejections use the same `WebSqlPolicyException` messages as those checks.

---

# API Guidelines

Rules that every HTTP API of the gateway follows. They keep REST, MCP and GraphQL consistent so that one client can use any channel with the same vocabulary.

## Vocabulary (glossary)

One concept has one name in the external contract (`autheris-external-v1.openapi.json`).

| Concept | Field | Notes |
|---|---|---|
| Grantee of a grant or request | `granteeRef` | An object `{ "type": "USER", "id": "<sid or principal id>" }`. `type` is `USER`, `GROUP` or `SERVICE_PRINCIPAL`. It replaces the former `granteeType` plus `granteeSid`, `grantee` and string `granteeRef`, in responses and in request bodies. |
| A table, addressed by its qualified name | `objectId` | The string `domain.schema.name`, the same format the catalog uses. It replaces `table` in consent requests, grants and request targets. |
| The bare table name | `tableName` | Only next to `domain` and `schema`. |
| The key of a dataset | `datasetId` | The string `domain.schema.table`, the same format as `objectId`. Parsed strictly: no `%`, `/`, `\`, `?`, `#`, control characters or outer whitespace; exactly three parts (no two-part shortcut on any channel); at most 512 characters. The table uuid is internal and is never accepted or emitted. It replaces `tableId`. |
| The key of a column | `columnId` | The string `domain.schema.table.column`: the dataset form followed by the column name, split at the third dot, so the column name may contain `.`. No two-part dataset form. The column name is matched exactly first, then case-insensitively; an ambiguous case-insensitive match is not found. Parsed strictly like `datasetId`; the column name is at most 256 characters. The column uuid is internal and is never accepted or emitted. An unknown dataset, an unknown column, another tenant's column and a caller without classification authority all answer the same 404. |
| The key of a data product | `productId` | The string `schema.name`: exactly two parts, each 1 to 63 characters, no outer whitespace, and none of `%`, `/`, `\`, `?`, `#` or control characters. Nothing is decoded or trimmed. The product routes take it as `/api/v1/products/{productId}`; the product list and detail responses carry it (`product_id` in the snake_case product view, `productId` in discovery and explain). An unknown product, another tenant's product and a hidden product all answer the same 404. The containers routes keep the uuid. |

Synonyms that must not appear as a property or path parameter of the external contract: `granteeSid`, `grantee`, `granteeId`, `tableId`, `table`, `targetTable`. `ExternalContractVocabularyTests` enforces this on the OpenAPI document. The rule applies to properties, path parameters and query parameters (`GET /api/v1/consents/requests` takes `tableName`, `GET /api/v1/consents/grant-records/proof` takes `granteeRef.id` and `objectId`, `GET /api/v1/governance/audit` takes and returns `objectId`). A query parameter with a removed name is refused with `400 INVALID_QUERY`, never ignored. A removed synonym is not accepted on input: an unknown property is ignored and is never mapped to a grantee or a table.

## Enum values

- Enum values on the wire are UPPER_SNAKE (`SERVICE_PRINCIPAL`, `DATA_OWNER`, `PENDING_SECOND_APPROVAL`). One converter, registered once for the HTTP JSON options, produces them. Acronyms and product names stay together as one word (`GRAPHQL`, `ODATA`, `WEBSQL`, `IT_ADMIN`), following `EnumWireNamingPolicy`. Do not add per-endpoint enum converters.
- Input is parsed strictly and case-insensitively against the defined members (`EnumWireFormat.TryParse`). Integers, comma lists, undefined names and input longer than 64 characters are rejected. A failed parse is a `400` with a fixed message; it never echoes the submitted value and never falls back to a default member.
- Authorization decisions use the parsed enum, never the wire string.
- Persisted values, audit details and hash or signature inputs keep their stored spelling (for example `GranteeType.ToString()`). The wire spelling is used only at HTTP and MCP egress.
- OpenAPI declares enum-typed strings with a closed `enum` list and a `maxLength` of at most 64, and never an integer alternative.
- Statuses are UPPER_SNAKE constants (`ApiStatusValues`).
- The catalog vocabulary follows the same rule: object `kind` (`TABLE`, `VIEW`, `PROCEDURE`, `METRIC_VIEW`, `SEMANTIC_MODEL`), `defaultMaskingState` and `accessState` (`CLEAR`, `MASKED`, `PSEUDONYMISED`), column `role` (`DIMENSION`, `MEASURE`), `callerState.access` (`GRANTED`, `REQUESTED`, `EXPIRED`, `NONE`), `rowScope` (`FULL`, `ROW_RESTRICTED`), container `kind` (`DOMAIN`, `DATA_PRODUCT`), relation `kind` (`FOREIGN_KEY`, `INFERRED`) and change `kind` (`UPSERT`, `REMOVED`). The catalog query filters (`kind`, `accessStatus`, `mode`, `sort`, `direction`, `groupBy`) are case-insensitive.
- The data product and lineage vocabulary follows it too: product `kind` (`VIEW`, `PROCEDURE`, `SEMANTIC_MODEL`), `status` (`ACTIVE`, `STALE`, `INVALID`, `RETIRED`), `authority` (`BASE_OWNER`, `DATA_PRODUCT_ADMIN`, `GIT_SYNC`), column `class` (`PII_MASKED`, `PII_CLEAR_ELIGIBLE`, `NON_PII`), discovery and explain `loadMode` and `freshness`, sync item `action`, lineage `type` (`TABLE`, `COLUMN`, `DASHBOARD`, `PIPELINE`, `EXTERNAL_SERVICE`; REST `include=lineage` and MCP `get_data_lineage`) and the caller attribute `value_type`, `cardinality` and import `outcome`.
- MCP tool results use the same spelling: every enum is an UPPER_SNAKE string, never an integer.
- An architecture ratchet (`EnumWireCasingArchitectureTests`) refuses `ToString()` on an enum in an anonymous wire object of `Autheris.Api.Endpoints` or `Autheris.Application.Mcp`; the few remaining exceptions (audit details, operator probes, documented lower-case values) are listed there with their reason.

## Action routes

An action on a resource is a sub-path verb of the resource: `POST /api/v1/consents/grants/{id}/revoke`. Do not use a `:verb` suffix and do not build verb-compound paths for new routes.

## The `{domain}` path segment

In `/api/v1/data/{domain}/...` and `/odata/v4/{domain}/...`, `{domain}` is the **data-source namespace** (the name of the registered data source). It is not a governance domain and not a catalog container. The OpenAPI description of these routes says so.

## Catalog identity and short names

A data product and a semantic model belong to one tenant. Their catalog identity carries a tenant hash (`products.t_<hash>.<schema>__<name>`, `semantic.t_<hash>.<model>`); clients address and see them by their short names `products.<schema>.<name>` and `semantic.<model>`, which the gateway resolves in the caller's own tenant only.

- `datasetId` and `sqlName` are the client-facing names. They carry the short name of a data product or semantic model and are what a client stores and sends.
- The structural discovery fields `domain`, `schema` and `name` (REST discovery and `GET /api/v1/catalog/objects`) and the external `objectId` (in the object listing, `GET /api/v1/catalog/objects/{objectId}` and every entry of the change feed `GET /api/v1/catalog/changes`) are the **internal catalog identity**. For a data product or semantic model they contain the tenant schema, always that of the caller's own tenant. `objectId` is the key that correlates a listing, an object read and a change entry; a client must not compose names from it or from the structural fields, it uses `datasetId` or `sqlName`.
- OData names a data product by its short name (`products_<schema>_<name>`) in `$metadata`, the service document and the flat entity set route, and lists only the caller's own tenant's data products.
- GraphQL names a data product by its tenant-neutral name: the root fields `products_<schema>_<name>`, `products_<schema>_<name>_aggregate`, `products_<schema>_<name>_groups` and `products_<schema>_<name>Connection`, and the types derived from it (`products_<schema>_<name>_filter`, `_order_by`, `_aggregate_input`, ...). The catalog schema is shared by all tenants and registers products under their catalog identity; each request resolves the neutral names for the caller's server-resolved tenant only (the claim tenant, or the `X-Tenant-ID` tenant of a canonical ClusterAdmin; an MCP session uses its own tenant). A neutral name of another tenant's product, a product's catalog-identity name (`products_t_<hash>_...`, also the caller's own) and a name that never existed all answer like an unknown field. A neutral name that equals the name of a real table is never mapped: the real table keeps the name and the product has no GraphQL name. `describe_dataset`, `SuggestedGraphQlField` and the precise validation errors use the neutral names. Introspection (Development only) lists only the caller's own products, under their neutral names, and `__typename` of a product row answers the neutral type name.

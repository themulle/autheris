# ADR-015: Apache Iceberg and Lakehouse Connector with Zero-Trust Enforcement

## Status
Accepted

## Context
Enterprises increasingly keep analytical and operational data in open table formats such as **Apache Iceberg** on object storage (AWS S3, Azure Blob Storage, local storage). Competing GraphQL gateways require an external cloud data warehouse, which adds cluster cost and latency and separates authorization from the gateway.

## Decision
We provide an optional **lakehouse module** (`modules/Autheris.Modules.Lakehouse`, configuration section `Gateway:Lakehouse`), described in [the lakehouse connector guide](../extensions/lakehouse-connector-guide.md):
1. **Direct metadata parsing:** Iceberg (and Delta) table metadata is read in-process through the storage providers, without a heavy third-party engine.
2. **Partition and statistics pruning:** `IIcebergPartitionPruner` evaluates filter predicates against partition values and column lower/upper bounds, so irrelevant data files are skipped. The tenant column predicate is mandatory and fails closed.
3. **Governance on the scan:** `LakehouseDataSourceExecutor` enforces tenant isolation and column masking on the scan. A scan without a tenant context is rejected.
4. **Insecure modes:** `warn_allow_unsigned_s3_requests` allows unsigned access to local MinIO development instances, and `danger_bypass_lakehouse_auth` bypasses authentication (forbidden in production).

Reading Parquet data files is not implemented; see the connector guide for the current scope.

## Consequences
### Positive
- No external SQL warehouse cluster is needed for open table formats.
- The same masking and access rules apply across the gateway's protocols.

### Negative / Risks
- Large historical snapshots can increase metadata load times. Mitigation: caching of parsed table metadata (`MetadataCacheTtlMinutes`).

> **Addendum 2026-12-13 (#1851):** the mandatory tenant column predicate and the tenant context of scans are removed (single governance domain); scans apply the caller's row filters and column masks.

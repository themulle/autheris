# Lakehouse Connector Guide (Apache Iceberg and Delta Lake)

This guide describes the `lakehouse` runtime module ([`modules/Autheris.Modules.Lakehouse`](../../modules/Autheris.Modules.Lakehouse), configuration section `Gateway:Lakehouse`).

---

## 1. What the module does

- **Table metadata.** `IcebergMetadataReader` and `DeltaMetadataReader` read Iceberg and Delta table metadata (current schema, partition spec, snapshot, data file list) through an `ILakehouseStorageProvider`.
- **File pruning.** `IcebergPartitionPruner` and `DeltaPartitionPruner` drop data files using partition values and column lower/upper bounds. The tenant column predicate is mandatory and fails closed.
- **Governed scan.** `LakehouseDataSourceExecutor` (data source type `LakehouseIceberg`) and `DeltaLakeDataSourceExecutor` apply tenant isolation and column masking to a scan. A scan without a tenant context is rejected.
- **Iceberg REST catalog federation.** `IcebergRestCatalogFederationService` serves namespace, table and credential endpoints (below).
- **Storage providers.** `LocalStorageProvider`, `S3LakehouseStorageProvider` (SigV4 signing) and `AzureBlobStorageProvider`, combined by `CompositeLakehouseStorageProvider` according to `Storage:Provider`.

Reading Parquet data files is not implemented. When a scan matches data files, the executors answer with a "not implemented" error (HTTP 501), except with demo data enabled (Development), where they return sample rows synthesized from file metadata.

---

## 2. Configuration

Options are bound from `Gateway:Lakehouse`:

```json
{
  "Gateway": {
    "Modules": { "Enabled": [ "lakehouse" ] },
    "Lakehouse": {
      "Enabled": true,
      "MetadataCacheTtlMinutes": 15,
      "MaxScanRowsLimit": 50000,
      "Storage": {
        "Provider": "S3",
        "S3Endpoint": "http://minio:9000",
        "S3Bucket": "analytics-lake",
        "S3Region": "us-east-1",
        "S3AccessKey": "<value>",
        "S3SecretKey": "<value>",
        "S3AllowedBuckets": [ "analytics-lake" ],
        "MaxReadBytes": 67108864
      },
      "Tables": {
        "orders": {
          "Format": "Iceberg",
          "Location": "tables/orders/metadata/v2.metadata.json",
          "PartitionColumns": [ "tenantId", "orderDate" ],
          "Sensitivity": "HIGH"
        }
      }
    }
  }
}
```

| Option | Meaning |
| :--- | :--- |
| `Storage:Provider` | `Local` (default), `S3` or `AzureBlob`. |
| `Storage:LocalBasePath` | Base directory for `Local`. |
| `Storage:S3Endpoint`, `S3Bucket`, `S3Region`, `S3AccessKey`, `S3SecretKey` | S3-compatible storage (AWS S3, MinIO). |
| `Storage:AzureAccountName`, `AzureContainer`, `AzureAccountKey` | Azure Blob Storage / ADLS Gen2. |
| `Storage:S3AllowedBuckets`, `AzureAllowedContainers` | Allowlists of buckets and containers the module may read. |
| `Storage:MaxReadBytes` | Per-read size limit (default 64 MiB). |
| `MetadataCacheTtlMinutes` | Metadata cache lifetime, 1 to 1440 (default 15). |
| `MaxScanRowsLimit` | Upper bound for rows per scan, 1 to 500000 (default 50000). |
| `Tables:<name>` | `Format`, `Location`, `PartitionColumns`, `Sensitivity` (default `LOW`) of a configured table. |

Two `Gateway:Insecure` flags relax the module for local test rigs: `warn_allow_unsigned_s3_requests` and `danger_bypass_lakehouse_auth`. Storage calls use the hardened outbound handler with the `Lakehouse` egress integration.

---

## 3. Iceberg REST catalog endpoints

All routes live under `/modules/lakehouse/iceberg/v1`, require authentication and a tenant context:

| Endpoint | Method |
| :--- | :---: |
| `/{prefix}/namespaces` | `GET` |
| `/{prefix}/namespaces/{namespace}/tables` | `GET` |
| `/{prefix}/namespaces/{namespace}/tables/{table}` | `GET` |
| `/{prefix}/namespaces/{namespace}/tables/{table}/credentials` | `POST` |

Errors use the Iceberg REST `ErrorModel` with fixed messages (`403 ACCESS_DENIED` / `TRANSPORT_NOT_ALLOWED`, `404 NO_SUCH_TABLE`, `400 BAD_REQUEST`, `501 NOT_IMPLEMENTED`).

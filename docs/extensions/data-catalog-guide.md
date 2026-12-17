# Enterprise Data Catalog Integration Guide

This guide describes how to connect OpenMetadata to **Autheris** via the `openmetadata` runtime module (`Autheris.Modules.OpenMetadata`).

---

## 1. Overview & Operating Mode

The core `DataCatalog` orchestrator and the `openmetadata` runtime module (`Gateway:Modules:Enabled`) synchronize metadata, owners, glossary terms, and sensitivity classifications from OpenMetadata into the local governance store (`Mirror Mode` via `DataCatalogSyncBackgroundService` / `OpenMetadataSyncBackgroundService` and `OpenMetadataSyncService`). Without the `openmetadata` module, configuring `Gateway:OpenMetadata` or `Gateway:Catalog:Enabled=true` fails startup, `/api/v1/webhooks/openmetadata` returns `404`, and `syncOpenMetadata` / `syncDataCatalog` return `UNAVAILABLE`.

```mermaid
flowchart LR
    subgraph Catalogs ["External Catalogs"]
        OM["OpenMetadata"]
    end

    subgraph Modes ["Synchronisation Modes"]
        Mirror["Mirror Mode<br/>(Local Governance Cache)"]
    end

    subgraph GatewayCore ["Autheris Enforcement"]
        Policy["Grants / Field Masking"]
    end

    Catalogs --> Mirror
    Mirror --> Policy
```

---

## 2. Supported Catalog & Configuration

Configuration is located in `appsettings.json` under `Gateway:Catalog` and `Gateway:OpenMetadata`:

```json
{
  "Gateway": {
    "Modules": {
      "Enabled": [ "openmetadata" ]
    },
    "Catalog": {
      "Enabled": true,
      "Provider": "OpenMetadata",
      "SyncIntervalMinutes": 30
    },
    "OpenMetadata": {
      "Enabled": true,
      "ServerUrl": "https://openmetadata.corp.internal/api/v1",
      "AuthToken": "<token>",
      "WebhookSecret": "<secret>"
    }
  }
}
```

### Webhook Subscription Configuration

Configure OpenMetadata webhook subscriptions to send `POST /api/v1/webhooks/openmetadata` with `authType: bearer` and `secretKey` set to `Gateway:OpenMetadata:WebhookSecret`. OpenMetadata computes an HMAC-SHA256 signature and delivers it in `X-OpenMetadata-Signature` (or `X-OM-Signature`). Without the `openmetadata` module, the route answers `404` before reading headers or body; missing or invalid signatures (or a blank `WebhookSecret`) return the shared webhook `401` problem body (`WEBHOOK_SIGNATURE_OR_FORMAT_INVALID`); malformed payloads after signature verification and a byte-identical redelivery within 15 minutes (shared inbound-webhook replay store) return `400`; an unavailable replay store returns `503`.

---

## 3. Tag mapping and GDPR Art. 9 handling

Catalogs mark sensitive columns with tags and classifications. The sync maps them with configurable lists ([`DataCatalogOptions`](../../src/Autheris.Domain/Options/Integrations/DataCatalogOptions.cs), [`OpenMetadataOptions`](../../src/Autheris.Domain/Options/Integrations/OpenMetadataOptions.cs)):

| Option | Effect |
| :--- | :--- |
| `TagToMaskingRuleMap` | Maps a column tag to a masking rule type. Defaults: `PII.Sensitive` to `REDACT`, `PII.Email` to `MASK_EMAIL`, `PII.Pseudonym` to `HMAC_SHA256`, `PersonalData.Personal` to `REDACT` (`Gateway:Catalog` also maps `Classification.PII`, `Classification.Email`, `Confidential` and `Restricted`). |
| `GdprArticle9Tags` | Tags or classifications that mark a column as GDPR Art. 9 data (default list includes `GDPR.Article9`, `GDPR.Art9`, `HealthData`, `Biometric`, `Genetic`). Without an explicit masking rule such a column is redacted, and the table counts as an Art. 9 table. |
| `PiiTags` | Tags that flag a column as PII classification. |

Existing manual masking rules of a column are preserved. Tables synchronized from a catalog stay inactive unless `ActivateNewTables` is set. OpenMetadata allow policies create grants automatically only when `OpenMetadata:AutoCreateConsents` is set, and never for Art. 9, high-sensitivity or inactive tables.

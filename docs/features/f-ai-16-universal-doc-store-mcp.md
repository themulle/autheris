# F-AI-16: Universal Multi-App Document Store & Headless Ingestion Gateway

**Feature-ID:** F-AI-16  
**Authors:** Principal .NET & AI Infrastructure Architect  
**Components:**
- Domain: [`DocAppModels.cs`](../../src/Autheris.Domain/Model/DocAppModels.cs), [`DocChunkModels.cs`](../../src/Autheris.Domain/Model/DocChunkModels.cs)
- Application: [`IUniversalDocStore.cs`](../../src/Autheris.Application/Docs/Interfaces/IUniversalDocStore.cs), [`GovernanceDocStore.cs`](../../src/Autheris.Application/Docs/Services/GovernanceDocStore.cs), [`McpDocTools.cs`](../../src/Autheris.Application/Mcp/Services/McpDocTools.cs)
- API: [`DocIngestionEndpoints.cs`](../../src/Autheris.Api/Endpoints/DocIngestionEndpoints.cs)
- Search & Indexing: [`IDocSearchService.cs`](../../src/Autheris.Application/Docs/Interfaces/IDocSearchService.cs), [`MarkdownDocIngestor.cs`](../../src/Autheris.Application/Docs/Services/MarkdownDocIngestor.cs)

---

## 1. Executive Summary & Problem Statement

Modern software architectures fragment knowledge across silos: Service A documents APIs via OpenAPI, Service B writes Markdown in Git repositories, Service C stores runbooks in incident wikis, and Service D maintains structured error code YAMLs.
When AI agents (Claude, Cursor, Antigravity, or automated incident triage bots) need to diagnose outages or guide developers in **air-gapped, offline environments**, they cannot reach external cloud search engines or fragmented wikis.

**F-AI-16** establishes a centralized, air-gapped **Doc-Lake** supporting multi-application documentation ingestion and discovery:
- **Shared Volume Storage Foundation:** Transparent directory layout on standard persistent storage (Kubernetes RWX PVC, NFS, local disk).
- **Headless Ingestion REST API:** Automated documentation publishing for CI/CD pipelines (GitHub Actions, GitLab CI, Jenkins) supporting ZIP bundles and individual markdown/spec assets.
- **Agent-as-a-Documenter (MCP Deposit):** AI agents can persist newly created runbooks or error remediations directly via MCP tools (`deposit_documentation`).
- **Fast In-Memory Discovery:** Ingested documentation is immediately chunked and indexed into the local Okapi BM25 and keyword search engine without server restarts.

---

## 2. Architecture & Ingestion Channels

```mermaid
flowchart TD
    subgraph Producers ["Ablage-Quellen (Multi-Channel Ingestion)"]
        CI["1. CI/CD Pipelines<br/>(GitHub Actions, GitLab CI, Jenkins)"]
        AGENT["2. Autonomous AI Agents<br/>(Antigravity, Cursor, Claude, Incident-Bots)"]
        DIRECT["3. Developers & Operations<br/>(Direct file drop, rsync, volume mount)"]
    end

    subgraph Entrypoints ["Ingestion Gateways"]
        REST["Headless REST Ingestion API<br/>POST /api/v1/docs/apps/{appId}/bundle<br/>PUT /api/v1/docs/apps/{appId}/documents/..."]
        MCP_DEP["MCP Deposit Tool<br/>deposit_documentation(...)"]
    end

    subgraph Storage ["Shared Volume (100% Offline / Air-Gapped)"]
        VOL[("Filesystem / Persistent Volume<br/>/mnt/shared-docs/{appId}/...<br/>• manifest.json<br/>• runbooks/*.md<br/>• architecture/*.md<br/>• api/*.yaml")]
    end

    subgraph SearchEngine ["Doc Search & Hybrid Index"]
        INGEST["MarkdownDocIngestor<br/>(Markdown AST Parsing & Chunking)"]
        INDEX["InMemoryDocSearchService<br/>(Okapi BM25 & Keyword Index)"]
    end

    subgraph Consumers ["AI Agent MCP Discovery"]
        TOOLS["search_docs(...)<br/>lookup_error_code(...)<br/>list_applications(...)<br/>get_procedure(...)"]
    end

    CI -->|ZIP Bundle / HTTP PUT| REST
    AGENT -->|MCP Tool-Call| MCP_DEP
    DIRECT -->|File copy| VOL

    REST -->|Zip Slip Safe Extraction| VOL
    MCP_DEP -->|Safe File Write| VOL

    VOL --> INGEST
    INGEST --> INDEX
    INDEX <--> TOOLS
    TOOLS <--> Consumers
```

---

## 3. Configuration & Application Manifest (`manifest.json`)

Each registered application in the doc lake defines metadata and entry points via `manifest.json`:

```json
{
  "appId": "billing-service",
  "name": "Enterprise Billing & Invoicing Service",
  "version": "2.4.1",
  "domain": "finance",
  "owner": "finance-billing-team@corp.local",
  "governanceTier": "Tier-1",
  "entryPoints": {
    "architecture": "architecture/arc42.md",
    "runbooks": "runbooks/",
    "apiSpec": "api/openapi.yaml",
    "errorCatalog": "errors/error_catalog.yaml"
  },
  "tags": ["PCI-DSS", "CoreBanking", "Invoicing"]
}
```

---

## 4. REST Ingestion API Endpoints

### 4.1 Upload Documentation Bundle (ZIP)
- **Route:** `POST /api/v1/docs/apps/{appId}/bundle`
- **Content-Type:** `multipart/form-data` or `application/zip`
- **Security:** Requires authorization. Enforces strict OWASP Zip Slip validation: any archive entry attempting directory traversal (`..`) is aborted and rejected with `ZIP_SLIP_ATTEMPT`.
- **Response:**
  ```json
  {
    "success": true,
    "chunkId": { "appId": "billing-service", "category": "runbook", "docId": "payment-timeout", "sectionId": "root" },
    "filePath": "/mnt/shared-docs/billing-service",
    "message": "Bundle applied successfully: 12 files unpacked, 28 sections indexed."
  }
  ```

### 4.2 Deposit Individual Document
- **Route:** `PUT /api/v1/docs/apps/{appId}/documents/{category}/{docId}`
- **Payload:**
  ```json
  {
    "title": "Payment Gateway Timeout",
    "content": "# Payment Gateway Timeout\n\n## Remediation\nRestart gateway pods...",
    "errorCode": "PAY_ERR_504",
    "tags": ["payment", "timeout"]
  }
  ```

### 4.3 List Applications & Query Manifests
- **Route:** `GET /api/v1/docs/apps?domain=finance`
- **Route:** `GET /api/v1/docs/apps/{appId}/manifest`

---

## 5. MCP Tools for AI Agents

| Tool Name | Purpose | Parameters |
|---|---|---|
| `list_applications` | Lists all registered services, versions, and governance tiers. | `domain` (optional), `tag` (optional) |
| `deposit_documentation` | Allows agents to deposit runbooks, error resolutions, or architecture notes. | `appId`, `category`, `title`, `content`, `docId` (optional), `errorCode` (optional), `tags` (optional) |
| `search_docs` | Hybrid search across all multi-app documentation. | `query`, `category` (optional), `limit` (optional) |
| `lookup_error_code` | Instant lookup for specific error codes (see below). | `errorCode` |
| `get_procedure` | Retrieves full markdown procedure for a chunk identifier. | `identifier` |

### Error code lookup

`lookup_error_code` and `GET /api/v1/docs/errors/{errorCode}` resolve a code against the gateway's error-code registry first. The registry holds every code a client channel returns: REST problem codes, governed SQL codes (WebSQL, REST data, MCP `query_sql`, Trino), GraphQL `extensions.code` values, MCP tool error codes, OData `error.code` values (UPPER_SNAKE, such as `INVALID_QUERY_OPTION`) and Trino protocol error names (such as `PERMISSION_DENIED`, `AUTHERIS_ROW_LIMIT`). Matching is case-insensitive.

For a registered code the answer carries the code as emitted, its fixed client message (`symptom`), the channels that return it and, for a channel-specific spelling, the code with the same meaning elsewhere (`rootCause`). When a documentation section lists the code (or its equivalent), its content becomes the `resolution` and a runbook section is linked as `runbookRef`; otherwise `sourceFile` is `error-code-registry`. A code that is not registered falls back to the documentation search alone. An architecture test keeps the registry complete for code constants and literal codes at the channel error writers.

---

## 6. Security, Zero-Trust & Fail-Closed Guardrails

1. **Zip Slip Vulnerability Defense:**
   - Validates that every extracted entry path starts with the application target directory. Traversals outside the destination directory throw a security violation without extracting any files.
2. **Path Sanitization:**
   - Identifiers (`appId`, `category`, `docId`) are validated against `^[a-zA-Z0-9_\-\.]+$` and reject traversal characters (`..`, `/`, `\`).
3. **Payload Size Guardrails:**
   - Bundles are limited to 50 MB; individual document uploads are limited to 5 MB.
4. **WORM / KMS Audit Chain:**
   - Every bundle and document deposit logs an immutable audit entry (`DOC_INGESTION_BUNDLE_APPLIED`, `DOC_INGESTION_DOCUMENT_APPLIED`).

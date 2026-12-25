# F-AI-14: MCP Schema Search (Lexical by Default, Semantic with an Embedding Model)

**Components:** [`CatalogSearchEngine.cs`](../../src/Autheris.Application/Catalog/Search/CatalogSearchEngine.cs), [`Bm25SearchIndex.cs`](../../src/Autheris.Application/Catalog/Search/Bm25SearchIndex.cs), [`VectorSearchIndex.cs`](../../src/Autheris.Application/Catalog/Search/VectorSearchIndex.cs), [`CatalogEmbeddingGeneratorFactory.cs`](../../src/Autheris.Application/Catalog/Search/CatalogEmbeddingGeneratorFactory.cs), [`CatalogSearchSnapshot.cs`](../../src/Autheris.Application/Catalog/Search/CatalogSearchSnapshot.cs), [`McpDatasetTools.cs`](../../src/Autheris.Application/Mcp/Services/McpDatasetTools.cs)

---

## 1. Overview

Large catalogs hold thousands of tables and columns. Passing whole schemas into an LLM context during MCP agent sessions overflows the context window and wastes tokens. F-AI-14 is an in-process catalog search that returns a short, authorized list of candidate tables for a query from users (REST) and AI agents (MCP `search_catalog`).

**What the default search is.** With the default configuration (`Gateway:CatalogSearch:EmbeddingProvider = None`) the search is **lexical**: Okapi BM25 over tokenized table, column and description text. It has no notion of synonyms beyond the tokenizer's normalization, so a query for "client" finds a `customer` table only if the term occurs in its metadata. A request for `mode=hybrid` or `mode=semantic` falls back to keyword ranking; each hit carries the effective mode (`keyword`).

**When the search is semantic.** Only when an embedding model is configured (`EmbeddingProvider = LocalOnnx` with a verified local ONNX model, or `Ollama` with an Ollama endpoint and model) does the engine add dense-vector similarity and fuse it with BM25 (hybrid mode), or rank by vectors alone (semantic mode).

---

## 2. Properties

- **Local by default**: the default lexical search and the `LocalOnnx` provider run in process without cloud services. `Ollama` calls a configured Ollama endpoint subject to the egress rules (`Gateway:Egress`).
- **Snapshot-based**: the index is rebuilt in the background (`RefreshSeconds`) and swapped atomically, so searches do not block on refreshes.
- **Authorized results**: hits are filtered through the caller's catalog visibility; tables the caller cannot see are not returned, and for tables with hidden columns only table-level text contributes to the score.

---

## 3. Architecture & Capabilities

```mermaid
flowchart TD
    QUERY["Agent / REST query"] --> ENGINE["CatalogSearchEngine"]
    ENGINE --> BM25["Okapi BM25 index<br/>(SmartSchemaTokenizer)"]
    ENGINE -->|"only with LocalOnnx or Ollama"| VEC["Vector index<br/>(cosine similarity)"]
    BM25 --> RRF["Reciprocal Rank Fusion (hybrid mode)"]
    VEC --> RRF
    RRF --> GRAPH["Foreign key relations of the candidates<br/>(join hints)"]
    GRAPH --> AUTHZ["Caller catalog visibility filter"]
    AUTHZ --> RESULT["Ranked candidates<br/>(score, matched columns, join hints)"]
```

### Key Capabilities

1. **Smart Schema Tokenizer (`SmartSchemaTokenizer.cs`)**: tokenizes camelCase, snake_case, kebab-case and alphanumeric identifiers and normalizes diacritics. Synonym expansion (15 built-in abbreviations such as `kna1`, `vbak`, `cust`) and about 25 English and German stop words are the defaults of `Gateway:CatalogSearch:Synonyms` (abbreviation to words, at most 1000 entries of 16 words) and `Gateway:CatalogSearch:StopWords` (at most 500); a configured value replaces the built-in list. `Gateway:CatalogSearch:GermanWordForms` (default `false`) adds a light stem of each word (`Aufträge` → `auftrag`) at index and query time, and count a partial match as a compound part when the rest of the compound consists of words of the caller-visible catalog (`Kundenauftrag` for `Auftrag`).
2. **Okapi BM25 ranker (`Bm25SearchIndex.cs`)**: inverse document frequency weighting over table and column metadata. This is the default search. Fields and weights: technical name 10, display name 8, declared search terms 8 (dbt `meta.search_terms`), tags, domain and owner display names 5, short description 3, long description 2, column names, column titles and column search terms 2, column descriptions 1. Labels of [glossary terms](../reference/glossary.md) weigh 8 on a table and 2 on a column. Owner text is the display name of the active owners only (no e-mail address or SID); a table the caller cannot see never contributes a hit or a statistic. A column-restricted table scores on its table-level fields only.
3. **Vector matching (`VectorSearchIndex.cs`)**: cosine similarity over embeddings from the configured provider (`LocalOnnxEmbeddingGenerator`, `OllamaEmbeddingGenerator`). Disabled when `EmbeddingProvider = None`.
4. **Reciprocal Rank Fusion**: in hybrid mode, fuses the BM25 and vector rankings with the constant `RrfConstantK` (default 60).

---

## 4. Usage Examples

### A. MCP Tool Invocation (`search_catalog`)

AI agents connected via the official Model Context Protocol server can invoke `search_catalog`:

**MCP Tool Call:**
```json
{
  "name": "search_catalog",
  "arguments": {
    "query": "customer sales invoices and billing items",
    "limit": 5,
    "mode": "hybrid",
    "includeJoins": true
  }
}
```

**MCP Response Payload:**
```json
{
  "total_hits": 1,
  "query": "customer sales invoices and billing items",
  "datasets": [
    {
      "table": "sales.public.invoices",
      "domain": "sales",
      "display_name": "Invoices",
      "description": "Customer invoices",
      "relevance_score": 0.0328,
      "matched_terms": ["invoices", "sales"],
      "matched_columns": ["invoice_id", "customer_id"],
      "join_relations": [
        {
          "target_table": "sales.public.customers",
          "direction": "OUTGOING",
          "join_condition": "invoices.customer_id = customers.id"
        }
      ]
    }
  ]
}
```

A semantic model is also found by its metrics: the name, label, short label, synonyms, group path and description of each metric of the model (ratio and derived metrics included) are part of its search document, weighted like column names and column descriptions. A hit on a semantic model lists the matched metrics in `matched_metrics` (REST: `matchedMetrics`), at most five, those matching the most query terms. The metric texts are read from the semantic catalog when the index is built and are never stored in the catalog; a hit appears only for a model the caller may discover.

Glossary terms, granularity and the copies of a logical table in a hit are described in [Business glossary](../reference/glossary.md#search).

`table` and `target_table` are the `domain.schema.table` dataset ids of the `search_catalog` listing; they can be passed to `describe_dataset` unchanged. `join_relations` (with `target_table`, `direction` `OUTGOING`/`INCOMING` and `join_condition`) and `recommended_next_step` are returned only with `includeJoins: true`.

---

### B. REST Search API

```bash
curl -X GET "http://localhost:8080/api/v1/catalog/search?query=invoices&limit=10&mode=hybrid" \
  -H "Authorization: Bearer <user-token>"
```

---

## 5. Configuration Example

Default (lexical search only):

```json
{
  "Gateway": {
    "CatalogSearch": {
      "EmbeddingProvider": "None",
      "RrfConstantK": 60,
      "DefaultLimit": 5,
      "WarmupOnStartup": true
    }
  }
}
```

Semantic and hybrid search with a local ONNX model:

```json
{
  "Gateway": {
    "CatalogSearch": {
      "EmbeddingProvider": "LocalOnnx",
      "ModelPath": "/models/multilingual-e5-small.onnx",
      "TokenizerPath": "/models/tokenizer.json",
      "ModelSha256": "<hex sha-256 of the model file>",
      "EmbeddingDimensions": 384
    }
  }
}
```

All keys are listed in the [Configuration Reference](../reference/configuration.md) under `Gateway:CatalogSearch`.

# ADR-014: Enterprise Model Context Protocol (MCP) Server and AI Data Guardrails

## Status
Accepted

## Context
Enterprises need to connect generative AI models and autonomous agents to relational and analytical data. Direct database queries or unprotected REST/GraphQL APIs risk leaks of PII and GDPR Art. 9 data, prompt injection and excessive LLM token costs from oversized payloads.

## Decision
We provide a native, standards-based **Model Context Protocol (MCP) server** inside the gateway:
1. **Transport:** one Streamable HTTP endpoint `/mcp`, implemented on the official MCP C# SDK (`ModelContextProtocol.AspNetCore`). It is stateless: there are no MCP sessions, and every request runs with the identity of its own HTTP request, so load balancing needs no session affinity. The stdio runner uses `McpProtocolHandler`.
2. **OAuth discovery (RFC 9728):** with Entra ID / AD FS enabled, `/.well-known/oauth-protected-resource/mcp` lists the authorization servers, and 401 responses refer to it.
3. **Dynamic tool exposure:** approved GraphQL persisted queries are translated into typed MCP tools with a formal JSON schema through `IMcpToolRegistry`. The resource template `autheris://datasets/{dataset}` returns the dataset description through the same guardrail path as `describe_dataset`.
4. **AI data guardrail engine (`IAiDataGuardrailService`):**
   - Automatic PII and GDPR Art. 9 scrubbing: e-mail addresses, IBANs and sensitive health or biometric data are masked (`[REDACTED-GDPR-ART9]`) before data reaches the LLM context window.
   - Token budgeting: estimated token size is computed and results are truncated when `MaxTokensPerCall` is exceeded.
   - Insecure modes: `danger_bypass_mcp_auth` (forbidden in production) and `warn_allow_unmasked_ai_access` for development and sandbox tests.

Tools, resources and all guardrails (ABAC, four-eyes, PII scrubbing, token budget, audit) live in the gateway services.

## Consequences
### Positive
- Known patterns of personal data are masked before a result reaches an AI model. Pattern masking is no guarantee that no personal data is sent.
- Standardized connection through the open MCP specification, without proprietary SDKs.

### Negative / Risks
- The MCP SDK transport and its protocol versions are an external dependency that must be kept current.

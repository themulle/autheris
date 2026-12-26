# Battle Card: Autheris vs. WunderGraph / Cosmo

Comprehensive competitive breakdown between **Autheris Enterprise Gateway** and **WunderGraph / Cosmo**.

---

## 🥊 Executive Comparison

| Dimension | 🚀 Autheris Enterprise Gateway | 🌐 WunderGraph / Cosmo |
|---|---|---|
| **Target Audience & Focus** | **Enterprise Security & Governance:** Central access control and audit for shared enterprise data | **Developer Experience & Web BFFs:** Focused on web frontend developers and GraphQL-to-REST stitching |
| **Audit Trails & Lineage** | **HMAC-SHA256 Hash Chain:** Append-only audit log, chain anchors (signed when a signer is configured), audit export and a report of who queried a table | **Standard Telemetry:** Prometheus metrics and OpenTelemetry traces without a tamper-evident audit log |
| **Legacy & Hybrid Identity** | **Native Kerberos, Windows AD, Service Principals, Entra ID, OIDC** with impersonation & delegation | **OIDC / JWT Only:** Limited support for legacy enterprise on-premise Active Directory and Kerberos environments |
| **Data Governance & Catalogs** | **dbt Sync:** Automatic PII detection, sensitivity levels, dynamic masking | **None:** Cosmo has no data governance catalog connectors or automated PII tagging engines |
| **Model Context Protocol (MCP)** | **First-Class AI Gateway:** Dynamic schema pruning, golden queries, token budgets, OWASP LLM01 guardrails | **Basic GraphQL Tools:** Limited agentic AI governance or token economics integration |

---

## 🏆 Key Advantages of Autheris

1. **Audit and Approval Built In:**  
   Cosmo is an excellent modern GraphQL router for web developers. It has no tamper-evident audit log, no four-eyes approval and no data-owner consents; Autheris has all three.
2. **True Air-Gapped & Sovereign Cloud Suitability:**  
   Autheris runs completely offline without phoning home or requiring SaaS control planes, making it ideal for sovereign and air-gapped environments.

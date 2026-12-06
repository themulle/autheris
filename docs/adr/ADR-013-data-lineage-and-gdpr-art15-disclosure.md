# ADR-013: Data Lineage, Downstream Consumer Analysis and GDPR Art. 15 Disclosure

## Status
Accepted

## Context
Before schema changes (for example renaming or dropping columns), data engineers must know which BI dashboards, ETL pipelines and external services depend on a source table. Art. 15(1)(c) GDPR also requires complete information about the recipients and recipient categories to whom personal data was disclosed.

## Decision
1. **Static lineage via DAG breadth-first search (`ILineageGraphStore`):** an iterative, cycle-safe search over registered downstream nodes (`Dashboard`, `Pipeline`, `ExternalService`, `Table`) that records the distance from the root.
2. **Runtime lineage from audit logs (`IAuditLogRepository`):** the static graph is combined with actual gateway queries from the HMAC-SHA256 audit log to find active consumers, frequencies and time windows.
3. **Automated risk rating (`BreakingChangeRisk`):**
   - `CRITICAL`: active dashboards or pipelines combined with high real query volume.
   - `HIGH`: dependent pipelines or dashboards without high query volume.
   - `MEDIUM`: external services or low query activity.
   - `LOW`: no active consumers or dependencies.
4. **Zero-trust e-mail masking:** contact addresses of dependent systems (`OwnerEmail`) are masked to `null` for unauthorized users.
5. **GDPR Art. 15 disclosure report:** a structured report (`getGdprDataDisclosureReport`) of recipients, recipient categories, queried columns, masking rules and purposes over a configurable time window.

## Consequences
### Positive
- Protection against unnoticed breaking changes in dashboards and data pipelines.
- GDPR information requests can be answered on demand.
- Contact data of data owners stays confidential (zero-trust column authorization).

### Negative / Risks
- Large graphs or many audit entries can lengthen query times. Mitigation: iterative search with queue and visited set, indexed audit columns (`idx_audit_target_table`, `idx_audit_actor_sid`) and configurable time windows.

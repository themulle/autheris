# F-AI-05: Human-in-the-Loop Step-Up Approval

**Components:** [`IHitLStepUpApprovalService.cs`](../../src/Autheris.Application/Mcp/Interfaces/IHitLStepUpApprovalService.cs), [`HitLStepUpApprovalService.cs`](../../src/Autheris.Application/Mcp/Services/HitLStepUpApprovalService.cs)

---

## 1. Overview & Problem Statement

When autonomous AI agents perform high-impact actions—such as requesting sensitive PII datasets, modifying operational records, or exporting confidential financial reports—fully autonomous execution introduces unacceptable compliance risks. F-AI-05 enforces Human-in-the-Loop (HitL) Step-Up Approval: sensitive queries or tool executions pause automatically, generating a step-up challenge requiring explicit authorization by a human supervisor or data owner via Slack, Teams, or ITSM.

---

## 2. Business Value

- **Human Oversight**: A person approves an operation on sensitive data before it runs, and the approval is recorded in the audit log.
- **Risk Mitigation**: Prevents unintended data leaks or unauthorized bulk mutations initiated by autonomous agents.
- **Seamless Agent Resumption**: Employs long-polling or webhook callbacks allowing the agent to suspend and resume without losing session context.

---

## 3. Architecture & Capabilities

- Policy-driven triggers based on table sensitivity (`HIGH`, `RESTRICTED`), row count thresholds, or specific GraphQL mutations.
- **One rule for every caller and channel.** A step-up table (protection class `SECRET`, or a column classified `PII_SPECIAL`, `L4_STRICTLY_CONFIDENTIAL`, `SECRET`, `RESTRICTED`, or with a sensitivity level that sets `RequiresStepUpAuth`) requires an approved, single-use ticket for every caller, whatever the token scope (agent and human tokens alike), on every read channel: REST data, OData, GraphQL (queries and table subscriptions), WebSQL (`SELECT`, `CALL`, materialization), SQL endpoints, procedures, analytics, OLAP, async query jobs, Arrow, Trino and MCP. Without a ticket the request fails with `STEP_UP_REQUIRED` and a `ticketId`; with the approved ticket (`X-Autheris-HitL-Ticket`, or `approvalTicketId` on MCP) bound to the same request it proceeds. A ticket is bound to the complete operation, not to a table: for GraphQL the normalised document, the operation name and the variable values; for SQL (WebSQL, Trino, saved queries, async jobs, materialization) the statement text, the parameters (names sorted, values type-tagged), the data source, the transport and the output form (rows, Parquet, materialization). Every other HTTP request (REST data, OData, bulk streams, change feed, Arrow and Parquet export, OLAP, procedures, metrics, data products) is bound to its method, path, query parameters and body digest, so the layers a request runs through share one approval; a body above 8 MB leaves the request unbound and every read then needs its own approval. A subscribe on a long-lived socket is its own operation. All root fields of one approved GraphQL operation are covered by that one ticket; a different document, variable value, parameter value, data source or output form needs a new approval. A satisfied approval is remembered per approval (surface, table and payload), never per table. Step-up runs after authorization, so a caller without access gets the ordinary denial and no ticket.
- **Channels that cannot complete a challenge fail closed.** The all-tables GraphQL subscription `cdc_all` cannot carry a per-event approval, so while `Gateway:HitLStepUp:Enabled` is true it drops the events of step-up tables for every caller: no row data, table name or event metadata of such a table reaches the stream, and the other tables stream as before. The table is classified per event, so a table that becomes a step-up table while the stream is open stops emitting with its next event. A subscription to a single step-up table challenges like any other read. A single-table subscription streams only the events of the table it was authorized and step-up checked for (a one-part name such as `orders` means `default.public.orders`); events of same-name tables in other sources or schemas are not delivered. Outbound CDC webhooks apply the same rule: while step-up is enabled, events of step-up tables are dropped per event for every subscription (counted as `autheris_cdc_webhook_dropped_total{reason="step_up"}` and `droppedStepUp` in the `CDC_WEBHOOK_DELIVERY_BATCH` audit, never with row data), and creating a webhook whose `filterTable` names a single step-up table answers `403 STEP_UP_REQUIRED`.
- Real-time notification dispatch via webhook to approval portals (Slack, Microsoft Teams, ServiceNow).
- Cryptographic challenge-token verification upon human approval.

---

## 4. Usage Example

```bash
# Agent calls a sensitive data retrieval tool
curl -X POST http://localhost:8080/mcp \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <agent-token>" \
  -d '{
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {
      "name": "export_customer_credit_profiles",
      "arguments": { "region": "EMEA" }
    }
  }'

# Response indicating Step-Up challenge generated:
# {
#   "jsonrpc": "2.0",
#   "id": 4,
#   "result": {
#     "status": "STEP_UP_REQUIRED",
#     "challengeId": "chal-789a-4c21",
#     "message": "Human approval required for sensitive financial dataset. Notification dispatched to Data Owner."
#   }
# }

# An approver decides the ticket (it also appears in the approver's GET /api/v1/me/inbox):
curl -X POST http://localhost:8080/api/v1/governance/hitl/tickets/chal-789a-4c21/decision \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <approver-token>" \
  -d '{ "action": "APPROVE", "totpCode": "123456" }'

# The agent then repeats the tool call with "approvalTicketId": "chal-789a-4c21" in its arguments.
```

---

## 5. Configuration Example

```json
{
  "Gateway": {
    "Mcp": {
      "StepUpApproval": {
        "Enabled": true,
        "ChallengeTtlMinutes": 15,
        "RequireHumanApprovalForHighSensitivity": true,
        "NotificationWebhookUrl": "https://itsm.corp.local/api/ai-approvals"
      }
    }
  }
}
```

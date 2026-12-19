namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;

using Autheris.Domain.Common;

/// <summary>
/// Definition of a Model Context Protocol (MCP) tool exposed to AI agents.
/// </summary>
public sealed record McpToolDefinition(
    string Name,
    string Description,
    string InputJsonSchema,
    string TargetGraphQLOperation,
    TableIdentifier? TargetTable = null
);

/// <summary>
/// Incoming tool call request from an AI agent over JSON-RPC 2.0.
/// </summary>
public sealed record McpToolCallRequest(
    string ToolName,
    string ArgumentsJson,
    string? SessionId = null,
    string? RequestId = null,
    string? ApprovalTicketId = null
);

/// <summary>
/// Result of an MCP tool execution after applying AI Data Guardrails.
/// </summary>
public sealed record McpToolCallResult(
    bool IsSuccess,
    string ContentJson,
    string? ErrorMessage = null,
    int EstimatedTokens = 0,
    bool IsMasked = false,
    bool TruncatedDueToBudget = false,
    int? ReturnedRows = null,
    bool PageSizeCapped = false
);

/// <summary>
/// Active MCP session context bound to an authenticated principal.
/// </summary>
public sealed record McpSessionContext(
    string SessionId,
    string ServicePrincipalId,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastActiveAt,
    string? UserSid = null,
    IReadOnlyList<string>? Roles = null,
    IReadOnlyList<string>? GroupSids = null,
    string? ClientIp = null,
    bool IsReadOnly = false,
    IReadOnlyDictionary<string, string>? AdditionalClaims = null,
    DateTimeOffset? GroupsExpireAt = null,
    bool GroupsDegraded = false,
    bool IsAppOnly = false,
    [property: System.Text.Json.Serialization.JsonIgnore] Autheris.Domain.Interfaces.IMcpEffectiveSwitches? EffectiveSwitches = null,
    // The identity facts the pipeline stamped on the request principal; re-stamped on the session principal. Never persisted: a session
    // restored from the store has no facts (fail closed).
    [property: System.Text.Json.Serialization.JsonIgnore] Autheris.Domain.Identity.IdentityFacts? IdentityFacts = null
)
{
    // Issue #1990: the restricted scopes the gateway marked on an admitted agent identity, and the explicit opt-out of its blueprint. Never
    // persisted: a restored session has neither, so an agent identity is restricted by the fallback (fail closed). Init-only members rather
    // than optional constructor parameters, so the constructor surface does not grow (#1858).
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<string>? AgentRestrictedScopes { get; init; }

    [System.Text.Json.Serialization.JsonIgnore]
    public bool AgentUnrestricted { get; init; }
}

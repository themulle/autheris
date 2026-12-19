namespace Autheris.Application.Audit;

using System;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Catalog.External;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Structured audit payload emitted by permission request, decision, grant, and self-grant operations.
/// Never carries data values, sample values, secrets, or raw webhook URLs.
/// </summary>
public sealed record PermissionAuditDetails(
    string Actor,
    string Subject,
    [property: JsonPropertyName("Object")] string TargetObject,
    DateTimeOffset? ValidFrom,
    DateTimeOffset? ValidTo,
    string? Justification,
    ApproverCapacity? Capacity,
    bool SelfGrant,
    Guid? RequestId,
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    PermissionAuditActorKind ActorKind = PermissionAuditActorKind.User,
    string? GrantKind = null,
    string? ErrorCode = null,
    int? ExpectedVersion = null,
    Guid? ExternalSystemId = null,
    string? ExternalReference = null,
    int? ApprovalStep = null,
    int? RequiredApprovals = null)
{
    /// <summary>The principal a deputy decided for (issue #1126); omitted when the decider acted in its own capacity.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OnBehalfOf { get; init; }

    public static PermissionAuditActorKind ResolveActorKind(SecurityPrincipalContext? context)
    {
        if (context is null)
        {
            return PermissionAuditActorKind.User;
        }

        var claims = context.Claims ?? context.Principal?.Claims;

        // Issue #1990: an agent identity is an application identity of its own kind (validated token claims only).
        if (claims is not null && AgentIdentityClaims.IsAgentIdentity(claims))
        {
            return PermissionAuditActorKind.Agent;
        }

        if (context.Principal is not null && AppOnlyPrincipal.Is(context.Principal))
        {
            return PermissionAuditActorKind.ServicePrincipal;
        }

        if (claims is not null)
        {
            var claimList = claims as System.Collections.Generic.IReadOnlyCollection<System.Security.Claims.Claim> ?? claims.ToList();
            if (claimList.Any(c => string.Equals(c.Type, "idtyp", StringComparison.OrdinalIgnoreCase) && string.Equals(c.Value, "app", StringComparison.OrdinalIgnoreCase)))
            {
                return PermissionAuditActorKind.ServicePrincipal;
            }

            if (claimList.Any(c => string.Equals(c.Type, "roles", StringComparison.OrdinalIgnoreCase) && string.Equals(c.Value, "AppRole", StringComparison.Ordinal))
                && !claimList.Any(c => Autheris.Domain.Security.TokenAccessScope.IsDelegatedScopeClaimType(c.Type)))
            {
                return PermissionAuditActorKind.ServicePrincipal;
            }
        }

        return PermissionAuditActorKind.User;
    }

    public string ToDetailsJson() => JsonSerializer.Serialize(this);
}

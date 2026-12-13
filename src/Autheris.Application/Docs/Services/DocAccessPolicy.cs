namespace Autheris.Application.Docs.Services;

using System;
using Autheris.Application.Docs.Interfaces;

/// <summary>
/// Execution context of a caller invoking document deposit or query operations.
/// </summary>
public sealed record DocCaller(
    bool IsCanonicalClusterAdmin,
    bool IsGovernanceAdmin,
    string? AuthorSid,
    bool HasSession,
    bool IsReadOnlySession);

/// <summary>
/// Resolved target writer context for a documentation deposit: an official-documentation writer (GatewayAdmin) or a writer of
/// user-authored documents (GovernanceAdmin), which are quota-accounted and never trusted as instructions.
/// </summary>
public sealed record DocWriter(bool IsOfficial, string? AuthorSid);

/// <summary>
/// Denial reason and machine code when deposit authorization fails.
/// </summary>
public sealed record DocDenial(string Reason, string Code = "FORBIDDEN");

/// <summary>
/// Single authorization policy for documentation deposit and reads, shared across REST and MCP.
/// </summary>
public static class DocAccessPolicy
{
    public static DocWriter? ResolveWriter(DocCaller caller, string appId, out DocDenial denial)
    {
        if (caller is null || !caller.HasSession)
        {
            denial = new DocDenial("Forbidden: Depositing documentation requires an active session.", "FORBIDDEN");
            return null;
        }

        if (caller.IsReadOnlySession)
        {
            denial = new DocDenial("Forbidden: Depositing documentation is not allowed in a read-only session.", "FORBIDDEN");
            return null;
        }

        if (caller.IsCanonicalClusterAdmin)
        {
            denial = null!;
            return new DocWriter(IsOfficial: true, AuthorSid: caller.AuthorSid);
        }

        if (DocumentRules.IsReservedAppId(appId))
        {
            denial = new DocDenial("Forbidden: Depositing documentation for global application requires ClusterAdmin role.", "FORBIDDEN");
            return null;
        }

        if (caller.IsGovernanceAdmin)
        {
            denial = null!;
            return new DocWriter(IsOfficial: false, AuthorSid: caller.AuthorSid);
        }

        denial = new DocDenial("Forbidden: Depositing documentation requires GovernanceAdmin or ClusterAdmin role.", "FORBIDDEN");
        return null;
    }

    /// <summary>
    /// Official documents, plus the user-authored documents for a caller with a session; a document that is hidden from discovery stays visible
    /// only to its writer (GatewayAdmin for official documents, GovernanceAdmin for user-authored ones).
    /// </summary>
    public static DocAccessScope ResolveReader(DocCaller caller) =>
        caller is null || !caller.HasSession
            ? DocAccessScope.OfficialOnly
            : DocAccessScope.ForTenant(
                hiddenOfficialVisible: !caller.IsReadOnlySession && caller.IsCanonicalClusterAdmin,
                hiddenTenantVisible: !caller.IsReadOnlySession && caller.IsGovernanceAdmin);

    /// <summary>The scope of a caller that must never see documents hidden from discovery (discovery output, linked documents).</summary>
    public static DocAccessScope ResolveDiscoveryReader() => DocAccessScope.ForTenant();
}

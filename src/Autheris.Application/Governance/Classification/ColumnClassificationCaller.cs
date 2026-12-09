namespace Autheris.Application.Governance.Classification;

using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Which kind of writer a <see cref="ColumnClassificationCaller"/> represents; the service authorizes by kind.</summary>
internal enum ColumnWriterKind
{
    Manual,
    Product,
    Proposal,
    Ingestion
}

/// <summary>
/// The writer of a column classification change. Only the factories create one, so the provenance source is always decided by the
/// caller kind and never by request input. Automated writers (product sync, ingestion) are internal factories.
/// </summary>
public sealed class ColumnClassificationCaller
{
    internal const string SystemActorPrefix = "system:";

    private ColumnClassificationCaller(
        ColumnWriterKind kind,
        string source,
        Sid actor,
        SecurityPrincipalContext? principal,
        ClassificationAdminScope scope,
        TenantId? tenant,
        bool ownSourceRemovalsOnly)
    {
        Kind = kind;
        Source = source;
        Actor = actor;
        Principal = principal;
        Scope = scope;
        Tenant = tenant;
        OwnSourceRemovalsOnly = ownSourceRemovalsOnly;
    }

    internal ColumnWriterKind Kind { get; }

    internal string Source { get; }

    internal Sid Actor { get; }

    /// <summary>The authenticated principal; null for the automated writers that need no per-column authorization.</summary>
    internal SecurityPrincipalContext? Principal { get; }

    internal ClassificationAdminScope Scope { get; }

    internal TenantId? Tenant { get; }

    internal bool OwnSourceRemovalsOnly { get; }

    /// <summary>A human principal acts: the service checks classify authority (and cluster admin for the global scope).</summary>
    internal bool RequiresAuthorization => Kind is ColumnWriterKind.Manual or ColumnWriterKind.Proposal;

    /// <summary>A manual change by an authenticated principal: ADMIN for a cluster or governance administrator, OWNER otherwise.</summary>
    public static ColumnClassificationCaller Manual(SecurityPrincipalContext principal, ClassificationAdminScope scope)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var source = principal.IsClusterAdmin || principal.HasRole(GatewayRole.GovernanceAdmin)
            ? ClassificationSource.Admin
            : ClassificationSource.Owner;
        return new ColumnClassificationCaller(ColumnWriterKind.Manual, source, principal.UserSid, principal, scope, principal.ResolvedTenant, ownSourceRemovalsOnly: false);
    }

    /// <summary>Product sync: manual rank, global scope, removes only its own rows. Product authority was checked by the product service.</summary>
    internal static ColumnClassificationCaller Product(TenantId tenant, Sid actor) =>
        new(ColumnWriterKind.Product, ClassificationSource.Owner, actor, null, ClassificationAdminScope.Global, tenant, ownSourceRemovalsOnly: true);

    /// <summary>An approved classification proposal applied by its reviewer: proposal rank, tenant scope, authorized per column.</summary>
    internal static ColumnClassificationCaller ApprovedProposal(SecurityPrincipalContext principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return new ColumnClassificationCaller(
            ColumnWriterKind.Proposal, ClassificationSource.Proposal, principal.UserSid, principal, ClassificationAdminScope.Tenant, principal.ResolvedTenant, ownSourceRemovalsOnly: false);
    }

    /// <summary>
    /// Metadata ingestion (dbt, OpenMetadata): lowest rank, global scope, removes only its own rows, skips authorization. The actor is a
    /// constant <c>system:</c> identity chosen by the sync, never derived from request data.
    /// </summary>
    internal static ColumnClassificationCaller Ingestion(string systemActor, TenantId? tenant)
    {
        if (string.IsNullOrWhiteSpace(systemActor) ||
            !systemActor.StartsWith(SystemActorPrefix, StringComparison.Ordinal) ||
            systemActor.Length == SystemActorPrefix.Length)
        {
            throw new ArgumentException("The ingestion actor must be a 'system:' identity.", nameof(systemActor));
        }

        return new ColumnClassificationCaller(
            ColumnWriterKind.Ingestion, ClassificationSource.Ingestion, new Sid(systemActor), null, ClassificationAdminScope.Global, tenant, ownSourceRemovalsOnly: true);
    }
}

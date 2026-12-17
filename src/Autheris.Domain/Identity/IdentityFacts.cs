namespace Autheris.Domain.Identity;

using System;
using System.Collections.Generic;

/// <summary>Whether a token belongs to a person or to an application.</summary>
public enum IdentitySubjectKind
{
    User,
    ServicePrincipal
}

/// <summary>
/// The typed identity facts of an authenticated caller, derived once per request from the validated token by the identity pipeline and
/// stamped on the principal (<c>IdentityFactsReader</c>). Policy code reads these facts instead of raw claims such as <c>tid</c>, <c>iss</c>, <c>scp</c> or
/// <c>azp</c>. Every fact is fail-closed: conflicting or malformed values yield <c>null</c> (or <c>false</c>), never a guess.
/// </summary>
public sealed record IdentityFacts
{
    /// <summary>
    /// The facts of a principal without a valid pipeline stamp: no realm, issuer, tenant binding, audience or client id, so no decision that
    /// needs a verified token fact can succeed.
    /// </summary>
    public static IdentityFacts Unverified { get; } = new();

    /// <summary>The realm id stamped by the identity pipeline (<c>autheris:realm</c>), if any.</summary>
    public string? RealmId { get; init; }

    /// <summary>The realm kind stamped by the identity pipeline (pipeline-issued claim only).</summary>
    public IdentityRealmKind? PipelineRealmKind { get; init; }

    /// <summary>The token issuer when every <c>iss</c> value agrees; otherwise null.</summary>
    public string? Issuer { get; init; }

    /// <summary>
    /// The Entra tenant the token is bound to: set only when every tenant-id claim carries the same non-empty GUID and the issuer is an
    /// HTTPS Entra authority URL of exactly that tenant.
    /// </summary>
    public Guid? TenantBoundEntraTenantId { get; init; }

    /// <summary>The non-blank audience values of the token.</summary>
    public IReadOnlyList<string> Audiences { get; init; } = [];

    /// <summary>True when the token marks a guest (B2B <c>acct=1</c>, an <c>#EXT#</c> UPN, or an identity provider other than the issuer tenant).</summary>
    public bool IsGuest { get; init; }

    public IdentitySubjectKind SubjectKind { get; init; } = IdentitySubjectKind.User;

    /// <summary>The client id when <c>azp</c>, <c>appid</c> and <c>client_id</c> agree (each read as a single value); otherwise null.</summary>
    public string? ClientId { get; init; }

    /// <summary>True when the client id claims disagree with each other (a trusted-client decision must then fail).</summary>
    public bool HasConflictingClientIds { get; init; }

    /// <summary>The single <c>acct</c> value (Entra member indicator: <c>0</c> member, <c>1</c> guest), if any.</summary>
    public string? AccountType { get; init; }

    /// <summary>The delegated scopes of the token (bare names as presented).</summary>
    public IReadOnlySet<string> Scopes { get; init; } = new HashSet<string>(StringComparer.Ordinal);
}

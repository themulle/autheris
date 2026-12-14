namespace Autheris.Application.Common.Interfaces;

/// <summary>
/// The stored identity of the single governance domain (table <c>governance_domain</c>, written once by the governance schema step that
/// removed the tenant dimension). <see cref="LegacyDomainId"/> is the former tenant id (or <c>default</c>). It is used only to keep
/// identities that were derived from it before the conversion stable (the semantic virtual table schema name, webhook secrets encrypted
/// with the former associated data). It is never a filter, a claim or an API field.
/// </summary>
public interface IGovernanceDomainIdentity
{
    /// <summary>The former tenant id of the deployment, or <c>default</c>.</summary>
    string LegacyDomainId { get; }
}

/// <summary>The identity of a fresh installation (no former tenant).</summary>
public sealed class DefaultGovernanceDomainIdentity : IGovernanceDomainIdentity
{
    public static readonly DefaultGovernanceDomainIdentity Instance = new();

    public string LegacyDomainId => "default";
}

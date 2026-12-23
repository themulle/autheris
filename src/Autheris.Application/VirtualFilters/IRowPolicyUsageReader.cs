namespace Autheris.Application.VirtualFilters;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>Who holds a grant that names a row policy: the subject as stored and what kind of subject it is.</summary>
public sealed record RowPolicyGrantee(string Subject, RowPolicyGranteeKind Kind);

/// <summary>The kind of a <see cref="RowPolicyGrantee"/>: a person, a group, a service principal or a role.</summary>
public enum RowPolicyGranteeKind
{
    User = 0,
    Group = 1,
    ServicePrincipal = 2,
    Role = 3
}

/// <summary>
/// Finds the grantees whose access depends on a row policy by name outside the virtual filter profiles: the active consents (row scopes and
/// write-rule row filters) and the access profiles (row scopes) that reference the policy. The change of a virtual filter changes what
/// each of them sees, which is what the self-widening check of the single approval has to cover.
/// </summary>
public interface IRowPolicyUsageReader
{
    /// <summary>
    /// The grantees of every active consent and every access profile that references <paramref name="policyName"/>. A failed lookup throws:
    /// the caller refuses the change (fail closed).
    /// </summary>
    Task<IReadOnlyList<RowPolicyGrantee>> GetGranteesAsync(string policyName, CancellationToken ct = default);
}

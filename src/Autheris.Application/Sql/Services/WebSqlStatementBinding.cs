namespace Autheris.Application.Sql.Services;

using System;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// What a finished statement was authorized under: the governance epoch at submission and a digest of the caller's groups, roles and scopes.
/// A poll that returns rows first checks both again, so a policy change or a caller with other privileges never receives a result
/// produced under the earlier ones.
/// </summary>
internal sealed record WebSqlStatementBinding(long? GovernanceEpoch, string PrincipalDigest)
{
    public static async Task<WebSqlStatementBinding> CaptureAsync(IServiceScopeFactory scopes, ClaimsPrincipal user, CancellationToken ct)
    {
        return new WebSqlStatementBinding(await CurrentEpochAsync(scopes, ct).ConfigureAwait(false), DigestOf(user));
    }

    /// <summary>True when the epoch is unchanged (or was never available at submission) and the caller's privileges are the same.</summary>
    public async Task<bool> HoldsAsync(IServiceScopeFactory scopes, ClaimsPrincipal user, CancellationToken ct)
    {
        if (!string.Equals(PrincipalDigest, DigestOf(user), StringComparison.Ordinal))
        {
            return false;
        }

        if (GovernanceEpoch is not { } captured)
        {
            return true;
        }

        return await CurrentEpochAsync(scopes, ct).ConfigureAwait(false) == captured;
    }

    private static async Task<long?> CurrentEpochAsync(IServiceScopeFactory scopes, CancellationToken ct)
    {
        using var scope = scopes.CreateScope();
        var provider = scope.ServiceProvider.GetService<GovernanceEpochProvider>();
        return provider is null ? null : await provider.GetEpochAsync(ct).ConfigureAwait(false);
    }

    private static string DigestOf(ClaimsPrincipal user)
    {
        var groups = SecurityPrincipalContext.FromPrincipal(user).GroupSids.Select(static g => g.Value).Order(StringComparer.Ordinal);
        var roles = user.GetUserRoles().Order(StringComparer.OrdinalIgnoreCase);
        var scopes = TokenAccessScope.GetScopeSet(user.Claims).Order(StringComparer.Ordinal);
        var text = $"g:{string.Join('\u001f', groups)}\u001er:{string.Join('\u001f', roles)}\u001es:{string.Join('\u001f', scopes)}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }
}

namespace Autheris.Application.Sql.Services;

using System;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Caching;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// What a statement was authorized under: the governance epoch when its execution started and a digest of the caller's groups, roles and
/// scopes. A poll that returns rows first checks both again, so a policy change or a caller with other privileges never receives a result
/// produced under the earlier ones.
/// </summary>
internal sealed class WebSqlStatementBinding(string principalDigest)
{
    private long _epoch = -1;

    public static WebSqlStatementBinding For(ClaimsPrincipal user) => new(DigestOf(user));

    /// <summary>Records the epoch the execution runs under; no provider (or no epoch) leaves the epoch unchecked.</summary>
    public async Task CaptureEpochAsync(IServiceProvider services, CancellationToken ct)
    {
        if (services.GetService<GovernanceEpochProvider>() is { } provider)
        {
            Volatile.Write(ref _epoch, await provider.GetEpochAsync(ct).ConfigureAwait(false));
        }
    }

    /// <summary>True when the caller's privileges are the same and the epoch is unchanged (or was never captured).</summary>
    public async Task<bool> HoldsAsync(IServiceProvider services, ClaimsPrincipal user, CancellationToken ct)
    {
        if (!string.Equals(principalDigest, DigestOf(user), StringComparison.Ordinal))
        {
            return false;
        }

        var captured = Volatile.Read(ref _epoch);
        if (captured < 0 || services.GetService<GovernanceEpochProvider>() is not { } provider)
        {
            return true;
        }

        return await provider.GetEpochAsync(ct).ConfigureAwait(false) == captured;
    }

    private static string DigestOf(ClaimsPrincipal user)
    {
        var context = SecurityPrincipalContext.FromPrincipal(user);
        var groups = context.GroupSids.Select(static g => g.Value).Order(StringComparer.Ordinal);
        var roles = context.Roles.Order(StringComparer.OrdinalIgnoreCase);
        var scopes = TokenAccessScope.GetScopeSet(user.Claims).Order(StringComparer.Ordinal);
        var text = $"g:{string.Join('\u001f', groups)}\u001er:{string.Join('\u001f', roles)}\u001es:{string.Join('\u001f', scopes)}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }
}

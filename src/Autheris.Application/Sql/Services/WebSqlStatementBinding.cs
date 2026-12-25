namespace Autheris.Application.Sql.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using TrinoSqlEngine.Analysis;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// What a statement was authorized under: the governance epoch when its execution started, the policy each accessed table was decided under
/// (taken from the decisions of the execution itself), and a digest of the caller's groups, roles and scopes. A poll that returns rows first
/// checks them again. The epoch is global, so a changed epoch alone does not fail the poll: every table is decided again and the rows are
/// served only while each is still allowed under a compatible policy; then the new epoch is remembered.
/// </summary>
internal sealed class WebSqlStatementBinding(string principalDigest, bool groupResolutionComplete)
{
    private long _epoch = -1;
    private readonly object _snapshotLock = new();
    private Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot>? _snapshots;
    private bool _incomplete;
    private Func<IServiceProvider, ClaimsPrincipal, CancellationToken, Task<bool>>? _repeat;
    private HashSet<TableIdentifier>? _composed;
    private IReadOnlyList<TableAccessTarget>? _referenced;

    public static WebSqlStatementBinding For(ClaimsPrincipal user) =>
        new(DigestOf(user), SecurityPrincipalContext.FromPrincipal(user).GroupResolutionStatus == GroupResolutionStatus.Complete);

    /// <summary>Records the epoch the execution runs under; no provider (or no epoch) leaves the epoch unchecked.</summary>
    public async Task CaptureEpochAsync(IServiceProvider services, CancellationToken ct)
    {
        if (services.GetService<GovernanceEpochProvider>() is { } provider)
        {
            Volatile.Write(ref _epoch, await provider.GetEpochAsync(ct).ConfigureAwait(false));
        }
    }

    /// <summary>Records the policy of every table the execution read; a statement that never reports it cannot be served after an epoch change.</summary>
    public void AddSnapshots(IReadOnlyDictionary<TableIdentifier, AsyncJobTablePolicySnapshot> snapshots, bool complete = true, IEnumerable<TableIdentifier>? composedOf = null)
    {
        lock (_snapshotLock)
        {
            _incomplete |= !complete;
            if (composedOf is not null)
            {
                _composed ??= [];
                _composed.UnionWith(composedOf);
            }

            _snapshots ??= [];
            foreach (var (table, snapshot) in snapshots)
            {
                _snapshots[table] = snapshot;
            }
        }
    }

    /// <summary>The tables the analysis found in the statement; every one of them must be covered by a reported snapshot, else the binding is incomplete. Null (not analysable) is incomplete.</summary>
    public void SetReferenced(IReadOnlyList<TableAccessTarget>? referenced)
    {
        lock (_snapshotLock)
        {
            _referenced = referenced;
        }
    }

    /// <summary>
    /// For an answer that no table policy describes (the metadata emulation reads what the caller may discover): asks the statement again after
    /// an epoch change and tells whether the stored rows are still part of the answer.
    /// </summary>
    public void SetRepeat(Func<IServiceProvider, ClaimsPrincipal, CancellationToken, Task<bool>> repeat) => Volatile.Write(ref _repeat, repeat);

    /// <summary>True when the caller's privileges are the same and the policy of every read table still holds.</summary>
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

        var current = await provider.GetEpochAsync(ct).ConfigureAwait(false);
        if (current != captured && Volatile.Read(ref _repeat) is { } repeat)
        {
            var holds = await repeat(services, user, ct).ConfigureAwait(false);
            Volatile.Write(ref _epoch, holds ? current : captured);
            return holds;
        }

        return current == captured || await DecideAgainAsync(services, user, current, ct).ConfigureAwait(false);
    }

    private async Task<bool> DecideAgainAsync(IServiceProvider services, ClaimsPrincipal user, long currentEpoch, CancellationToken ct)
    {
        KeyValuePair<TableIdentifier, AsyncJobTablePolicySnapshot>[] snapshots;
        lock (_snapshotLock)
        {
            if (_snapshots is null || _incomplete || _referenced is null || !_referenced.All(IsCovered))
            {
                return false;
            }

            snapshots = [.. _snapshots];
        }

        var context = SecurityPrincipalContext.FromPrincipal(user);
        var now = TimeProvider.System.GetUtcNow();
        if (GroupResolutionClaims.IsMarkedDegraded(user) || GroupResolutionClaims.IsExpired(user, now)
            || (groupResolutionComplete && (context.GroupResolutionStatus != GroupResolutionStatus.Complete || (context.GroupsExpireAt is { } expires && expires <= now))))
        {
            return false;
        }

        if (services.GetService<IAccessDecisionPoint>() is not { } decisionPoint || services.GetService<ITableMetadataRepository>() is not { } metadataRepository)
        {
            return false;
        }

        var stepUp = services.GetService<IHitLStepUpEnforcer>();
        try
        {
            foreach (var (table, snapshot) in snapshots)
            {
                var (meta, decision) = await TablePolicySnapshots.TryDecideReadAsync(context, table, decisionPoint, metadataRepository, ct).ConfigureAwait(false);
                if (meta is null || decision is null || !TablePolicySnapshots.IsCompatible(snapshot, decision, meta)
                    || (stepUp is not null && await stepUp.IsTableStepUpRestrictedAsync(table, decision, meta, ct).ConfigureAwait(false)))
                {
                    return false;
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }

        Volatile.Write(ref _epoch, currentEpoch);
        return true;
    }

    private bool IsCovered(TableAccessTarget target) => _snapshots!.Keys.Concat(_composed ?? Enumerable.Empty<TableIdentifier>()).Any(id =>
        string.Equals(id.TableName, target.TableName, StringComparison.OrdinalIgnoreCase)
        && (target.Schema is null || string.Equals(id.Schema, target.Schema, StringComparison.OrdinalIgnoreCase))
        && (target.Catalog is null || string.Equals(id.Domain, target.Catalog, StringComparison.OrdinalIgnoreCase)));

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

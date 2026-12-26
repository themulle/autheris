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
using Autheris.Application.Analytics;
using Autheris.Application.Analytics.Semantic;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Semantic;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Caching;
using Autheris.Application.Policy.Pdp;
using Autheris.Application.Products;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// What a stored result (a finished statement, a materialization) was authorized under: the policy each accessed table was decided under
/// (taken from the decisions of the execution itself), a digest of the caller's groups, roles and scopes, and the state of the governance data
/// when the execution started. A request for the rows checks them again: the tables are decided again as soon as anything that can change a
/// decision was written since the last check (the governance epoch, the grants and policies of a table, the row policies), and at the latest
/// after <see cref="RecheckInterval"/>, because a grant also ends without a write. The rows are served only while every table is still
/// allowed under a policy with the same values. The questions are the ones the execution asked: a semantic model is decided with the grants and
/// denials on the model and its metrics, and a data product must still have the state (definition, classes, source masks) the rows came from.
/// </summary>
internal sealed class WebSqlStatementBinding(string principalDigest, bool groupResolutionComplete)
{
    /// <summary>How long a check holds when nothing was written: a client that fetches many pages does not decide every table for each of them.</summary>
    internal static readonly TimeSpan RecheckInterval = TimeSpan.FromSeconds(5);

    private readonly object _snapshotLock = new();
    private GovernanceStamp? _start;
    private Check? _lastCheck;
    private Dictionary<TableIdentifier, AsyncJobTablePolicySnapshot>? _snapshots;
    private bool _incomplete;
    private Func<IServiceProvider, ClaimsPrincipal, CancellationToken, Task<bool>>? _repeat;
    private readonly List<SemanticModelRead> _models = [];
    private IReadOnlyList<TableAccessTarget>? _referenced;

    private sealed record Check(GovernanceStamp Stamp, long At);

    /// <summary>One decision to ask again: a table, or a semantic model over its backing table.</summary>
    private sealed record Read(TableIdentifier Table, AsyncJobTablePolicySnapshot Snapshot, SemanticModelRead? Model = null);

    public static WebSqlStatementBinding For(ClaimsPrincipal user) =>
        new(DigestOf(user), SecurityPrincipalContext.FromPrincipal(user).GroupResolutionStatus == GroupResolutionStatus.Complete);

    /// <summary>Records the state of the governance data before the execution decides anything.</summary>
    public async Task BeginAsync(IServiceProvider services, CancellationToken ct)
    {
        var stamp = await GovernanceStamp.TryReadAsync(services, ct).ConfigureAwait(false);
        Volatile.Write(ref _start, stamp);
        Volatile.Write(ref _lastCheck, stamp is null ? null : new Check(stamp, TimeOf(services).GetTimestamp()));
    }

    /// <summary>Records the policy of every table the execution read; a result without it is served only while no governance data changes at all.</summary>
    /// <param name="planned">
    /// Tables read with a decision made for a semantic model. The model is decided again for them, with its grants; the table alone would
    /// refuse a caller whose only grant is one on the model or a metric.
    /// </param>
    public void AddSnapshots(IReadOnlyDictionary<TableIdentifier, AsyncJobTablePolicySnapshot> snapshots, bool complete = true, IEnumerable<TableIdentifier>? planned = null)
    {
        lock (_snapshotLock)
        {
            _incomplete |= !complete;
            _snapshots ??= [];
            var byModel = planned?.Where(table => _models.Any(model => model.Table == table)).ToHashSet();
            foreach (var (table, snapshot) in snapshots)
            {
                if (byModel?.Contains(table) != true)
                {
                    _snapshots[table] = snapshot;
                }
            }
        }
    }

    /// <summary>Records the semantic models a query of the execution was decided for.</summary>
    public void AddModels(IReadOnlyList<SemanticModelRead> models)
    {
        lock (_snapshotLock)
        {
            _snapshots ??= [];
            _models.AddRange(models);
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
    /// any write to the governance data and tells whether the stored rows are still part of the answer.
    /// </summary>
    public void SetRepeat(Func<IServiceProvider, ClaimsPrincipal, CancellationToken, Task<bool>> repeat) => Volatile.Write(ref _repeat, repeat);

    /// <summary>True when the caller's privileges are the same and the policy of every read table still holds.</summary>
    public async Task<bool> HoldsAsync(IServiceProvider services, ClaimsPrincipal user, CancellationToken ct)
    {
        if (!string.Equals(principalDigest, DigestOf(user), StringComparison.Ordinal))
        {
            return false;
        }

        if (services.GetService<GovernanceEpochProvider>() is null)
        {
            return true; // a host without governance data has no policy that could change
        }

        // Read before the decisions: a write during them is seen by the next check.
        var stamp = await GovernanceStamp.TryReadAsync(services, ct).ConfigureAwait(false);
        if (Volatile.Read(ref _repeat) is { } repeat)
        {
            return await AnswersTheSameAsync(repeat, services, user, stamp, ct).ConfigureAwait(false);
        }

        var (reads, complete) = Reads();
        if (!complete && !(Volatile.Read(ref _start) is { } start && stamp is not null && start.IsUnchanged(stamp, services, tables: null)))
        {
            return false; // a table whose policy is not known cannot be decided again
        }

        if (!complete && reads.Count == 0)
        {
            return true; // procedure calls: there is no table to decide
        }

        var time = TimeOf(services);
        var last = Volatile.Read(ref _lastCheck);
        var unchanged = last is not null && stamp is not null && last.Stamp.IsUnchanged(stamp, services, reads.Select(static r => r.Table));

        // The denials on a model or a metric and the classes of the base columns of a product are written under other names than the read tables.
        var dependsOnOtherNames = reads.Any(static r => r.Model is not null || ProductSource.IsProductSource(r.Table.Domain));
        if (unchanged && (!dependsOnOtherNames || last!.Stamp.IsUnchanged(stamp!, services, tables: null)) && time.GetElapsedTime(last!.At) < RecheckInterval)
        {
            return true;
        }

        var checkedAt = time.GetTimestamp();
        if (!await DecideAgainAsync(services, user, reads, governanceChanged: !unchanged, ct).ConfigureAwait(false))
        {
            return false;
        }

        Volatile.Write(ref _lastCheck, stamp is null ? null : new Check(stamp, checkedAt));
        return true;
    }

    /// <summary>
    /// A metadata answer: the statement is asked again after any write to the governance data and at the latest after
    /// <see cref="RecheckInterval"/>, because a grant also ends without a write.
    /// </summary>
    private async Task<bool> AnswersTheSameAsync(
        Func<IServiceProvider, ClaimsPrincipal, CancellationToken, Task<bool>> repeat, IServiceProvider services, ClaimsPrincipal user, GovernanceStamp? stamp, CancellationToken ct)
    {
        var time = TimeOf(services);
        if (stamp is not null && Volatile.Read(ref _lastCheck) is { } last && last.Stamp.IsUnchanged(stamp, services, tables: null)
            && time.GetElapsedTime(last.At) < RecheckInterval)
        {
            return true;
        }

        // The stamp was read before the repeat: a write during it is seen by the next check.
        var checkedAt = time.GetTimestamp();
        if (!await repeat(services, user, ct).ConfigureAwait(false))
        {
            return false;
        }

        Volatile.Write(ref _lastCheck, stamp is null ? null : new Check(stamp, checkedAt));
        return true;
    }

    private static TimeProvider TimeOf(IServiceProvider services) => services.GetService<TimeProvider>() ?? TimeProvider.System;

    /// <summary>The recorded decisions, and whether every table of the statement has one.</summary>
    private (IReadOnlyList<Read> Known, bool Complete) Reads()
    {
        lock (_snapshotLock)
        {
            return _snapshots is null
                ? ([], false)
                : ([.. _snapshots.Select(static s => new Read(s.Key, s.Value)), .. _models.Select(static m => new Read(m.Table, m.Snapshot, m))], !_incomplete && _referenced is not null && _referenced.All(IsCovered));
        }
    }

    /// <param name="governanceChanged">
    /// A table that needs a step-up approval was approved for the execution; only a change can have made another one need it.
    /// </param>
    private async Task<bool> DecideAgainAsync(
        IServiceProvider services, ClaimsPrincipal user, IReadOnlyList<Read> reads, bool governanceChanged, CancellationToken ct)
    {
        var context = SecurityPrincipalContext.FromPrincipal(user);
        var now = TimeOf(services).GetUtcNow();
        if (GroupResolutionClaims.IsMarkedDegraded(user) || GroupResolutionClaims.IsExpired(user, now)
            || (groupResolutionComplete && (context.GroupResolutionStatus != GroupResolutionStatus.Complete || (context.GroupsExpireAt is { } expires && expires <= now))))
        {
            return false;
        }

        if (services.GetService<IAccessDecisionPoint>() is not { } decisionPoint || services.GetService<ITableMetadataRepository>() is not { } metadataRepository)
        {
            return false;
        }

        var stepUp = governanceChanged ? services.GetService<IHitLStepUpEnforcer>() : null;
        try
        {
            foreach (var (table, snapshot, model) in reads)
            {
                var meta = await TablePolicySnapshots.TryGetActiveAsync(table, metadataRepository, ct).ConfigureAwait(false);
                var decision = meta is null ? null : model is null
                    ? await decisionPoint.DecideAsync(new AccessRequest(context, meta, AccessOperation.Read, AccessTransport.WebSql), ct).ConfigureAwait(false)
                    : await model.DecideAsync(services, user, meta, ct).ConfigureAwait(false);
                if (meta is null || decision is null || !TablePolicySnapshots.IsCompatible(snapshot, decision, meta)
                    || (ProductSource.IsProductSource(table.Domain) && !await ProductResultBinding.IsCurrentAsync(services, table, decision.ProductBinding, ct).ConfigureAwait(false))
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

        return true;
    }

    /// <summary>
    /// A statement names a data product as <c>products.schema.name</c>, a semantic model as <c>semantic.model</c> and all of them as
    /// <c>semantic.metrics</c>; the policies are recorded under the catalog identities. The semantic layer reports every model it read.
    /// </summary>
    private bool IsCovered(TableAccessTarget target)
    {
        var (catalog, schema, table) = (target.Catalog, target.Schema, target.TableName);
        if (_models.Count > 0 && (IsSemantic(schema) || IsSemantic(catalog))
            && (string.Equals(table, SemanticWebSqlParser.UnifiedMetricsTable, StringComparison.OrdinalIgnoreCase)
                || _models.Any(read => string.Equals(read.Model, table, StringComparison.OrdinalIgnoreCase))))
        {
            return true;
        }

        if (TableIdentifier.TryCreate(catalog, schema, table, out var named))
        {
            var identity = CatalogObjectNames.Expand(named);
            (catalog, schema, table) = (identity.Domain, identity.Schema, identity.TableName);
        }

        return _snapshots!.Keys.Any(id =>
            string.Equals(id.TableName, table, StringComparison.OrdinalIgnoreCase)
            && (schema is null || string.Equals(id.Schema, schema, StringComparison.OrdinalIgnoreCase))
            && (catalog is null || string.Equals(id.Domain, catalog, StringComparison.OrdinalIgnoreCase)));
    }

    private static bool IsSemantic(string? name) => string.Equals(name, SemanticVirtualTables.Domain, StringComparison.OrdinalIgnoreCase);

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

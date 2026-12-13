namespace Autheris.Application.Policy.Services;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;

public sealed class NullConsentCacheService : IConsentCacheService
{
    public static readonly NullConsentCacheService Instance = new();

    public Task<TableAccessDecision?> GetCachedDecisionAsync(Sid userSid, TableIdentifier table, string? contextHash = null, CancellationToken ct = default)
        => Task.FromResult<TableAccessDecision?>(null);

    public Task<IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>> GetCachedDecisionsAsync(
        Sid userSid,
        IReadOnlyList<TableIdentifier> tables,
        string? contextHash = null,
        CancellationToken ct = default)
    {
        var result = new Dictionary<TableIdentifier, TableAccessDecision?>();
        foreach (var t in tables)
        {
            result[t] = null;
        }
        return Task.FromResult<IReadOnlyDictionary<TableIdentifier, TableAccessDecision?>>(result);
    }

    public Task SetCachedDecisionAsync(Sid userSid, TableIdentifier table, TableAccessDecision decision, TimeSpan ttl, string? contextHash = null, CancellationToken ct = default)
        => Task.CompletedTask;

    public Task SetCachedDecisionAsync(Sid userSid, TableIdentifier table, TableAccessDecision decision, TimeSpan ttl, string? contextHash, ConsentCacheLoadSnapshot? snapshot, CancellationToken ct = default)
        => Task.CompletedTask;

    public Task<ConsentCacheLoadSnapshot?> GetLoadSnapshotAsync(TableIdentifier table, CancellationToken ct = default)
        => Task.FromResult<ConsentCacheLoadSnapshot?>(null);

    public Task ClearL1CacheAsync(CancellationToken ct = default)
        => Task.CompletedTask;
}

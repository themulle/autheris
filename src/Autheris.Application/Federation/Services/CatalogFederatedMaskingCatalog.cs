namespace Autheris.Application.Federation.Services;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.Extensions.Options;

/// <summary>
/// SR-L-12: Derives federated masking classifications from the governance catalog. Columns that are sensitive or carry a masking rule in
/// the column policy of the decision point (global and local scope) are mapped by normalized column name. The map is cached for a short TTL.
/// </summary>
public sealed class CatalogFederatedMaskingCatalog : IFederatedMaskingCatalog
{
    private static readonly MaskingRule RedactRule = new() { RuleType = "REDACT", Replacement = "[REDACTED]" };

    private const int PolicyPageSize = 500;

    private readonly ITableMetadataRepository _repository;
    private readonly IOptions<GatewayOptions> _options;
    private readonly EffectiveColumnClassificationReader _classifications;
    private readonly TimeProvider _time;
    private volatile CachedMap? _cache;

    private sealed record CachedMap(IReadOnlyDictionary<string, MaskingRule> Map, DateTimeOffset LoadedAt, Autheris.Application.Catalog.CatalogVersion Version);

    public CatalogFederatedMaskingCatalog(ITableMetadataRepository repository, IOptions<GatewayOptions> options, EffectiveColumnClassificationReader classifications, TimeProvider? time = null)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _classifications = classifications ?? throw new ArgumentNullException(nameof(classifications));
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Drops the cached classifications so a masking rule change applies immediately.</summary>
    public void Invalidate() => _cache = null;

    public async ValueTask<IReadOnlyDictionary<string, MaskingRule>> GetClassificationsAsync(CancellationToken ct = default)
    {
        var ttl = TimeSpan.FromSeconds(Math.Max(0, _options.Value.Federation.CatalogMaskingCacheSeconds));
        var now = _time.GetUtcNow();
        // Every catalog write (so every masking rule write) bumps the persisted catalog version: a changed version drops the cached map.
        var version = await _repository.GetCatalogVersionAsync(ct).ConfigureAwait(false);
        if (_cache is { } entry && now - entry.LoadedAt < ttl && entry.Version == version)
        {
            return entry.Map;
        }

        var tables = await CatalogTablePageReader.ReadAllAsync(
            _repository,
            new CatalogTableQuery(IncludeInactive: false),
            static t => t.Table.IsActive,
            ct: ct).ConfigureAwait(false);
        var map = new Dictionary<string, MaskingRule>(StringComparer.Ordinal);
        var policies = new List<EffectiveColumnPolicy>(tables.Count);
        foreach (var page in tables.Chunk(PolicyPageSize))
        {
            policies.AddRange(await _classifications.ReadPoliciesAsync(page, ct).ConfigureAwait(false));
        }

        foreach (var (stored, policy) in tables.Zip(policies))
        {
            var table = policy.ApplyTo(stored);
            foreach (var column in table.Columns)
            {
                var hasRule = table.ColumnMaskingRules.TryGetValue(column.ColumnName, out var rule);
                if (!ClassificationMetadata.IsColumnSensitive(table, column))
                {
                    continue;
                }

                var key = FederatedFieldName.Normalize(column.ColumnName);
                if (key.Length == 0) continue;

                // The same column name on several tables resolves to the strictest rule, whatever the load order.
                var candidate = hasRule && rule != null ? rule : RedactRule;
                if (!map.TryGetValue(key, out var current) ||
                    CatalogGovernanceRatchet.MaskingRuleStrength(candidate) > CatalogGovernanceRatchet.MaskingRuleStrength(current))
                {
                    map[key] = candidate;
                }
            }
        }

        _cache = new CachedMap(map, now, version);
        return map;
    }
}

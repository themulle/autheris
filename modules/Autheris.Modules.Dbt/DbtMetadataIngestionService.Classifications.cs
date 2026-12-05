namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Tenancy;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class DbtMetadataIngestionService
{
    private const int MaxDeprecationWarningsReported = 100;

    private readonly IClassificationRepository? _classificationRepository;
    private readonly IGovernanceDomainRepository? _governanceDomainRepository;
    private readonly Autheris.Application.Governance.Caching.IGovernanceCacheInvalidator? _governanceCacheInvalidator;

    private sealed class LegacyProtectionDeprecationCollector
    {
        private readonly Dictionary<string, (ProtectionClass Canonical, int Count)> _tokenCounts = new(StringComparer.OrdinalIgnoreCase);

        public List<string> Warnings { get; } = [];
        public int TotalCount { get; private set; }
        public bool IsTruncated => TotalCount > Warnings.Count;

        public void Record(string targetLabel, IReadOnlyList<DbtLegacyProtectionMapping> mappings)
        {
            foreach (var mapping in mappings)
            {
                TotalCount++;
                var key = mapping.LegacyToken.ToLowerInvariant();
                if (_tokenCounts.TryGetValue(key, out var existing))
                {
                    _tokenCounts[key] = (mapping.MappedProtectionClass, existing.Count + 1);
                }
                else
                {
                    _tokenCounts[key] = (mapping.MappedProtectionClass, 1);
                }

                if (Warnings.Count < MaxDeprecationWarningsReported)
                {
                    Warnings.Add($"dbt table '{targetLabel}': {IngestionClassificationMapper.FormatLegacyProtectionDeprecationWarning(mapping.LegacyToken, mapping.MappedProtectionClass)}");
                }
            }
        }

        public void FlushLogsAndWarnings(ILogger logger, List<string> syncWarnings)
        {
            if (TotalCount == 0)
            {
                return;
            }

            foreach (var (token, (canonical, count)) in _tokenCounts.OrderBy(static kv => kv.Key, StringComparer.Ordinal))
            {
                logger.LogWarning(
                    "dbt sync mapped deprecated legacy protection class '{LegacyToken}' to {Canonical} ({CanonicalPascal}) on {OccurrenceCount} object(s); migrate dbt metadata to the canonical protection class.",
                    token,
                    canonical.ToCanonicalName(),
                    canonical.ToString(),
                    count);
            }

            syncWarnings.AddRange(Warnings);
            if (IsTruncated)
            {
                syncWarnings.Add(
                    $"dbt sync recorded {TotalCount} deprecated legacy protection class usage(s); showing first {Warnings.Count}. Migrate dbt metadata to canonical Four House Classes (Public, Internal, Confidential, Secret).");
            }
        }
    }

    private async Task SyncProtectionClassesAsync(
        IReadOnlyList<(TableMetadata Metadata, DbtModelDefinition Model)> items,
        TenantId fallbackTenant,
        List<string> warnings,
        bool dryRun,
        bool allowLegacyProtectionPrefixes,
        LegacyProtectionDeprecationCollector deprecationCollector,
        CancellationToken ct)
    {
        if (items.Count == 0) return;
        if (_governanceDomainRepository is null && !allowLegacyProtectionPrefixes) return;

        IReadOnlySet<string> activeCategoryCodes = _classificationRepository is not null
            ? await IngestionClassificationMapper.LoadActiveCodesAsync(_classificationRepository, ct).ConfigureAwait(false)
            : new HashSet<string>(ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions.Keys, StringComparer.OrdinalIgnoreCase);

        if (_governanceDomainRepository is null)
        {
            foreach (var (metadata, model) in items)
            {
                var tableResult = IngestionClassificationMapper.MapDbtProtection(model.Meta, allowLegacyProtectionPrefixes: true, activeCategoryCodes);
                if (tableResult.LegacyMappings.Count > 0)
                {
                    deprecationCollector.Record(metadata.Identifier.ToString(), tableResult.LegacyMappings);
                }

                foreach (var col in metadata.Columns)
                {
                    var colResult = IngestionClassificationMapper.MapDbtProtection(col.Meta, allowLegacyProtectionPrefixes: true, activeCategoryCodes);
                    if (colResult.LegacyMappings.Count > 0)
                    {
                        deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", colResult.LegacyMappings);
                    }
                    else if (model.Columns.TryGetValue(col.ColumnName, out var incomingCol))
                    {
                        var incomingResult = IngestionClassificationMapper.MapDbtProtection(incomingCol.Meta, allowLegacyProtectionPrefixes: true, activeCategoryCodes);
                        if (incomingResult.LegacyMappings.Count > 0)
                        {
                            deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", incomingResult.LegacyMappings);
                        }
                    }
                }
            }

            return;
        }

        var actor = new Sid("system:dbt-sync");
        HashSet<string>? mutatedTenants = null;

        foreach (var (metadata, model) in items)
        {
            if (metadata.Table.Id == Guid.Empty) continue;

            var tenant = !string.IsNullOrWhiteSpace(metadata.OwnerTenantId) &&
                         TenantId.TryParse(metadata.OwnerTenantId, out var parsedOwner)
                ? parsedOwner
                : (!string.IsNullOrWhiteSpace(fallbackTenant.Value)
                    ? fallbackTenant
                    : TenantResolver.EffectiveDefaultOf(_gatewayOptions?.Value.Tenancy) ?? fallbackTenant);

            if (string.IsNullOrWhiteSpace(tenant.Value)) continue;

            var (storedTable, storedCols) = await _governanceDomainRepository.GetProtectionAsync(tenant, metadata.Table.Id, ct).ConfigureAwait(false);
            var tableMutated = false;

            // 1. Table-level ProtectionClass (Axis 1: public / internal / confidential / secret)
            var tableProtResult = IngestionClassificationMapper.MapDbtProtection(model.Meta, allowLegacyProtectionPrefixes, activeCategoryCodes);
            var incomingTableClass = tableProtResult.ProtectionClass;
            var tableUnknown = tableProtResult.Unknown;
            if (tableProtResult.LegacyMappings.Count > 0)
            {
                deprecationCollector.Record(metadata.Identifier.ToString(), tableProtResult.LegacyMappings);
            }

            // Intended: an unknown token (including a numbered prefix without the legacy opt-in) fails closed to Confidential and is reported,
            // never widened to Public or Internal. Without the opt-in a token such as 4_secret therefore becomes Confidential plus this warning.
            if (tableUnknown.Count > 0)
            {
                var warning = $"dbt table '{metadata.Identifier}': unknown protection class(es) [{string.Join(", ", tableUnknown)}] rejected (fail-closed to CONFIDENTIAL).";
                _logger.LogWarning("{Warning}", warning);
                warnings.Add(warning);
            }

            if (incomingTableClass is { } targetTableClass)
            {
                // Intended: dbt is the source of truth for protection classes, so a sync may lower a class below Secret without a cluster admin.
                // Only leaving Secret is blocked (it needs Data Governance approval); this guard applies to every caller.
                if (storedTable?.Class == ProtectionClass.Secret && targetTableClass < ProtectionClass.Secret)
                {
                    var warning = $"dbt table '{metadata.Identifier}': cannot downgrade protection class from SECRET to {targetTableClass.ToCanonicalName()} via dbt sync; explicit Data Governance/Security approval required.";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                }
                else if (storedTable?.Class != targetTableClass && !dryRun)
                {
                    await _governanceDomainRepository.SetTableProtectionAsync(
                        tenant,
                        metadata.Table.Id,
                        new ObjectProtection(targetTableClass, storedTable?.MaskCategory),
                        clearColumns: null,
                        actor,
                        ct).ConfigureAwait(false);
                    tableMutated = true;
                }
            }

            // 2. Column-level ProtectionClass overrides (Axis 1)
            foreach (var col in metadata.Columns)
            {
                var colProtResult = IngestionClassificationMapper.MapDbtProtection(col.Meta, allowLegacyProtectionPrefixes, activeCategoryCodes);
                var incomingColClass = colProtResult.ProtectionClass;
                var colUnknown = colProtResult.Unknown;
                if (colProtResult.LegacyMappings.Count > 0)
                {
                    deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", colProtResult.LegacyMappings);
                }
                else if (allowLegacyProtectionPrefixes && model.Columns.TryGetValue(col.ColumnName, out var incomingCol))
                {
                    var incomingResult = IngestionClassificationMapper.MapDbtProtection(incomingCol.Meta, allowLegacyProtectionPrefixes: true, activeCategoryCodes);
                    if (incomingResult.LegacyMappings.Count > 0)
                    {
                        deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", incomingResult.LegacyMappings);
                    }
                }

                if (colUnknown.Count > 0 && (_classificationRepository is null || (!col.Meta.ContainsKey("classification") && !col.Meta.ContainsKey("classifications"))))
                {
                    var warning = $"dbt table '{metadata.Identifier}.{col.ColumnName}': unknown protection class(es) [{string.Join(", ", colUnknown)}] rejected (fail-closed to CONFIDENTIAL).";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                }

                storedCols.TryGetValue(col.ColumnName, out var storedCol);

                if (incomingColClass is { } targetColClass)
                {
                    // Intended: same rule as the table class. Lowering below Secret is allowed for any caller, leaving Secret is not.
                    if (storedCol?.Class == ProtectionClass.Secret && targetColClass < ProtectionClass.Secret)
                    {
                        var warning = $"dbt table '{metadata.Identifier}.{col.ColumnName}': cannot downgrade protection class from SECRET to {targetColClass.ToCanonicalName()} via dbt sync; explicit Data Governance/Security approval required.";
                        _logger.LogWarning("{Warning}", warning);
                        warnings.Add(warning);
                    }
                    else if (storedCol?.Class != targetColClass && !dryRun)
                    {
                        await _governanceDomainRepository.SetProtectionAsync(
                            tenant,
                            metadata.Table.Id,
                            col.ColumnName,
                            new ObjectProtection(targetColClass, storedCol?.MaskCategory),
                            actor,
                            ct).ConfigureAwait(false);
                        tableMutated = true;
                    }
                }
                else if (storedCol?.Class is { } existingColClass && existingColClass < ProtectionClass.Secret && !dryRun)
                {
                    // Intended: a column override the manifest no longer declares is cleared for any caller, so the table default applies again.
                    await _governanceDomainRepository.SetProtectionAsync(
                        tenant,
                        metadata.Table.Id,
                        col.ColumnName,
                        new ObjectProtection(null, storedCol.MaskCategory),
                        actor,
                        ct).ConfigureAwait(false);
                    tableMutated = true;
                }
            }

            if (tableMutated)
            {
                mutatedTenants ??= new HashSet<string>(StringComparer.Ordinal);
                mutatedTenants.Add(tenant.Value);
            }
        }

        if (mutatedTenants is not null && _governanceCacheInvalidator is not null)
        {
            foreach (var mutatedTenant in mutatedTenants)
            {
                _governanceCacheInvalidator.InvalidateTenant(mutatedTenant);
            }
        }
    }

    private async Task SyncColumnClassificationsAsync(
        IReadOnlyList<TableMetadata> tables,
        List<string> warnings,
        List<DbtRemovedColumnClassification> removedClassifications,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        bool allowRelaxation,
        IReadOnlyDictionary<string, int> codeRanks,
        bool dryRun,
        bool allowLegacyProtectionPrefixes,
        CancellationToken ct)
    {
        if (_classificationRepository is null || tables.Count == 0) return;
        var activeCodes = new HashSet<string>(codeRanks.Keys, StringComparer.OrdinalIgnoreCase);
        var now = _timeProvider.GetUtcNow();
        var removedForCol = new List<string>();
        var suppressedForCol = new List<string>();
        foreach (var metadata in tables)
        {
            foreach (var col in metadata.Columns)
            {
                removedForCol.Clear();
                suppressedForCol.Clear();
                var (codes, unknown) = IngestionClassificationMapper.MapDbtMeta(col.Meta, activeCodes, allowLegacyProtectionPrefixes);
                await IngestionClassificationMapper.SyncColumnAsync(
                    _classificationRepository,
                    "dbt table",
                    $"{metadata.Identifier}.{col.ColumnName}",
                    col.Id,
                    codes,
                    unknown,
                    "system:dbt-sync",
                    now,
                    warnings,
                    _logger,
                    ct,
                    dryRun: dryRun,
                    removedCodes: removedForCol,
                    allowRelaxation: allowRelaxation,
                    codeRanks: codeRanks,
                    suppressedCodes: suppressedForCol).ConfigureAwait(false);

                foreach (var code in removedForCol)
                {
                    removedClassifications.Add(new DbtRemovedColumnClassification(
                        metadata.Identifier,
                        col.ColumnName,
                        code,
                        IngestionClassificationMapper.IngestionSource));
                }

                foreach (var code in suppressedForCol)
                {
                    suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                        metadata.Identifier,
                        $"{col.ColumnName}.classification",
                        $"Stored classification '{code}' cannot be removed or lowered via manifest sync."));
                }
            }
        }
    }
}

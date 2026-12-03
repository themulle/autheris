namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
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
    private readonly IClassificationRepository? _classificationRepository;
    private readonly IGovernanceDomainRepository? _governanceDomainRepository;
    private readonly Autheris.Application.Governance.Caching.IGovernanceCacheInvalidator? _governanceCacheInvalidator;

    private async Task SyncProtectionClassesAsync(
        IReadOnlyList<(TableMetadata Metadata, IReadOnlyDictionary<string, string>? TableMeta)> items,
        TenantId fallbackTenant,
        List<string> warnings,
        bool dryRun,
        CancellationToken ct)
    {
        if (_governanceDomainRepository is null || items.Count == 0) return;

        IReadOnlySet<string> activeCategoryCodes = _classificationRepository is not null
            ? await IngestionClassificationMapper.LoadActiveCodesAsync(_classificationRepository, ct).ConfigureAwait(false)
            : new HashSet<string>(ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions.Keys, StringComparer.OrdinalIgnoreCase);

        var actor = new Sid("system:dbt-sync");
        HashSet<string>? mutatedTenants = null;

        foreach (var (metadata, tableMeta) in items)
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
            var (incomingTableClass, tableUnknown) = IngestionClassificationMapper.MapDbtProtection(tableMeta);
            if (tableUnknown.Count > 0)
            {
                var warning = $"dbt table '{metadata.Identifier}': unknown protection class(es) [{string.Join(", ", tableUnknown)}] rejected (fail-closed to CONFIDENTIAL).";
                _logger.LogWarning("{Warning}", warning);
                warnings.Add(warning);
            }

            if (incomingTableClass is { } targetTableClass)
            {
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
                var (incomingColClass, colUnknown) = IngestionClassificationMapper.MapDbtProtection(col.Meta, activeCategoryCodes);
                if (colUnknown.Count > 0 && _classificationRepository is null)
                {
                    var warning = $"dbt table '{metadata.Identifier}.{col.ColumnName}': unknown protection class(es) [{string.Join(", ", colUnknown)}] rejected (fail-closed to CONFIDENTIAL).";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                }

                storedCols.TryGetValue(col.ColumnName, out var storedCol);

                if (incomingColClass is { } targetColClass)
                {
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
                    // Dropped non-SECRET column protection override: dbt is SSoT, clear override so table/container default applies.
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
                var (codes, unknown) = IngestionClassificationMapper.MapDbtMeta(col.Meta, activeCodes);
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

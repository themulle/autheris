namespace Autheris.Modules.Dbt;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Tenancy;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed partial class DbtMetadataIngestionService
{
    private const int MaxDeprecationWarningsReported = 100;

    private const string IngestionActor = "system:dbt-sync";

    private readonly IClassificationRepository? _classificationRepository;
    private readonly IColumnClassificationService? _columnClassification;
    private readonly IGovernanceDomainRepository? _governanceDomainRepository;
    private readonly Autheris.Application.Governance.Domains.GovernanceDomainService? _governanceDomainService;
    private readonly Autheris.Application.Governance.Caching.IGovernanceCacheInvalidator? _governanceCacheInvalidator;

    /// <summary>A column protection change planned by the protection pass; it is applied together with the column's codes in one service call.</summary>
    private sealed record PendingColumnProtection(TableMetadata Metadata, TableColumn Column, TenantId Tenant, ProtectionEdit Edit);

    /// <summary>State of the column classification part of one sync run.</summary>
    private sealed class ColumnSyncRun
    {
        public List<PendingColumnProtection> Protections { get; } = [];

        public int SkippedByPrecedence { get; set; }

        public bool ServiceMissingReported { get; set; }

        public bool TableServiceMissingReported { get; set; }
    }

    private TenantId ResolveIngestionTenant(TableMetadata metadata, TenantId fallbackTenant) =>
        !string.IsNullOrWhiteSpace(metadata.OwnerTenantId) && TenantId.TryParse(metadata.OwnerTenantId, out var parsedOwner)
            ? parsedOwner
            : (!string.IsNullOrWhiteSpace(fallbackTenant.Value)
                ? fallbackTenant
                : TenantResolver.EffectiveDefaultOf(_gatewayOptions?.Value.Tenancy) ?? fallbackTenant);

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
        LegacyProtectionDeprecationCollector deprecationCollector,
        ColumnSyncRun run,
        CancellationToken ct)
    {
        if (items.Count == 0) return;

        IReadOnlySet<string> activeCategoryCodes = _classificationRepository is not null
            ? await IngestionClassificationMapper.LoadActiveCodesAsync(_classificationRepository, ct).ConfigureAwait(false)
            : new HashSet<string>(ClassificationAccessResolver.BuiltInCatalog(ClassificationScopes.Global).Definitions.Keys, StringComparer.OrdinalIgnoreCase);

        if (_governanceDomainRepository is null)
        {
            foreach (var (metadata, model) in items)
            {
                var tableResult = IngestionClassificationMapper.MapDbtProtection(model.Meta, activeCategoryCodes);
                if (tableResult.LegacyMappings.Count > 0)
                {
                    deprecationCollector.Record(metadata.Identifier.ToString(), tableResult.LegacyMappings);
                }

                foreach (var col in metadata.Columns)
                {
                    var colResult = IngestionClassificationMapper.MapDbtProtection(col.Meta, activeCategoryCodes);
                    if (colResult.LegacyMappings.Count > 0)
                    {
                        deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", colResult.LegacyMappings);
                    }
                    else if (model.Columns.TryGetValue(col.ColumnName, out var incomingCol))
                    {
                        var incomingResult = IngestionClassificationMapper.MapDbtProtection(incomingCol.Meta, activeCategoryCodes);
                        if (incomingResult.LegacyMappings.Count > 0)
                        {
                            deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", incomingResult.LegacyMappings);
                        }
                    }
                }
            }

            return;
        }

        HashSet<string>? mutatedTenants = null;

        foreach (var (metadata, model) in items)
        {
            if (metadata.Table.Id == Guid.Empty) continue;

            var tenant = ResolveIngestionTenant(metadata, fallbackTenant);

            if (string.IsNullOrWhiteSpace(tenant.Value)) continue;

            var (storedTable, storedCols) = await _governanceDomainRepository.GetProtectionAsync(tenant, metadata.Table.Id, ct).ConfigureAwait(false);
            var tableMutated = false;

            // 1. Table-level ProtectionClass (Axis 1: public / internal / confidential / secret)
            var tableProtResult = IngestionClassificationMapper.MapDbtProtection(model.Meta, activeCategoryCodes);
            var incomingTableClass = tableProtResult.ProtectionClass;
            var tableUnknown = tableProtResult.Unknown;
            if (tableProtResult.LegacyMappings.Count > 0)
            {
                deprecationCollector.Record(metadata.Identifier.ToString(), tableProtResult.LegacyMappings);
            }

            // Intended: the deprecated numbered prefixes (1_public .. 4_secret) are always mapped and reported as a deprecation.
            // Any other unknown token (for example 5_foo, 02_internal or 2-internal) fails closed to Confidential and is reported, never widened to Public or Internal.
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
                else if (storedTable?.Class != targetTableClass)
                {
                    tableMutated = await WriteTableProtectionAsync(
                        metadata, tenant, targetTableClass, storedTable?.MaskCategory, warnings, dryRun, run, ct).ConfigureAwait(false);
                }
            }

            // 2. Column-level ProtectionClass overrides (Axis 1)
            foreach (var col in metadata.Columns)
            {
                var colProtResult = IngestionClassificationMapper.MapDbtProtection(col.Meta, activeCategoryCodes);
                var incomingColClass = colProtResult.ProtectionClass;
                var colUnknown = colProtResult.Unknown;
                if (colProtResult.LegacyMappings.Count > 0)
                {
                    deprecationCollector.Record($"{metadata.Identifier}.{col.ColumnName}", colProtResult.LegacyMappings);
                }
                else if (model.Columns.TryGetValue(col.ColumnName, out var incomingCol))
                {
                    var incomingResult = IngestionClassificationMapper.MapDbtProtection(incomingCol.Meta, activeCategoryCodes);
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
                    else if (storedCol?.Class != targetColClass)
                    {
                        run.Protections.Add(new PendingColumnProtection(metadata, col, tenant, new ProtectionEdit(targetColClass, storedCol?.MaskCategory)));
                    }
                }
                else if (storedCol?.Class is { } existingColClass && existingColClass < ProtectionClass.Secret)
                {
                    // Intended: a column override the manifest no longer declares is cleared for any caller, so the table default applies again.
                    run.Protections.Add(new PendingColumnProtection(metadata, col, tenant, new ProtectionEdit(null, storedCol.MaskCategory)));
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

    /// <summary>
    /// One column classification service call per column: the INGESTION code changes and the planned column protection of the column
    /// travel in the same edit. The service skips a column that has a manual or proposal row (codes or protection) as a whole.
    /// </summary>
    private async Task SyncColumnClassificationsAsync(
        IReadOnlyList<TableMetadata> tables,
        TenantId fallbackTenant,
        List<string> warnings,
        List<DbtRemovedColumnClassification> removedClassifications,
        List<DbtSuppressedRelaxation> suppressedRelaxations,
        bool allowRelaxation,
        IReadOnlyDictionary<string, int> codeRanks,
        ColumnSyncRun run,
        bool dryRun,
        CancellationToken ct)
    {
        var protections = run.Protections.GroupBy(static p => p.Column.Id).ToDictionary(static g => g.Key, static g => g.Last());
        run.Protections.Clear();
        if (tables.Count == 0 && protections.Count == 0) return;
        var activeCodes = new HashSet<string>(codeRanks.Keys, StringComparer.OrdinalIgnoreCase);
        var removedForCol = new List<string>();
        var suppressedForCol = new List<string>();
        foreach (var metadata in tables)
        {
            var tenant = ResolveIngestionTenant(metadata, fallbackTenant);
            foreach (var col in metadata.Columns)
            {
                removedForCol.Clear();
                suppressedForCol.Clear();
                ColumnClassificationEdit? codeEdit = null;
                if (_classificationRepository is not null)
                {
                    var (codes, unknown) = IngestionClassificationMapper.MapDbtMeta(col.Meta, activeCodes);
                    codeEdit = await IngestionClassificationMapper.BuildColumnEditAsync(
                        _classificationRepository,
                        "dbt table",
                        $"{metadata.Identifier}.{col.ColumnName}",
                        col.Id,
                        codes,
                        unknown,
                        warnings,
                        _logger,
                        ct,
                        plannedRemovals: removedForCol,
                        allowRelaxation: allowRelaxation,
                        codeRanks: codeRanks,
                        suppressedCodes: suppressedForCol).ConfigureAwait(false);
                }

                foreach (var code in suppressedForCol)
                {
                    suppressedRelaxations.Add(new DbtSuppressedRelaxation(
                        metadata.Identifier,
                        $"{col.ColumnName}.classification",
                        $"Stored classification '{code}' cannot be removed or lowered via manifest sync."));
                }

                protections.Remove(col.Id, out var protection);
                var edit = MergeColumnEdit(codeEdit, protection?.Edit);
                if (edit is null || ColumnServiceMissing(run, warnings))
                {
                    continue;
                }

                var result = await IngestionClassificationWrite(edit, col.Id, tenant, metadata, col.ColumnName, warnings, dryRun, ct).ConfigureAwait(false);
                if (result.SkippedByPrecedence)
                {
                    run.SkippedByPrecedence++;
                }
                else if (result.Applied)
                {
                    foreach (var code in removedForCol)
                    {
                        removedClassifications.Add(new DbtRemovedColumnClassification(
                            metadata.Identifier,
                            col.ColumnName,
                            code,
                            IngestionClassificationMapper.IngestionSource));
                    }
                }
            }
        }

        // Protection changes of columns whose tables carry no code sync in this run.
        foreach (var protection in protections.Values)
        {
            if (ColumnServiceMissing(run, warnings))
            {
                break;
            }

            var result = await IngestionClassificationWrite(
                MergeColumnEdit(null, protection.Edit)!, protection.Column.Id, protection.Tenant, protection.Metadata, protection.Column.ColumnName, warnings, dryRun, ct).ConfigureAwait(false);
            if (result.SkippedByPrecedence)
            {
                run.SkippedByPrecedence++;
            }
        }
    }

    /// <summary>
    /// Writes the table protection class through the governance service as the ingestion writer, so the source precedence applies: a table
    /// row owned by a manual or proposal writer is kept and counted. Every non-Ok result writes nothing and is reported by its code only.
    /// Returns true when the table row was changed (never for a dry run).
    /// </summary>
    private async Task<bool> WriteTableProtectionAsync(
        TableMetadata metadata,
        TenantId tenant,
        ProtectionClass targetClass,
        string? storedMaskCategory,
        List<string> warnings,
        bool dryRun,
        ColumnSyncRun run,
        CancellationToken ct)
    {
        if (_governanceDomainService is null)
        {
            if (!run.TableServiceMissingReported)
            {
                run.TableServiceMissingReported = true;
                warnings.Add("dbt table protection was not synced: the governance domain service is not available.");
            }

            return false;
        }

        string? failure = null;
        try
        {
            var result = await _governanceDomainService.SetTableProtectionAsync(
                ColumnClassificationCaller.Ingestion(IngestionActor, tenant),
                tenant,
                metadata.Identifier.ToString(),
                targetClass,
                storedMaskCategory,
                dryRun,
                ct).ConfigureAwait(false);
            if (result.Status == Autheris.Application.Governance.Domains.DomainServiceStatus.Ok && result.Value is { } written)
            {
                if (written.Outcome == ColumnWriteOutcome.SkippedByPrecedence)
                {
                    // The text names the table only; no class, mask or actor reaches the warning.
                    var warning = $"dbt table '{metadata.Identifier}': table protection kept; a higher-ranked source owns it (skipped by precedence).";
                    _logger.LogWarning("{Warning}", warning);
                    warnings.Add(warning);
                    run.SkippedByPrecedence++;
                    return false;
                }

                return written.Outcome == ColumnWriteOutcome.Applied && !dryRun;
            }

            failure = result.ErrorCode ?? result.Status.ToString();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            failure = "PROTECTION_WRITE_FAILED";
            _logger.LogWarning(ex, "dbt table '{Table}': table protection write failed.", metadata.Identifier);
        }

        var rejected = $"dbt table '{metadata.Identifier}': table protection not written ({failure}).";
        _logger.LogWarning("{Warning}", rejected);
        warnings.Add(rejected);
        return false;
    }

    /// <summary>True (and reported once per run) when a column change is planned but no column classification service is registered.</summary>
    private bool ColumnServiceMissing(ColumnSyncRun run, List<string> warnings)
    {
        if (_columnClassification is not null)
        {
            return false;
        }

        if (!run.ServiceMissingReported)
        {
            run.ServiceMissingReported = true;
            warnings.Add("dbt column classifications and column protection were not synced: the column classification service is not available.");
        }

        return true;
    }

    private Task<IngestionColumnWriter.Result> IngestionClassificationWrite(
        ColumnClassificationEdit edit, Guid columnId, TenantId tenant, TableMetadata metadata, string column, List<string> warnings, bool dryRun, CancellationToken ct) =>
        IngestionColumnWriter.ApplyAsync(
            _columnClassification!,
            IngestionActor,
            string.IsNullOrWhiteSpace(tenant.Value) ? (TenantId?)null : tenant,
            columnId,
            edit,
            dryRun,
            "dbt table",
            $"{metadata.Identifier}.{column}",
            warnings,
            _logger,
            ct);

    private static ColumnClassificationEdit? MergeColumnEdit(ColumnClassificationEdit? codes, ProtectionEdit? protection)
    {
        if (protection is null)
        {
            return codes;
        }

        return codes is null
            ? new ColumnClassificationEdit(null, null, null, protection)
            : codes with { Protection = protection };
    }
}

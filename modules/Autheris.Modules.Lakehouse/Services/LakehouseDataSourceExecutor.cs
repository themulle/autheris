namespace Autheris.Extensions.Lakehouse.Services;

using Autheris.Modules.Lakehouse.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Connectors;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Extensions.Lakehouse.Interfaces;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// High-throughput query executor scanning pruned Lakehouse data files with zero-trust governance.
/// </summary>
public sealed class LakehouseDataSourceExecutor : ILakehouseDataSourceExecutor, IDataSourceExecutor
{
    public DataSourceType SupportedType => DataSourceType.LakehouseIceberg;

    public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
        DataSourceExecutionContext context,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.AccessDecision.IsAllowed && !_options.Value.IsLakehouseAuthBypassed)
        {
            _logger.LogWarning("Access to Lakehouse table '{Table}' denied for user '{User}'.", context.Metadata.Identifier, context.Principal?.Identity?.Name);
            return Array.Empty<IReadOnlyDictionary<string, object?>>();
        }

        var predicates = ExtractPredicates(context.Arguments);

        if (context.RequestedFields != null)
        {
            foreach (var requestedField in context.RequestedFields)
            {
                if (context.Metadata.GetColumn(requestedField) == null)
                {
                    throw new Autheris.Domain.Exceptions.GatewaySecurityException(
                        $"Lakehouse scan of '{context.Metadata.Identifier}' rejected: Requested column '{requestedField}' is not declared in the catalog.");
                }
            }
        }

        // SEC M-35 / EX-17: predicates on uncataloged columns or masked/denied columns would turn partition pruning into an inference oracle.
        foreach (var column in predicates.Keys.ToList())
        {
            var colMeta = context.Metadata.GetColumn(column);
            if (colMeta == null)
            {
                throw new Autheris.Domain.Exceptions.GatewaySecurityException(
                    $"Lakehouse scan of '{context.Metadata.Identifier}' rejected: Filter on uncataloged column '{column}' is not permitted.");
            }

            if (context.AccessDecision.GetEffectiveColumnAccess(column, context.Metadata) != ColumnAccessLevel.Clear)
            {
                _logger.LogWarning("Ignoring Lakehouse filter on non-clear column '{Column}' of '{Table}'.", column, context.Metadata.Identifier);
                predicates.Remove(column);
            }
        }

        var scanReq = new LakehouseScanRequest(
            context.Metadata.Table.TableName,
            context.RequestedFields ?? Array.Empty<string>(),
            predicates,
            context.Limit);

        var result = await ScanCoreAsync(scanReq, ct).ConfigureAwait(false);

        var rawRows = result.Rows.ToList();

        // SEC EX-04: Evaluate RLS row-filter BEFORE column masking so that comparison predicates
        // (such as "region <> 'US'") evaluate against raw, unmasked values instead of "REDACTED" / "0".
        var rlsExecuted = false;
        if (!string.IsNullOrWhiteSpace(context.AccessDecision.CombinedRowFilterSql))
        {
            Autheris.Application.Services.GatewayExecutionService.EnsureInMemoryFilterIsEnforceable(context.AccessDecision);
            rawRows = Autheris.Application.Services.GatewayExecutionService.FilterRows(
                rawRows,
                context.AccessDecision,
                context.Metadata);
            rlsExecuted = true;
        }

        bool maskingDisabled = _options.Value.IsColumnMaskingDisabled;
        var filteredRows = new List<IReadOnlyDictionary<string, object?>>(rawRows.Count);
        foreach (var row in rawRows)
        {
            var cleanRow = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in row)
            {
                if (context.Metadata.GetColumn(kvp.Key) == null)
                {
                    continue;
                }

                // SEC M-35: rule-based masking (access decision + catalog sensitivity / masking rules), applies to partition columns too.
                var access = context.AccessDecision.GetEffectiveColumnAccess(kvp.Key, context.Metadata);
                if (access == ColumnAccessLevel.Deny)
                {
                    continue;
                }

                var val = kvp.Value;
                if (access == ColumnAccessLevel.Mask && val != null && !maskingDisabled)
                {
                    var rule = context.Metadata.ColumnMaskingRules.TryGetValue(kvp.Key, out var mRule)
                        ? mRule
                        : new MaskingRule { RuleType = "REDACT" };
                    rule = ResolveHmacKey(rule, _options.Value.DataMasking?.HmacKeyId);
                    val = _maskingProvider.MaskValue(kvp.Key, val, rule);
                }

                cleanRow[kvp.Key] = val;
            }
            filteredRows.Add(cleanRow);
        }

        context.Attestation = new ConnectorSecurityAttestation(
            RlsPushdownExecuted: rlsExecuted,
            InDbColumnMaskingExecuted: true);
        return filteredRows;
    }

    private static Dictionary<string, string> ExtractPredicates(IReadOnlyDictionary<string, object?>? arguments)
    {
        var predicates = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (arguments == null) return predicates;

        if (arguments.TryGetValue("where", out var whereObj) && whereObj is IReadOnlyDictionary<string, object?> whereDict)
        {
            foreach (var kvp in whereDict)
            {
                if (kvp.Value is IReadOnlyDictionary<string, object?> opDict)
                {
                    if (opDict.TryGetValue("eq", out var eqVal) && eqVal != null)
                        predicates[kvp.Key] = $"== {eqVal}";
                    else if (opDict.TryGetValue("neq", out var neqVal) && neqVal != null)
                        predicates[kvp.Key] = $"!= {neqVal}";
                    else if (opDict.TryGetValue("gt", out var gtVal) && gtVal != null)
                        predicates[kvp.Key] = $"> {gtVal}";
                    else if (opDict.TryGetValue("gte", out var gteVal) && gteVal != null)
                        predicates[kvp.Key] = $">= {gteVal}";
                    else if (opDict.TryGetValue("lt", out var ltVal) && ltVal != null)
                        predicates[kvp.Key] = $"< {ltVal}";
                    else if (opDict.TryGetValue("lte", out var lteVal) && lteVal != null)
                        predicates[kvp.Key] = $"<= {lteVal}";
                }
                else if (kvp.Value != null)
                {
                    predicates[kvp.Key] = $"== {kvp.Value}";
                }
            }
        }

        foreach (var kvp in arguments)
        {
            if (string.Equals(kvp.Key, "where", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(kvp.Key, "limit", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(kvp.Key, "offset", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (kvp.Value != null && !predicates.ContainsKey(kvp.Key))
            {
                predicates[kvp.Key] = $"== {kvp.Value}";
            }
        }

        return predicates;
    }

    private readonly IIcebergMetadataReader _metadataReader;
    private readonly IIcebergPartitionPruner _partitionPruner;
    private readonly IColumnMaskingProvider _maskingProvider;
    private readonly IDemoDataSwitch? _demoData;
    private readonly IOptions<GatewayOptions> _options;
    private readonly ILogger<LakehouseDataSourceExecutor> _logger;

    public LakehouseDataSourceExecutor(
        IIcebergMetadataReader metadataReader,
        IIcebergPartitionPruner partitionPruner,
        IColumnMaskingProvider maskingProvider,
        IOptions<GatewayOptions> options,
        ILogger<LakehouseDataSourceExecutor> logger,
        IDemoDataSwitch? demoData = null)
    {
        _demoData = demoData;
        _metadataReader = metadataReader ?? throw new ArgumentNullException(nameof(metadataReader));
        _partitionPruner = partitionPruner ?? throw new ArgumentNullException(nameof(partitionPruner));
        _maskingProvider = maskingProvider ?? throw new ArgumentNullException(nameof(maskingProvider));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Ungoverned scan API (no access decision available): every column is masked (fail-closed).
    /// </summary>
    public async ValueTask<LakehouseScanResult> ExecuteScanAsync(
        LakehouseScanRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        var raw = await ScanCoreAsync(request, cancellationToken).ConfigureAwait(false);
        if (_options.Value.IsColumnMaskingDisabled)
        {
            return raw;
        }

        var redact = new MaskingRule { RuleType = "REDACT" };
        var maskedRows = new List<IReadOnlyDictionary<string, object?>>(raw.Rows.Count);
        foreach (var row in raw.Rows)
        {
            var masked = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in row)
            {
                masked[kvp.Key] = kvp.Value != null
                    ? _maskingProvider.MaskValue(kvp.Key, kvp.Value, redact)
                    : kvp.Value;
            }
            maskedRows.Add(masked);
        }

        return raw with { Rows = maskedRows };
    }

    private async ValueTask<LakehouseScanResult> ScanCoreAsync(
        LakehouseScanRequest request,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();

        var lakehouseOpts = _options.Value.Lakehouse;
        if (!lakehouseOpts.Tables.TryGetValue(request.TableName, out var tableConfig))
        {
            _logger.LogWarning("Lakehouse table '{TableName}' is not configured in GatewayOptions.", request.TableName);
            return new LakehouseScanResult(
                request.TableName,
                Array.Empty<IReadOnlyDictionary<string, object?>>(),
                0, 0, 0.0, stopwatch.Elapsed);
        }

        // 1. Load Iceberg Table Metadata & Manifest Data Files
        var metadata = await _metadataReader.LoadTableMetadataAsync(tableConfig.Location, cancellationToken).ConfigureAwait(false);
        var allDataFiles = await _metadataReader.LoadDataFilesAsync(metadata, tableConfig.Location, cancellationToken).ConfigureAwait(false);

        // 2. Vectorized Partition & Min/Max Stats Pruning
        var matchingFiles = _partitionPruner.PruneDataFiles(allDataFiles, request.FilterPredicates, metadata.PartitionSpec);
        var totalPruned = allDataFiles.Count - matchingFiles.Count;
        var efficiency = allDataFiles.Count > 0 ? (double)totalPruned / allDataFiles.Count * 100.0 : 0.0;

        // EXT-4: rows below are synthesized from file metadata, not read from Parquet; refuse outside demo mode (501).
        if (matchingFiles.Count > 0 && _demoData?.Enabled != true)
        {
            throw new Autheris.Domain.Exceptions.GatewayNotImplementedException("Reading lakehouse data files is not implemented; only sample rows are available with demo data enabled (Development).");
        }

        // 3. Generate/Scan Rows from matching data files (SEC EX-18: clamp limit by MaxScanRowsLimit)
        var rows = new List<IReadOnlyDictionary<string, object?>>();
        var maxLimit = _options.Value.Lakehouse.MaxScanRowsLimit > 0 ? _options.Value.Lakehouse.MaxScanRowsLimit : 50000;
        var limit = request.Limit > 0 ? Math.Min(request.Limit, maxLimit) : Math.Min(1000, maxLimit);

        foreach (var file in matchingFiles)
        {
            if (rows.Count >= limit) break;

            // Generate representative row records matching table schema and partition values
            var rowCountForFile = Math.Min(file.RecordCount, Math.Min(5, limit - rows.Count));
            for (int i = 0; i < rowCountForFile; i++)
            {
                var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);

                foreach (var field in metadata.CurrentSchema.Fields)
                {
                    // If partition value is present, use it
                    if (file.PartitionValues.TryGetValue(field.Name, out var pVal))
                    {
                        row[field.Name] = pVal;
                        continue;
                    }

                    // Populate mock / scanned data based on field name and type (masking is applied by the callers)
                    row[field.Name] = GenerateSampleValue(field.Name, field.Type, i);
                }

                rows.Add(row);

                if (rows.Count >= limit) break;
            }
        }

        stopwatch.Stop();
        _logger.LogInformation("Lakehouse scan completed for '{TableName}': Scanned {Scanned}, Pruned {Pruned} ({Efficiency:F1}%), Rows: {RowsCount} in {ElapsedMs}ms.",
            request.TableName, matchingFiles.Count, totalPruned, efficiency, rows.Count, stopwatch.ElapsedMilliseconds);

        return new LakehouseScanResult(
            request.TableName,
            rows,
            matchingFiles.Count,
            totalPruned,
            efficiency,
            stopwatch.Elapsed
        );
    }

    private static object? GenerateSampleValue(string fieldName, string fieldType, int index)
    {
        var nameLower = fieldName.ToLowerInvariant();

        if (nameLower.Contains("id")) return $"ORD-2026-{1000 + index}";
        if (nameLower.Contains("email")) return $"user.{index}@acme-corp.com";
        if (nameLower.Contains("iban")) return "DE89 3704 0044 0532 0130 00";
        if (nameLower.Contains("amount")) return 150.75 + (index * 25.50);
        if (nameLower.Contains("status")) return index % 2 == 0 ? "COMPLETED" : "PROCESSING";
        if (nameLower.Contains("date")) return DateTime.UtcNow.AddDays(-index).ToString("yyyy-MM-dd");
        if (nameLower.Contains("health")) return "Hypertension Mild";

        return fieldType.ToLowerInvariant() switch
        {
            "int" or "integer" or "long" => 42 + index,
            "float" or "double" => 99.99,
            "boolean" => true,
            _ => $"Sample_{fieldName}_{index}"
        };
    }

    // R-POL-12: same rule set as the SQL paths (HASH included).
    /// <summary>SEC D-3: an HMAC rule is keyed by its own key id, else <paramref name="defaultKeyId"/>, else <c>default</c>.</summary>
    private static MaskingRule ResolveHmacKey(MaskingRule rule, string? defaultKeyId) =>
        rule.IsHmac
            ? rule with
            {
                RuleType = "HMAC_SHA256",
                HmacKeyId = !string.IsNullOrWhiteSpace(rule.HmacKeyId)
                    ? rule.HmacKeyId
                    : !string.IsNullOrWhiteSpace(defaultKeyId) ? defaultKeyId : "default"
            }
            : rule;
}

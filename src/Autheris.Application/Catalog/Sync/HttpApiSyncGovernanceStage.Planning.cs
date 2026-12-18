namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Governance.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

public sealed partial class HttpApiSyncGovernanceStage
{
    internal const string ActionSet = "set";
    internal const string ActionUnchanged = "unchanged";

    /// <summary>Per-plan state: the governance containers (read once) and the sync identity.</summary>
    private sealed class PlanContext(HttpApiSyncGovernanceStage stage, SecurityPrincipalContext? security)
    {
        private IReadOnlyList<GovernanceDomain>? _containers;

        public SecurityPrincipalContext? Security { get; } = security;

        public async Task<IReadOnlyList<GovernanceDomain>> ContainersAsync(CancellationToken ct)
        {
            if (_containers is not null)
            {
                return _containers;
            }

            var all = new List<GovernanceDomain>();
            for (var page = 0; page < MaxDomainPages; page++)
            {
                var batch = await stage._domains.ListAsync(DomainPageSize, page * DomainPageSize, ct).ConfigureAwait(false);
                all.AddRange(batch);
                if (batch.Count < DomainPageSize)
                {
                    break;
                }
            }

            return _containers = all;
        }
    }

    private async Task<GovernedTable> PlanTableAsync(
        PlanContext context,
        HttpApiSyncItem item,
        ParsedTableGovernance governance,
        int fileIndex,
        CancellationToken ct)
    {
        var id = new TableIdentifier(item.Domain, item.Schema, item.Name);
        var lines = new List<HttpApiSyncGovernanceItem>();
        void Line(string kind, string action, string? target = null, string? value = null) =>
            lines.Add(new HttpApiSyncGovernanceItem(item.Domain, item.Schema, item.Name, kind, action, target, value));

        var existing = item.Action == HttpApiSyncAction.Create ? null : await _tables.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
        ObjectProtection? storedTable = null;
        IReadOnlyDictionary<string, ObjectProtection> storedColumns = new Dictionary<string, ObjectProtection>();
        ContainerDefaults? container = null;
        if (existing is not null && existing.Table.Id != Guid.Empty)
        {
            (storedTable, storedColumns) = await _domains.GetProtectionAsync(existing.Table.Id, ct).ConfigureAwait(false);
            container = await _domains.GetContainerForTableAsync(existing.Table.Id, ct).ConfigureAwait(false);
        }

        if (governance.Description is { } description)
        {
            Line("description", string.Equals(existing?.Table.Description, description, StringComparison.Ordinal) ? ActionUnchanged : ActionSet);
        }

        var target = await PlanOwnerAsync(context, governance.Owner, container, fileIndex, ct).ConfigureAwait(false);
        if (governance.Owner is { } owner)
        {
            Line("owner", target.Assign ? ActionSet : ActionUnchanged, value: owner);
        }

        // Baseline of the table class: the stored table class, else the default of a valid container (the current one or the one assigned now).
        // The Confidential fallback of an unassigned table is not a baseline.
        var baseline = storedTable?.Class ?? (container is { IsValid: true } ? container.DefaultClass : null) ?? target.Container?.DefaultClass;
        ProtectionClass? tableClass = null;
        if (governance.Classification is { } declaredClass)
        {
            ThrowIfLowered(declaredClass, baseline, fileIndex, $"table '{id}'");
            tableClass = storedTable?.Class == declaredClass ? null : declaredClass;
            Line("classification", tableClass is null ? ActionUnchanged : ActionSet, value: declaredClass.ToCanonicalName());
        }

        var columnProtections = new Dictionary<string, ProtectionEdit>(StringComparer.OrdinalIgnoreCase);
        foreach (var (column, declaredColumn) in governance.Columns ?? new Dictionary<string, ParsedColumnGovernance>())
        {
            storedColumns.TryGetValue(column, out var storedColumn);
            if (declaredColumn.Classification is { } columnClass)
            {
                var columnBaseline = storedColumn?.Class ?? MaxOf(governance.Classification, baseline);
                ThrowIfLowered(columnClass, columnBaseline, fileIndex, $"column '{id}.{column}'");
                var changed = storedColumn?.Class != columnClass;
                if (changed)
                {
                    columnProtections[column] = new ProtectionEdit(columnClass, storedColumn?.MaskCategory);
                }

                Line("columnClassification", changed ? ActionSet : ActionUnchanged, column, columnClass.ToCanonicalName());
            }

            PlanPii(existing, column, declaredColumn.Pii, fileIndex, Line);
            PlanMaskingRule(existing, column, declaredColumn.MaskingRule, fileIndex, Line);
        }

        var declaresSecret = governance.Classification == ProtectionClass.Secret ||
            (governance.Columns ?? new Dictionary<string, ParsedColumnGovernance>()).Values.Any(static c => c.Classification == ProtectionClass.Secret);
        return new GovernedTable(
            id,
            item.Action,
            lines,
            tableClass,
            storedTable?.MaskCategory,
            columnProtections,
            target.Assign ? target.Container!.Id : null,
            governance.Consent ?? [],
            declaresSecret);
    }

    private static void PlanPii(TableMetadata? existing, string column, bool? pii, int fileIndex, Action<string, string, string?, string?> line)
    {
        if (pii is not { } declared)
        {
            return;
        }

        var stored = existing is not null && ClassificationMetadata.IsColumnSensitive(existing, column);
        if (stored && !declared)
        {
            throw Lowering(fileIndex, $"column '{existing!.Identifier}.{column}': removing the PII flag");
        }

        line("pii", stored == declared ? ActionUnchanged : ActionSet, column, declared ? "true" : "false");
    }

    private static void PlanMaskingRule(TableMetadata? existing, string column, MaskingRule? declared, int fileIndex, Action<string, string, string?, string?> line)
    {
        if (declared is null)
        {
            return;
        }

        MaskingRule? stored = null;
        if (existing is not null && existing.ColumnMaskingRules.TryGetValue(column, out var found))
        {
            stored = found;
        }

        if (stored is not null && CatalogGovernanceRatchet.IsMaskingRelaxation(stored, declared))
        {
            throw Lowering(fileIndex, $"column '{existing!.Identifier}.{column}': masking rule {declared.RuleType} is weaker than the stored rule");
        }

        var unchanged = stored is not null && !CatalogGovernanceRatchet.IsMaskingRelaxation(declared, stored);
        line("maskingRule", unchanged ? ActionUnchanged : ActionSet, column, declared.RuleType);
    }

    /// <summary>
    /// Resolves the declared owner group to exactly one governance container. The table is assigned when it has no valid container yet;
    /// a table in another container is never moved through Git (rejected, Data Governance moves it).
    /// </summary>
    private static async Task<(GovernanceDomain? Container, bool Assign)> PlanOwnerAsync(
        PlanContext context,
        string? owner,
        ContainerDefaults? current,
        int fileIndex,
        CancellationToken ct)
    {
        if (owner is null)
        {
            return (null, false);
        }

        var containers = await context.ContainersAsync(ct).ConfigureAwait(false);
        var matches = containers
            .Where(d => !d.IsSystemUnassigned && d.OwnerGroupSid is { } sid && string.Equals(sid.Value, owner, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (matches.Count != 1)
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.OwnerGroupInvalid,
                fileIndex,
                matches.Count == 0 ? "The owner group owns no governance container." : "The owner group owns more than one governance container.");
        }

        var target = matches[0];
        var unassignedIds = containers.Where(static d => d.IsSystemUnassigned).Select(static d => d.Id).ToHashSet();
        if (current is null || !current.IsValid || current.Container.Id == Guid.Empty || unassignedIds.Contains(current.Container.Id))
        {
            return (target, true);
        }

        if (current.Container.Kind == ContainerKind.Domain && current.Container.Id == target.Id)
        {
            return (target, false);
        }

        throw new HttpApiSyncRejectedException(
            HttpApiSyncReasons.OwnerGroupInvalid,
            fileIndex,
            "The table belongs to another governance container; Data Governance moves tables between containers.");
    }

    private static ProtectionClass? MaxOf(ProtectionClass? a, ProtectionClass? b) =>
        a is { } left && b is { } right ? ProtectionClassExtensions.Max(left, right) : a ?? b;

    private static void ThrowIfLowered(ProtectionClass declared, ProtectionClass? baseline, int fileIndex, string target)
    {
        if (baseline is { } stored && stored.IsStricterThan(declared))
        {
            throw Lowering(fileIndex, $"{target}: {declared.ToCanonicalName()} is lower than {stored.ToCanonicalName()}");
        }
    }

    private static HttpApiSyncRejectedException Lowering(int fileIndex, string what) =>
        new(HttpApiSyncReasons.GovernanceLoweringRejected, fileIndex, $"{what}; a Git sync only tightens governance (lower it through Data Governance).");

    private static string FormatInstant(DateTimeOffset value) => value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}

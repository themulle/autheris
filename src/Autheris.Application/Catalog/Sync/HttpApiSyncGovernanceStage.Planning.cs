namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Policy.Enforcement;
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

        public List<string> Warnings { get; } = [];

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
        // The effective protection of an existing table (stored class, else container default, else the Confidential fallback).
        var current = existing is null ? null : await _protection.GetAsync(id, ct).ConfigureAwait(false);

        if (governance.Description is { } description)
        {
            Line("description", string.Equals(existing?.Table.Description, description, StringComparison.Ordinal) ? ActionUnchanged : ActionSet);
        }

        var target = await PlanOwnerAsync(context, governance.Owner, current?.Container, fileIndex, ct).ConfigureAwait(false);
        if (governance.Owner is { } owner)
        {
            Line("owner", target.Assign ? ActionSet : ActionUnchanged, value: owner);
        }

        // Baseline of the table class: the effective class of an existing table; for a table created by the commit the default of the container
        // that `owner` assigns, else the Confidential fallback every unclassified table has. A lower declared class is a lowering like any other.
        ProtectionClass baseline = current?.DeclaredTableClass ?? target.Container?.DefaultClass ?? ProtectionClass.Confidential;
        ProtectionClass? tableClass = null;
        if (governance.Classification is { } declaredClass)
        {
            ThrowIfLowered(declaredClass, baseline, fileIndex, $"table '{id}'");
            tableClass = current?.DeclaredTableClass == declaredClass ? null : declaredClass;
            if (tableClass is not null && existing is not null && _protectionWriter.CanWriteTableProtection)
            {
                // A class a Data Governance decision holds back is reported as kept, not as set.
                var preview = await _protectionWriter.SetTableProtectionAsync(
                    ProtectionActor, id.ToString(), tableClass, current?.TableMaskCategory, dryRun: true, ct).ConfigureAwait(false);
                if (preview.Value?.Outcome == ColumnWriteOutcome.SkippedByPrecedence)
                {
                    tableClass = null;
                    context.Warnings.Add($"The classification of '{id}' was kept: a Data Governance decision takes precedence over the declared class.");
                }
            }

            Line("classification", tableClass is null ? ActionUnchanged : ActionSet, value: declaredClass.ToCanonicalName());
        }

        var columnProtections = new Dictionary<string, ProtectionEdit>(StringComparer.OrdinalIgnoreCase);
        foreach (var (column, declaredColumn) in governance.Columns ?? new Dictionary<string, ParsedColumnGovernance>())
        {
            ColumnProtection? currentColumn = null;
            current?.Columns.TryGetValue(column, out currentColumn);
            if (declaredColumn.Classification is { } columnClass)
            {
                // A column is at least as protected as its table: the baseline is its effective class, raised by a declared table class.
                var columnBaseline = MaxOf(currentColumn?.EffectiveClass ?? baseline, governance.Classification);
                ThrowIfLowered(columnClass, columnBaseline, fileIndex, $"column '{id}.{column}'");
                var changed = currentColumn?.EffectiveClass != columnClass;
                if (changed)
                {
                    columnProtections[column] = new ProtectionEdit(columnClass, currentColumn?.EffectiveMaskCategory);
                }

                Line("columnClassification", changed ? ActionSet : ActionUnchanged, column, columnClass.ToCanonicalName());
            }

            PlanPii(existing, column, declaredColumn.Pii, fileIndex, Line);
            var maskCategory = currentColumn is not null ? currentColumn.EffectiveMaskCategory : current?.TableMaskCategory;
            PlanMaskingRule(existing, column, declaredColumn.MaskingRule, !string.IsNullOrWhiteSpace(maskCategory), fileIndex, Line);
        }

        // A table created by the commit takes the default class of the container the owner assigns; an Allow consent on it is judged against that.
        var declaresSecret = (governance.Classification ?? baseline) == ProtectionClass.Secret ||
            (governance.Columns ?? new Dictionary<string, ParsedColumnGovernance>()).Values.Any(static c => c.Classification == ProtectionClass.Secret);
        return new GovernedTable(
            id,
            item.Action,
            lines,
            tableClass,
            current?.TableMaskCategory,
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

    private static void PlanMaskingRule(TableMetadata? existing, string column, MaskingRule? declared, bool maskedByProtection, int fileIndex, Action<string, string, string?, string?> line)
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

        // An existing column that is sensitive or carries a mask category is masked with the default redaction when it has no stored rule;
        // that is the baseline a declared rule must not weaken. A new table, or a column that was not masked before, has no baseline.
        var baseline = stored ?? (existing is not null && (maskedByProtection || ClassificationMetadata.IsColumnSensitive(existing, column))
            ? InMemoryDecisionApplier.DefaultRedactRule
            : null);

        if (baseline is not null && CatalogGovernanceRatchet.IsMaskingRelaxation(baseline, declared))
        {
            throw Lowering(fileIndex, $"column '{existing!.Identifier}.{column}': masking rule {declared.RuleType} is weaker than the effective masking");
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
        ContainerRef? current,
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
        if (current is not { } container || container.Id == Guid.Empty || unassignedIds.Contains(container.Id))
        {
            return (target, true);
        }

        if (container.Kind == ContainerKind.Domain && container.Id == target.Id)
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

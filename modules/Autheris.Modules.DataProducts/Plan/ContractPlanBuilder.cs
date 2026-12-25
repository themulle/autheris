namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Odcs;

/// <summary>
/// Builds the plan of an ODCS import. It reads the catalog and the stored contracts and writes nothing. The rules it applies:
/// <list type="bullet">
/// <item>A control that only restricts more (a higher protection class or group size, a required filter column added, a stricter enforcement
/// mode, a shorter result age) is applied. Every relaxation, and every control whose current value is not known, becomes a proposal.</item>
/// <item><c>autheris_nonPersonal</c> is always a proposal. A classification set by a person is never replaced. A <c>PUBLIC</c> protection class never
/// removes an existing category.</item>
/// <item>An import adds and changes assertions; it never removes one, never creates a table and never touches a column it does not name. Any change of a critical
/// assertion is a proposal.</item>
/// <item>A table has one contract. A table named twice, or one with an active contract from another source document, rejects the request; several contracts
/// may describe different tables of the same schema.</item>
/// <item>Names, descriptions, synonyms, granularity, glossary bindings and relationships are always proposals. They never change what a caller may read.</item>
/// <item>A document needs exactly one <c>servers[]</c> entry of the configured environment; otherwise it is rejected as a whole.</item>
/// </list>
/// </summary>
public sealed partial class ContractPlanBuilder(IContractPlanState state)
{
    private const int MaxIdLength = DataContractKeys.MaxAssertionIdLength;
    private const int DigestLength = 16;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    private static readonly JsonSerializerOptions RuleJson = new(Json) { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly IContractPlanState _state = state ?? throw new ArgumentNullException(nameof(state));

    public Task<ContractPlan> BuildAsync(IReadOnlyList<OdcsContract> contracts, string environment, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(contracts);
        return BuildAsync([.. contracts.Select((c, i) => new PlanDocument(i, c))], environment, null, ct);
    }

    /// <summary>Builds the plan. Without <paramref name="visibleColumns"/> a relationship can only point to a table of the same request.</summary>
    public Task<ContractPlan> BuildAsync(IReadOnlyList<PlanDocument> documents, string environment, VisibleColumnsReader? visibleColumns, CancellationToken ct = default) =>
        BuildAsync(documents, new PlanEnvironment(environment), visibleColumns, ct);

    /// <summary>Builds the plan for an environment whose servers are mapped to data sources.</summary>
    public async Task<ContractPlan> BuildAsync(IReadOnlyList<PlanDocument> documents, PlanEnvironment environment, VisibleColumnsReader? visibleColumns, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(documents);
        var items = new List<PlanItem>();
        var targets = new List<PlannedTable>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var document in documents)
        {
            await PlanDocumentAsync(document, environment, seen, items, targets, ct).ConfigureAwait(false);
        }

        await PlanRelationsAsync(targets, visibleColumns, items, ct).ConfigureAwait(false);
        return new ContractPlan(items, documents.Count, [.. targets.Select(t => t.Target)]);
    }

    /// <summary>Where a document looks its tables up: the data source its server is mapped to (null when it is not mapped) and the schema it names.</summary>
    private readonly record struct Scope(string? DataSource, string? Schema);

    /// <summary>A table of the plan with the place that describes it and the scope of its document.</summary>
    private sealed record PlannedTable(ContractTarget Target, int Document, string Path, Scope Scope);

    private async Task PlanDocumentAsync(PlanDocument document, PlanEnvironment target, HashSet<string> seen, List<PlanItem> items, List<PlannedTable> targets, CancellationToken ct)
    {
        var contract = document.Contract;
        var environment = target.Name;
        var matches = string.IsNullOrEmpty(environment)
            ? []
            : contract.Servers.Where(s => string.Equals(s.Environment, environment, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count != 1)
        {
            var reason = string.IsNullOrEmpty(environment) ? PlanReasons.EnvironmentNotConfigured : matches.Count == 0 ? PlanReasons.ServerNotMatched : PlanReasons.ServerAmbiguous;
            items.Add(new PlanItem($"document[{Number(document.Index)}]", null, PlanAction.Reject, "server", null, null, reason) { Document = document.Index, Path = "$.servers" });
            return;
        }

        var schema = matches[0].Settings.TryGetValue("schema", out var s) ? s : null;
        var objects = contract.Schema
            .Select((o, i) => (Object: o, Name: PhysicalName(o), Path: $"$.schema[{Number(i)}]"))
            .OrderBy(o => o.Name, StringComparer.Ordinal)
            .ToList();
        var scope = new Scope(target.DataSourceOf(matches[0]), schema);
        var lookups = await _state.ResolveTablesAsync(scope.DataSource, schema, objects.Select(o => o.Name).ToHashSet(StringComparer.OrdinalIgnoreCase), ct).ConfigureAwait(false);
        var keys = lookups.Values.Where(l => l.Table is not null).Select(l => DataContractKeys.TableKey(l.Table!.Table)).ToList();
        var contracts = await _state.FindContractsAsync(keys, ct).ConfigureAwait(false);

        foreach (var (obj, name, path) in objects)
        {
            var planned = new List<PlanItem>();
            var lookup = lookups.GetValueOrDefault(name) ?? TableLookup.NotFound;
            if (lookup.Table is not { } table)
            {
                planned.Add(new PlanItem(schema is null ? name : $"{schema}.{name}", null, lookup.Ambiguous ? PlanAction.Reject : PlanAction.Ignored, "table", null, null,
                    lookup.Ambiguous ? PlanReasons.AmbiguousTable : PlanReasons.UnknownTable));
            }
            else
            {
                var key = DataContractKeys.TableKey(table.Table);
                var existing = contracts.GetValueOrDefault(key);
                if (!seen.Add(key))
                {
                    planned.Add(new PlanItem(key, null, PlanAction.Reject, "table", null, null, PlanReasons.DuplicateTable));
                }
                else if (existing is { SourceContractId: { } source, Status: DataContractStatus.Active or DataContractStatus.Broken } && !string.Equals(source, contract.Id, StringComparison.Ordinal))
                {
                    planned.Add(new PlanItem(key, null, PlanAction.Reject, "contract.source", source, contract.Id, PlanReasons.TableHasActiveContract));
                }
                else
                {
                    var assertions = PlanContract(contract, obj, key, existing, planned);
                    targets.Add(new PlannedTable(new ContractTarget(contract, obj, table, key, existing, assertions), document.Index, path, scope));
                    PlanTableControls(obj.Controls, table, key, planned);
                    PlanTableTexts(obj, table, key, planned);
                    PlanColumns(obj, table, key, planned);
                }
            }

            var columnPaths = obj.Properties
                .Select((p, i) => (Name: p.PhysicalName ?? p.Name, Path: $"{path}.properties[{Number(i)}]"))
                .DistinctBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(p => p.Name, p => p.Path, StringComparer.OrdinalIgnoreCase);
            items.AddRange(planned.Select(i => i with { Document = document.Index, Path = i.Column is null ? path : columnPaths.GetValueOrDefault(i.Column, path) }));
        }
    }

    private static string PhysicalName(OdcsSchemaObject obj) => obj.PhysicalName ?? obj.Name;

    private static Dictionary<string, StoredAssertion> PlanContract(OdcsContract contract, OdcsSchemaObject obj, string key, StoredContract? existing, List<PlanItem> items)
    {
        var status = contract.Status ?? DocumentStatus.Draft;
        var statusCode = status switch
        {
            DocumentStatus.Active => "ACTIVE",
            DocumentStatus.Deprecated => "DEPRECATED",
            _ => "DRAFT",
        };

        if (existing is null)
        {
            // A retired document creates no contract, so there is nothing to review either.
            items.Add(new PlanItem(key, null, status == DocumentStatus.Retired ? PlanAction.Ignored : PlanAction.Apply, "contract.create", null, contract.Version,
                status == DocumentStatus.Retired ? PlanReasons.RetiredNotCreated : PlanReasons.New));
            if (status == DocumentStatus.Retired)
            {
                return [];
            }
        }
        else
        {
            if (status == DocumentStatus.Retired)
            {
                // The store keeps a retired contract as deprecated.
                items.Add(existing.Status == DataContractStatus.Deprecated
                    ? new PlanItem(key, null, PlanAction.Unchanged, "contract.status", "DEPRECATED", "RETIRED", PlanReasons.Same)
                    : new PlanItem(key, null, PlanAction.Propose, "contract.status", Status(existing.Status), "RETIRED", PlanReasons.RetiredNeedsReview));
            }
            else
            {
                // A draft is not enforced, so going back to one relaxes the contract and needs a second person.
                var current = Status(existing.Status);
                items.Add(current == statusCode
                    ? new PlanItem(key, null, PlanAction.Unchanged, "contract.status", current, statusCode, PlanReasons.Same)
                    : statusCode == "DRAFT"
                        ? new PlanItem(key, null, PlanAction.Propose, "contract.status", current, statusCode, PlanReasons.Lowered)
                        : new PlanItem(key, null, PlanAction.Apply, "contract.status", current, statusCode, PlanReasons.Changed));
            }

            if (!string.Equals(existing.SourceContractId, contract.Id, StringComparison.Ordinal))
            {
                items.Add(new PlanItem(key, null, PlanAction.Apply, "contract.source", existing.SourceContractId, contract.Id, PlanReasons.Changed));
            }

            items.Add(new PlanItem(key, null, existing.Version == contract.Version ? PlanAction.Unchanged : PlanAction.Apply, "contract.version", existing.Version, contract.Version,
                existing.Version == contract.Version ? PlanReasons.Same : PlanReasons.Changed));
        }

        var enforcement = obj.Controls.Enforcement ?? contract.Controls.Enforcement;
        var requested = enforcement switch { DocumentEnforcement.Block => ContractEnforcement.Block, DocumentEnforcement.Warn => ContractEnforcement.Warn, _ => (ContractEnforcement?)null };
        if (existing is null)
        {
            items.Add(new PlanItem(key, null, PlanAction.Apply, "contract.enforcement", null, (requested ?? ContractEnforcement.Warn).ToString().ToUpperInvariant(), PlanReasons.New));
        }
        else if (requested is { } wanted)
        {
            items.Add(Direction(key, null, "contract.enforcement", existing.Enforcement.ToString().ToUpperInvariant(), wanted.ToString().ToUpperInvariant(), wanted.CompareTo(existing.Enforcement)));
        }

        var maxAge = obj.Controls.ResultMaxAgeMinutes ?? contract.Controls.ResultMaxAgeMinutes;
        if (maxAge is { } minutes)
        {
            int? current = existing is null ? null : existing.ResultMaxAgeMinutes ?? (int)DataContractKeys.DefaultResultMaxAge.TotalMinutes;
            items.Add(current is null
                ? new PlanItem(key, null, PlanAction.Apply, "contract.resultMaxAgeMinutes", null, Number(minutes), PlanReasons.New)
                : Direction(key, null, "contract.resultMaxAgeMinutes", Number(current.Value), Number(minutes), current.Value.CompareTo(minutes)));
        }

        return PlanAssertions(obj, key, existing, items);
    }

    private static Dictionary<string, StoredAssertion> PlanAssertions(OdcsSchemaObject obj, string key, StoredContract? existing, List<PlanItem> items)
    {
        var stored = (existing?.Assertions ?? []).ToDictionary(a => a.AssertionId, StringComparer.OrdinalIgnoreCase);
        var planned = new Dictionary<string, StoredAssertion>(StringComparer.OrdinalIgnoreCase);
        foreach (var assertion in IdentifyRules(obj, stored))
        {
            planned[assertion.AssertionId] = assertion;
            var (field, wanted) = ("assertion." + assertion.AssertionId, AssertionDefinition.Summarize(assertion));
            if (!stored.TryGetValue(assertion.AssertionId, out var current))
            {
                items.Add(new PlanItem(key, assertion.Column, PlanAction.Apply, field, null, wanted, PlanReasons.Added));
            }
            else if (assertion.SameDefinition(current))
            {
                items.Add(new PlanItem(key, assertion.Column, PlanAction.Unchanged, field, AssertionDefinition.Summarize(current), wanted, PlanReasons.Same));
            }
            else
            {
                // Nobody can tell from the text whether another check is stricter, so every change of a critical rule needs a second person.
                var critical = current.Severity == AssertionSeverity.Critical;
                items.Add(new PlanItem(key, assertion.Column, critical ? PlanAction.Propose : PlanAction.Apply, field, AssertionDefinition.Summarize(current), wanted,
                    !critical ? PlanReasons.Changed : assertion.Severity == AssertionSeverity.Critical ? PlanReasons.CriticalRuleChanged : PlanReasons.SeverityLowered));
            }
        }

        items.AddRange(stored.Values.Where(a => !planned.ContainsKey(a.AssertionId))
            .Select(a => new PlanItem(key, a.Column, PlanAction.Ignored, "assertion." + a.AssertionId, AssertionDefinition.Summarize(a), null, PlanReasons.RuleNotInDocument)));
        return planned;
    }

    /// <summary>A rule of the document: the assertion it stands for, under the id its column and name give it.</summary>
    private sealed record NamedRule(StoredAssertion Assertion, string Digest)
    {
        /// <summary>The id when other rules have the same name: it depends on the definition of this rule only.</summary>
        public string OwnId => WithDigest(Assertion.AssertionId, Digest);
    }

    /// <summary>
    /// The assertions of a table with their ids. An id never depends on the position of a rule or on rules with other names, so results stay with their rule. Rules
    /// of one column with the same name are told apart by their definition: one of them has the plain id (the stored one, else the first), the others add a digest.
    /// </summary>
    private static List<StoredAssertion> IdentifyRules(OdcsSchemaObject obj, Dictionary<string, StoredAssertion> stored)
    {
        var rules = obj.Quality.Select(r => Named(r, null)).Concat(obj.Properties.SelectMany(p => p.Quality.Select(r => Named(r, p.PhysicalName ?? p.Name))));
        var result = new List<StoredAssertion>();
        foreach (var group in rules.GroupBy(r => r.Assertion.AssertionId, StringComparer.OrdinalIgnoreCase))
        {
            // The same rule twice is one rule with the higher severity.
            var distinct = group.GroupBy(r => r.Digest, StringComparer.Ordinal).Select(g => g.MaxBy(r => r.Assertion.Severity)!).ToList();
            var plain = (stored.TryGetValue(group.Key, out var current) ? distinct.FirstOrDefault(r => r.Digest == AssertionDefinition.Digest(current)) : null)
                ?? distinct.FirstOrDefault(r => !stored.ContainsKey(r.OwnId));
            foreach (var rule in distinct)
            {
                var id = ReferenceEquals(rule, plain) ? group.Key : rule.OwnId;
                result.Add(rule.Assertion with { AssertionId = stored.TryGetValue(id, out var known) ? known.AssertionId : id });
            }
        }

        return result;
    }

    private static NamedRule Named(OdcsQualityRule rule, string? column)
    {
        var assertion = ToAssertion(string.Empty, rule, column);
        var digest = AssertionDefinition.Digest(assertion);
        return new NamedRule(assertion with { AssertionId = AssertionId(rule, column, digest) }, digest);
    }

    /// <summary>The assertion an ODCS quality rule stands for. The text of a <c>sql</c> or <c>custom</c> rule is stored as documentation only.</summary>
    internal static StoredAssertion ToAssertion(string id, OdcsQualityRule rule, string? column)
    {
        var type = rule.Type switch
        {
            "library" => rule.Metric switch
            {
                "rowCount" => AssertionType.RowCount,
                "nullValues" or "missingValues" => AssertionType.Completeness,
                "invalidValues" or "duplicateValues" => AssertionType.SchemaCompliance,
                _ => AssertionType.SqlExpression,
            },
            _ => AssertionType.SqlExpression,
        };
        var threshold = rule.Operators.Count == 0 ? null : string.Join(';', rule.Operators.Select(o => o.Name + "=" + string.Join(',', o.Values)));

        // Everything that decides the check is part of the definition, and the name when the id does not show it as it is written.
        var definition = JsonSerializer.Serialize(
            new
            {
                name = string.IsNullOrWhiteSpace(rule.Name) || (string.IsNullOrWhiteSpace(rule.Id) && IdOf(rule.Name, column) == Qualified(rule.Name, column)) ? null : rule.Name,
                description = rule.Description,
                expression = rule.Query ?? rule.Rule,
                threshold,
                metric = rule.Metric,
                arguments = rule.Arguments,
                unit = rule.Unit,
                engine = rule.Engine,
                implementation = rule.Implementation,
            },
            RuleJson);
        var severity = rule.IsCritical ? AssertionSeverity.Critical : string.Equals(rule.Severity, "warning", StringComparison.OrdinalIgnoreCase) ? AssertionSeverity.Warning : AssertionSeverity.Info;
        return new StoredAssertion(id, type, column, definition, severity);
    }

    /// <summary>
    /// The column and the id or name the document gives the rule; a rule without either is named by its definition. The result is ASCII, so every database compares
    /// it alike. A name that does not fit or has other letters gets a digest of the whole name.
    /// </summary>
    private static string AssertionId(OdcsQualityRule rule, string? column, string digest)
    {
        return IdOf(!string.IsNullOrWhiteSpace(rule.Id) ? rule.Id : !string.IsNullOrWhiteSpace(rule.Name) ? rule.Name : "rule-" + digest[..DigestLength], column);
    }

    private static string Qualified(string name, string? column) => column is null ? name : $"{column}.{name}";

    private static string IdOf(string name, string? column)
    {
        var raw = Qualified(name, column);
        var clean = new string([.. raw.Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '_')]);
        return clean.Length <= MaxIdLength && raw.All(char.IsAscii) ? clean : WithDigest(clean, MetadataStateHash.Compute(raw.ToUpperInvariant()));
    }

    private static string WithDigest(string id, string digest) => $"{id[..Math.Min(id.Length, MaxIdLength - DigestLength - 1)]}#{digest[..DigestLength]}";

    private static void PlanTableControls(AutherisControls controls, ResolvedTable table, string key, List<PlanItem> items)
    {
        if (controls.ProtectionClass is { } protection)
        {
            items.Add(PlanProtectionClass(key, null, "table.protectionClass", table.ProtectionClass, protection));
        }

        if (controls.MinGroupSize is { } group)
        {
            items.Add(table.MinGroupSize is null
                ? new PlanItem(key, null, PlanAction.Propose, "table.minGroupSize", null, Number(group), PlanReasons.StateUnknown)
                : Direction(key, null, "table.minGroupSize", Number(table.MinGroupSize.Value), Number(group), group.CompareTo(table.MinGroupSize.Value)));
        }

        if (controls.NonPersonal is { } nonPersonal)
        {
            items.Add(new PlanItem(key, null, PlanAction.Propose, "table.nonPersonal", table.NonPersonal?.ToString().ToLowerInvariant(), nonPersonal.Value.ToString().ToLowerInvariant(), PlanReasons.AlwaysReviewed) { Justification = nonPersonal.Reason });
        }

        if (controls.RequiredFilterColumns.Count > 0)
        {
            var wanted = controls.RequiredFilterColumns.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
            if (table.RequiredFilterColumns is null)
            {
                items.Add(new PlanItem(key, null, PlanAction.Propose, "table.requiredFilterColumns", null, string.Join(',', wanted), PlanReasons.StateUnknown));
            }
            else
            {
                var current = table.RequiredFilterColumns.OrderBy(c => c, StringComparer.OrdinalIgnoreCase).ToList();
                var added = wanted.Except(current, StringComparer.OrdinalIgnoreCase).ToList();
                var removed = current.Except(wanted, StringComparer.OrdinalIgnoreCase).ToList();
                var action = removed.Count > 0 ? PlanAction.Propose : added.Count > 0 ? PlanAction.Apply : PlanAction.Unchanged;
                var reason = removed.Count > 0 ? PlanReasons.RemovalNeedsReview : added.Count > 0 ? PlanReasons.Added : PlanReasons.Same;
                items.Add(new PlanItem(key, null, action, "table.requiredFilterColumns", string.Join(',', current), string.Join(',', wanted), reason));
            }
        }
    }

    private static void PlanColumns(OdcsSchemaObject obj, ResolvedTable table, string key, List<PlanItem> items)
    {
        var columns = table.Columns.DistinctBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToDictionary(c => c.Name, StringComparer.OrdinalIgnoreCase);
        var named = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in obj.Properties.OrderBy(p => p.PhysicalName ?? p.Name, StringComparer.Ordinal))
        {
            var name = property.PhysicalName ?? property.Name;
            named.Add(name);
            if (!columns.TryGetValue(name, out var column))
            {
                items.Add(new PlanItem(key, name, PlanAction.Ignored, "column", null, null, PlanReasons.ColumnNotInTable));
                continue;
            }

            if (property.Classification is { } classification)
            {
                items.Add(PlanClassification(key, column, classification));
            }

            if (property.Controls.ColumnProtectionClass is { } ownClass)
            {
                items.Add(PlanProtectionClass(key, column.Name, "column.protectionClass", column.ProtectionClass, ownClass));
            }

            PlanColumnTexts(property, column, key, items);
            if (property.Controls.MaskingRule is { } mask)
            {
                items.Add(column.MaskingRule is null
                    ? new PlanItem(key, column.Name, PlanAction.Apply, "column.maskingRule", null, mask, PlanReasons.Added)
                    : string.Equals(column.MaskingRule, mask, StringComparison.Ordinal)
                        ? new PlanItem(key, column.Name, PlanAction.Unchanged, "column.maskingRule", column.MaskingRule, mask, PlanReasons.Same)
                        : new PlanItem(key, column.Name, PlanAction.Propose, "column.maskingRule", column.MaskingRule, mask, PlanReasons.Changed));
            }
        }

        foreach (var column in table.Columns.Where(c => !named.Contains(c.Name)).OrderBy(c => c.Name, StringComparer.Ordinal))
        {
            items.Add(new PlanItem(key, column.Name, PlanAction.Ignored, "column", null, null, PlanReasons.ColumnNotInContract));
        }
    }

    private static PlanItem PlanClassification(string key, ResolvedColumn column, DocumentClassification requested)
    {
        const string field = "column.classification";
        var wanted = requested.Code;
        if (column.ClassificationIsManual)
        {
            return new PlanItem(key, column.Name, PlanAction.Ignored, field, column.Classification, wanted, PlanReasons.ManualWins);
        }

        if (string.Equals(column.Classification, wanted, StringComparison.Ordinal))
        {
            return new PlanItem(key, column.Name, PlanAction.Unchanged, field, column.Classification, wanted, PlanReasons.Same);
        }

        if (column.Classification is null)
        {
            return new PlanItem(key, column.Name, PlanAction.Apply, field, null, wanted, PlanReasons.Added);
        }

        if (requested.Category is null && requested.ProtectionClass == ProtectionClass.Public)
        {
            return new PlanItem(key, column.Name, PlanAction.Ignored, field, column.Classification, wanted, PlanReasons.PublicKeepsCategory);
        }

        var raised = ClassificationRank(wanted) > ClassificationRank(column.Classification);
        return new PlanItem(key, column.Name, raised ? PlanAction.Apply : PlanAction.Propose, field, column.Classification, wanted, raised ? PlanReasons.Raised : PlanReasons.Lowered);
    }

    private static PlanItem PlanProtectionClass(string key, string? column, string field, string? current, ProtectionClass requested)
    {
        var wanted = requested.ToCanonicalName();
        return current is null
            ? new PlanItem(key, column, PlanAction.Propose, field, null, wanted, PlanReasons.StateUnknown)
            : Direction(key, column, field, current, wanted, ProtectionRank(wanted).CompareTo(ProtectionRank(current)));
    }

    private static PlanItem Direction(string key, string? column, string field, string? current, string wanted, int comparison) =>
        comparison switch
        {
            0 => new PlanItem(key, column, PlanAction.Unchanged, field, current, wanted, PlanReasons.Same),
            > 0 => new PlanItem(key, column, PlanAction.Apply, field, current, wanted, PlanReasons.Raised),
            _ => new PlanItem(key, column, PlanAction.Propose, field, current, wanted, PlanReasons.Lowered),
        };

    private static int ProtectionRank(string value) => value.ToUpperInvariant() switch
    {
        "PUBLIC" => 0,
        "INTERNAL" => 1,
        "CONFIDENTIAL" => 2,
        "SECRET" => 3,
        _ => -1,
    };

    /// <summary>A data category outranks every protection class: it adds a restriction a class cannot express.</summary>
    private static int ClassificationRank(string code) => ProtectionRank(code) is var p and >= 0 ? p : 10;

    private static string Status(DataContractStatus status) => status switch
    {
        DataContractStatus.Active or DataContractStatus.Broken => "ACTIVE",
        DataContractStatus.Deprecated => "DEPRECATED",
        _ => "DRAFT",
    };

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);
}

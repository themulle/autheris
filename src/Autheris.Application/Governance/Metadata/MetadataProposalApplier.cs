namespace Autheris.Application.Governance.Metadata;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Application.Security;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>The caller an approved change is written for: the services of the direct edit authorize it like a direct edit.</summary>
public sealed record MetadataDecider(ClaimsPrincipal Principal, SecurityPrincipalContext Context, DateTimeOffset At);

/// <summary>Writes an approved proposal that is not a catalog text. A host-only port: modules cannot register or replace it.</summary>
public interface IMetadataProposalApplier
{
    /// <summary>
    /// Compares the stored value with the one the proposal was based on and writes the proposed one. <see cref="MetadataDecisionStatus.Decided"/> means that
    /// the catalog holds the proposed value now, either through this call or because it already held exactly that value.
    /// </summary>
    Task<MetadataDecisionStatus> ApplyAsync(MetadataProposal proposal, MetadataDecider decider, CancellationToken ct = default);

    /// <summary>
    /// The ids of the proposals (of any kind) whose proposed value the catalog holds exactly. Such a proposal cannot be rejected: the answer would say
    /// that the value is refused while it is in force.
    /// </summary>
    Task<IReadOnlySet<string>> FindInForceAsync(IReadOnlyCollection<MetadataProposal> proposals, CancellationToken ct = default);

    /// <summary>What became of approved texts, by proposal id. A proposal that is not an approved text, or whose table is gone, is absent.</summary>
    Task<IReadOnlyDictionary<string, MetadataTextState>> ReadTextStatesAsync(IReadOnlyCollection<MetadataProposal> proposals, CancellationToken ct = default);
}

/// <param name="InForce">The text in the catalog is still the one this proposal set.</param>
/// <param name="SourceText">The different text a source brought since, or null.</param>
public sealed record MetadataTextState(bool InForce, string? SourceText);

/// <summary>
/// Routes an approved change to the one service that owns the control, with the decider as its caller. A relaxation therefore needs the authority of the
/// direct edit and leaves its audit entries; nothing here writes past those services.
/// </summary>
public sealed class MetadataProposalApplier(
    ITableMetadataRepository tables,
    IDatasetCatalogAdminService settings,
    IColumnClassificationService columnClassifications,
    IClassificationAdminService masks,
    IClassificationRepository classifications,
    IProtectionSnapshotProvider protections,
    ITableRelationRepository relations,
    IDataContractStore contracts,
    IDataContractSnapshotProvider contractSnapshots) : IMetadataProposalApplier
{
    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IDatasetCatalogAdminService _settings = settings ?? throw new ArgumentNullException(nameof(settings));
    private readonly IColumnClassificationService _columnClassifications = columnClassifications ?? throw new ArgumentNullException(nameof(columnClassifications));
    private readonly IClassificationAdminService _masks = masks ?? throw new ArgumentNullException(nameof(masks));
    private readonly IClassificationRepository _classifications = classifications ?? throw new ArgumentNullException(nameof(classifications));
    private readonly IProtectionSnapshotProvider _protections = protections ?? throw new ArgumentNullException(nameof(protections));
    private readonly ITableRelationRepository _relations = relations ?? throw new ArgumentNullException(nameof(relations));
    private readonly IDataContractStore _contracts = contracts ?? throw new ArgumentNullException(nameof(contracts));
    private readonly IDataContractSnapshotProvider _contractSnapshots = contractSnapshots ?? throw new ArgumentNullException(nameof(contractSnapshots));

    /// <summary>The value a relationship proposal carries.</summary>
    private sealed record ProposedRelation(string Name, string Parent, string Child, IReadOnlyList<string> ParentColumns, IReadOnlyList<string> ChildColumns);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public async Task<MetadataDecisionStatus> ApplyAsync(MetadataProposal proposal, MetadataDecider decider, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposal);
        ArgumentNullException.ThrowIfNull(decider);
        if (proposal.ProposedValue is null)
        {
            return MetadataDecisionStatus.NotApplicable;
        }

        if (IsContractKind(proposal.ChangeKind))
        {
            return await ApplyContractAsync(proposal, decider, ct).ConfigureAwait(false);
        }

        if (!DatasetId.TryParse(proposal.TableKey, out var id))
        {
            return MetadataDecisionStatus.TargetNotAvailable;
        }

        return proposal.ChangeKind switch
        {
            MetadataProposalKinds.TableRelation => await ApplyRelationAsync(proposal, ct).ConfigureAwait(false),
            MetadataProposalKinds.TableProtectionClass or MetadataProposalKinds.TableMinGroupSize or MetadataProposalKinds.TableNonPersonal or MetadataProposalKinds.TableRequiredFilterColumns =>
                await ApplySettingAsync(proposal, id, decider, ct).ConfigureAwait(false),
            MetadataProposalKinds.ColumnClassification or MetadataProposalKinds.ColumnProtectionClass or MetadataProposalKinds.ColumnMaskingRule =>
                await ApplyColumnControlAsync(proposal, id, decider, ct).ConfigureAwait(false),
            _ => MetadataDecisionStatus.NotApplicable,
        };
    }

    public async Task<IReadOnlySet<string>> FindInForceAsync(IReadOnlyCollection<MetadataProposal> proposals, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposals);
        var tables = await LoadAsync(proposals.Where(p => !IsContractKind(p.ChangeKind) && p.ChangeKind != MetadataProposalKinds.TableRelation), ct).ConfigureAwait(false);
        var inForce = new HashSet<string>(StringComparer.Ordinal);
        foreach (var proposal in proposals.Where(p => p.ProposedValue is not null))
        {
            if (await IsInForceAsync(proposal, tables, ct).ConfigureAwait(false))
            {
                inForce.Add(proposal.Id);
            }
        }

        return inForce;
    }

    public async Task<IReadOnlyDictionary<string, MetadataTextState>> ReadTextStatesAsync(IReadOnlyCollection<MetadataProposal> proposals, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(proposals);
        var texts = proposals.Where(p => p.Status == MetadataProposalStatus.Approved && MetadataProposalKinds.TextOf(p.ChangeKind) is not null).ToList();
        var tables = await LoadAsync(texts, ct).ConfigureAwait(false);
        var result = new Dictionary<string, MetadataTextState>(StringComparer.Ordinal);
        foreach (var proposal in texts)
        {
            if (tables.TryGetValue(proposal.TableKey, out var table))
            {
                var approval = ReviewedCatalogTexts.Approval(table, proposal.ColumnName, MetadataProposalKinds.TextOf(proposal.ChangeKind)!.Value);
                var isOrigin = approval is { } a && a.Origin == proposal.Id;
                result[proposal.Id] = new MetadataTextState(isOrigin, isOrigin ? approval!.Value.SourceText : null);
            }
        }

        return result;
    }

    private async Task<Dictionary<string, TableMetadata>> LoadAsync(IEnumerable<MetadataProposal> proposals, CancellationToken ct)
    {
        var ids = proposals.Select(p => p.TableKey).Distinct(StringComparer.Ordinal).Select(k => DatasetId.TryParse(k, out var id) ? id : (TableIdentifier?)null).OfType<TableIdentifier>().ToList();
        return ids.Count == 0 ? [] : (await _tables.GetTablesAsync(ids, ct).ConfigureAwait(false)).ToDictionary(t => DataContractKeys.TableKey(t.Identifier), StringComparer.Ordinal);
    }

    private async Task<bool> IsInForceAsync(MetadataProposal proposal, Dictionary<string, TableMetadata> tables, CancellationToken ct)
    {
        if (IsContractKind(proposal.ChangeKind))
        {
            return await _contracts.FindByTableKeyAsync(proposal.TableKey, ct).ConfigureAwait(false) is { } contract
                && Change(contract, proposal) is var (current, _) && IsProposed(proposal, current);
        }

        if (proposal.ChangeKind == MetadataProposalKinds.TableRelation)
        {
            return ReadRelation(proposal) is { } wanted && DatasetId.TryParse(wanted.Parent, out var parent) && DatasetId.TryParse(wanted.Child, out var child)
                && await IsDeclaredAsync(wanted, parent, child, ct).ConfigureAwait(false);
        }

        if (!tables.TryGetValue(proposal.TableKey, out var table))
        {
            return false;
        }

        return MetadataProposalKinds.TextOf(proposal.ChangeKind) is { } field
            ? ReviewedCatalogTexts.Compare(table, new ReviewedTextEdit(proposal.ColumnName, field, proposal.CurrentValue, proposal.ProposedValue!, proposal.Id)) == ReviewedTextState.InPlace
            : IsProposed(proposal, await CurrentControlAsync(proposal, table, ct).ConfigureAwait(false));
    }

    private static bool IsContractKind(string changeKind) =>
        changeKind.StartsWith("contract.", StringComparison.Ordinal) || changeKind.StartsWith(MetadataProposalKinds.AssertionPrefix, StringComparison.Ordinal);

    /// <summary>The stored value of a table or column control in the form the import plan uses; null for an unknown kind or column.</summary>
    private async Task<string?> CurrentControlAsync(MetadataProposal proposal, TableMetadata table, CancellationToken ct)
    {
        var column = proposal.ColumnName ?? string.Empty;
        switch (proposal.ChangeKind)
        {
            case MetadataProposalKinds.TableProtectionClass:
                return (await _protections.GetAsync(table.Identifier, ct).ConfigureAwait(false)).DeclaredTableClass.ToCanonicalName();
            case MetadataProposalKinds.TableMinGroupSize:
                return table.EffectiveMinGroupSize?.ToString(CultureInfo.InvariantCulture);
            case MetadataProposalKinds.TableNonPersonal:
                return table.EffectiveNonPersonal ? "true" : "false";
            case MetadataProposalKinds.TableRequiredFilterColumns:
                return string.Join(',', table.Table.RequiredFilterColumns.OrderBy(c => c, StringComparer.OrdinalIgnoreCase));
            case MetadataProposalKinds.ColumnMaskingRule:
                return table.ColumnMaskingRules.TryGetValue(column, out var rule) ? rule.RuleType : null;
            case MetadataProposalKinds.ColumnClassification:
                var code = (await GlobalCodeAsync(table, column, ct).ConfigureAwait(false))?.Code;

                // A class that replaces a category is stored as "no category" and a class that is at least the proposed one.
                return code is null && proposal.CurrentValue is not null && ProtectionClassExtensions.TryParse(proposal.ProposedValue, out var wanted)
                    && await ColumnClassAsync(table, column, ct).ConfigureAwait(false) >= wanted
                    ? proposal.ProposedValue
                    : code;
            case MetadataProposalKinds.ColumnProtectionClass:
                return (await ColumnClassAsync(table, column, ct).ConfigureAwait(false))?.ToCanonicalName();
            default:
                return null;
        }
    }

    private async Task<ProtectionClass?> ColumnClassAsync(TableMetadata table, string column, CancellationToken ct)
    {
        if (!table.Columns.Any(c => string.Equals(c.ColumnName, column, StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        var protection = await _protections.GetAsync(table.Identifier, ct).ConfigureAwait(false);
        return protection.Columns.FirstOrDefault(c => string.Equals(c.Key, column, StringComparison.OrdinalIgnoreCase)).Value?.EffectiveClass ?? protection.TableClass;
    }

    private async Task<ColumnClassification?> GlobalCodeAsync(TableMetadata table, string column, CancellationToken ct)
    {
        var rows = await EffectiveColumnClassifications.ReadAsync(_classifications, table, ct).ConfigureAwait(false);
        return rows.FirstOrDefault(r => string.Equals(r.Key, column, StringComparison.OrdinalIgnoreCase)).Value?.FirstOrDefault(r => r.Scope == ClassificationScopes.Global);
    }

    /// <summary>True when the key pairs are declared, under any name and from either side.</summary>
    private async Task<bool> IsDeclaredAsync(ProposedRelation wanted, TableIdentifier parent, TableIdentifier child, CancellationToken ct)
    {
        var stored = (await _relations.GetRelationsForTableAsync(parent, ct).ConfigureAwait(false)).Where(r => r.ChildTableIdentifier == child)
            .Concat((await _relations.GetRelationsForTableAsync(child, ct).ConfigureAwait(false)).Where(r => r.ChildTableIdentifier == parent).Select(r => r.Inverted()));
        return stored.Any(r => Pairs(r.JoinKeysParent, r.JoinKeysChild).SetEquals(Pairs(wanted.ParentColumns, wanted.ChildColumns)));
    }

    /// <summary>A retired contract is stored as deprecated, so that state is the proposed one.</summary>
    private static bool IsProposed(MetadataProposal proposal, string? current) =>
        string.Equals(current, proposal.ProposedValue, StringComparison.Ordinal)
        || (proposal is { ChangeKind: MetadataProposalKinds.ContractStatus, ProposedValue: "RETIRED" } && current == "DEPRECATED");

    /// <summary>Decided when the value is already in place, StateChanged when it is neither the old nor the proposed one, null when it is to be written.</summary>
    private static MetadataDecisionStatus? Compare(MetadataProposal proposal, string? current) =>
        IsProposed(proposal, current) ? MetadataDecisionStatus.Decided
        : string.Equals(current ?? string.Empty, proposal.CurrentValue ?? string.Empty, StringComparison.Ordinal) ? null
        : MetadataDecisionStatus.StateChanged;

    private async Task<MetadataDecisionStatus> ApplySettingAsync(MetadataProposal proposal, TableIdentifier id, MetadataDecider decider, CancellationToken ct)
    {
        // The entity tag is read before the value it protects, so a change in between makes the write fail its precondition.
        var before = await _settings.GetAsync(decider.Principal, DatasetId.Format(id), ct).ConfigureAwait(false);
        var table = before.IsSuccess ? await _tables.GetTableMetadataAsync(id, ct).ConfigureAwait(false) : null;
        if (table is null || before.Snapshot is not { } snapshot || before.ETag is not { } etag)
        {
            return before.IsSuccess ? MetadataDecisionStatus.TargetNotAvailable : Map(before.Outcome);
        }

        var value = proposal.ProposedValue!;
        var edit = new DatasetCatalogEdit(null, null, null);
        switch (proposal.ChangeKind)
        {
            case MetadataProposalKinds.TableProtectionClass:
                if (!ProtectionClassExtensions.TryParse(value, out var protectionClass))
                {
                    return MetadataDecisionStatus.NotApplicable;
                }

                edit = edit with { Protection = new DatasetProtectionEdit(protectionClass, snapshot.Protection?.MaskCategory) };
                break;
            case MetadataProposalKinds.TableMinGroupSize:
                edit = edit with { MinGroupSize = value };
                break;
            case MetadataProposalKinds.TableNonPersonal:
                edit = edit with { NonPersonal = value == "true" };
                break;
            default:
                edit = edit with { RequiredFilters = new DatasetRequiredFilters(value.Split(',', StringSplitOptions.RemoveEmptyEntries), snapshot.RequiredFilters.Groups) };
                break;
        }

        var current = await CurrentControlAsync(proposal, table, ct).ConfigureAwait(false);
        if (Compare(proposal, current) is { } known)
        {
            return known;
        }

        var result = await _settings.ApplyAsync(decider.Principal, DatasetId.Format(id), edit with { IfMatch = [etag], CallerContext = decider.Context }, "proposal", ct).ConfigureAwait(false);
        return result.IsSuccess ? MetadataDecisionStatus.Decided : Map(result.Outcome);
    }

    private static MetadataDecisionStatus Map(DatasetCatalogOutcome outcome) => outcome switch
    {
        DatasetCatalogOutcome.Forbidden => MetadataDecisionStatus.Forbidden,
        DatasetCatalogOutcome.NotFound => MetadataDecisionStatus.TargetNotAvailable,
        DatasetCatalogOutcome.PreconditionFailed => MetadataDecisionStatus.StateChanged,
        DatasetCatalogOutcome.Unavailable => throw new InvalidOperationException("The catalog settings are not available."),
        _ => MetadataDecisionStatus.NotApplicable,
    };

    private async Task<MetadataDecisionStatus> ApplyColumnControlAsync(MetadataProposal proposal, TableIdentifier id, MetadataDecider decider, CancellationToken ct)
    {
        var table = await _tables.GetTableMetadataAsync(id, ct).ConfigureAwait(false);
        var column = table?.Columns.FirstOrDefault(c => string.Equals(c.ColumnName, proposal.ColumnName, StringComparison.OrdinalIgnoreCase));
        if (table is null || column is null)
        {
            return MetadataDecisionStatus.TargetNotAvailable;
        }

        if (proposal.ChangeKind == MetadataProposalKinds.ColumnMaskingRule)
        {
            return await ApplyMaskAsync(proposal, table, column, decider, ct).ConfigureAwait(false);
        }

        var protection = await _protections.GetAsync(id, ct).ConfigureAwait(false);
        var effectiveClass = protection.Columns.TryGetValue(column.ColumnName, out var own) ? own.EffectiveClass : protection.TableClass;
        var isClass = ProtectionClassExtensions.TryParse(proposal.ProposedValue, out var wantedClass);
        ColumnClassificationEdit edit;
        if (proposal.ChangeKind == MetadataProposalKinds.ColumnProtectionClass)
        {
            if (!isClass)
            {
                return MetadataDecisionStatus.NotApplicable;
            }

            if (Compare(proposal, await CurrentControlAsync(proposal, table, ct).ConfigureAwait(false)) is { } known)
            {
                return known;
            }

            edit = new ColumnClassificationEdit(null, null, null, new ProtectionEdit(wantedClass, own?.EffectiveMaskCategory));
            return await WriteAsync(ClassificationAdminScope.Local).ConfigureAwait(false);
        }

        var code = await GlobalCodeAsync(table, column.ColumnName, ct).ConfigureAwait(false);
        if (Compare(proposal, await CurrentControlAsync(proposal, table, ct).ConfigureAwait(false)) is { } state)
        {
            return state;
        }

        // A code a person set since the import wins over the document, like in the plan.
        if (code is null || ClassificationSource.Rank(code.Source) >= ClassificationSource.ManualRank)
        {
            return MetadataDecisionStatus.StateChanged;
        }

        // A protection class as the new value removes the category. The class of the column is written only when that raises it.
        edit = isClass
            ? new ColumnClassificationEdit(null, null, [code.Code], wantedClass > effectiveClass ? new ProtectionEdit(wantedClass, own?.EffectiveMaskCategory) : null)
            : new ColumnClassificationEdit(null, [proposal.ProposedValue!], [code.Code], null);
        return await WriteAsync(ClassificationAdminScope.Global).ConfigureAwait(false);

        async Task<MetadataDecisionStatus> WriteAsync(ClassificationAdminScope scope)
        {
            var result = await _columnClassifications.ApplyAsync(
                ColumnClassificationCaller.Manual(decider.Context, scope), ColumnRef.ByName(DatasetId.Format(id), column.ColumnName), edit, dryRun: false, ct).ConfigureAwait(false);
            return result.Status switch
            {
                DomainServiceStatus.Ok => result.Value!.Outcome is ColumnWriteOutcome.Applied or ColumnWriteOutcome.NoChange ? MetadataDecisionStatus.Decided : MetadataDecisionStatus.StateChanged,
                DomainServiceStatus.Forbidden => MetadataDecisionStatus.Forbidden,
                DomainServiceStatus.NotFound => MetadataDecisionStatus.TargetNotAvailable,
                _ => MetadataDecisionStatus.NotApplicable,
            };
        }
    }

    private async Task<MetadataDecisionStatus> ApplyMaskAsync(MetadataProposal proposal, TableMetadata table, TableColumn column, MetadataDecider decider, CancellationToken ct)
    {
        if (Compare(proposal, await CurrentControlAsync(proposal, table, ct).ConfigureAwait(false)) is { } known)
        {
            return known;
        }

        // The rule keeps the visibility of the column texts that is stored now.
        var columnId = column.Id.ToString();
        var overrides = await _classifications.GetColumnMaskOverridesAsync(columnId, ClassificationScopes.Global, ct).ConfigureAwait(false);
        var text = overrides.FirstOrDefault(o => o.Code is null && ClassificationScopes.IsGlobal(o.Scope))?.CatalogText ?? CatalogTextVisibility.Visible;
        var (functionCode, parameters, keyRef) = MaskingRuleOverrideMapper.FromRule(new MaskingRule { RuleType = proposal.ProposedValue! });
        if (!ClassificationMaskFunctions.TryParse(functionCode, out var function))
        {
            return MetadataDecisionStatus.NotApplicable;
        }

        var caller = new ClassificationAdminCaller(
            decider.Context.UserSid.Value,
            ControlPlanePrivileges.IsGovernanceAdministrator(decider.Context),
            IsGatewayAdmin: ControlPlanePrivileges.IsGatewayAdministrator(decider.Principal));
        var result = await _masks.UpsertMaskOverrideAsync(caller, columnId, null, new MaskRuleInput(function, parameters, keyRef, text), ClassificationAdminScope.Global, ct).ConfigureAwait(false);
        return result.Status switch
        {
            ClassificationAdminStatus.Ok => MetadataDecisionStatus.Decided,
            ClassificationAdminStatus.Forbidden => MetadataDecisionStatus.Forbidden,
            ClassificationAdminStatus.NotFound => MetadataDecisionStatus.TargetNotAvailable,
            _ => MetadataDecisionStatus.NotApplicable,
        };
    }

    private async Task<MetadataDecisionStatus> ApplyRelationAsync(MetadataProposal proposal, CancellationToken ct)
    {
        var wanted = ReadRelation(proposal);
        if (wanted is null || !DatasetId.TryParse(wanted.Parent, out var parent) || !DatasetId.TryParse(wanted.Child, out var child)
            || RelationKeyRules.Validate(wanted.ParentColumns, wanted.ChildColumns) is not null)
        {
            return MetadataDecisionStatus.NotApplicable;
        }

        if (await IsDeclaredAsync(wanted, parent, child, ct).ConfigureAwait(false))
        {
            return MetadataDecisionStatus.Decided;
        }

        try
        {
            var written = await _relations.CreateRelationIfAbsentAsync(
                new TableRelation
                {
                    RelationName = wanted.Name,
                    ParentTableIdentifier = parent,
                    ChildTableIdentifier = child,
                    JoinKeysParent = wanted.ParentColumns,
                    JoinKeysChild = wanted.ChildColumns,
                },
                ct).ConfigureAwait(false);

            // An existing relation with this name is the proposed one only when its keys are the same.
            return written.Created || !written.KeysChanged ? MetadataDecisionStatus.Decided : MetadataDecisionStatus.StateChanged;
        }
        catch (InvalidRelationException)
        {
            return MetadataDecisionStatus.TargetNotAvailable;
        }
    }

    /// <summary>The parent table a relationship proposal names, or null when its value cannot be read.</summary>
    internal static TableIdentifier? ParentOf(MetadataProposal proposal) => ReadRelation(proposal) is { } relation && DatasetId.TryParse(relation.Parent, out var parent) ? parent : null;

    private static ProposedRelation? ReadRelation(MetadataProposal proposal)
    {
        try
        {
            return JsonSerializer.Deserialize<ProposedRelation>(proposal.ProposedValue ?? "null", Json) is { Name: not null, ParentColumns: not null, ChildColumns: not null } relation ? relation : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static HashSet<string> Pairs(IReadOnlyList<string> parent, IReadOnlyList<string> child) => parent.Zip(child, (p, c) => p + "=" + c).ToHashSet(StringComparer.OrdinalIgnoreCase);

    private async Task<MetadataDecisionStatus> ApplyContractAsync(MetadataProposal proposal, MetadataDecider decider, CancellationToken ct)
    {
        if (!ControlPlanePrivileges.HoldsGovernanceAdminRole(decider.Principal))
        {
            return MetadataDecisionStatus.Forbidden;
        }

        var contract = await _contracts.FindByTableKeyAsync(proposal.TableKey, ct).ConfigureAwait(false);
        if (contract is null)
        {
            return MetadataDecisionStatus.TargetNotAvailable;
        }

        if (Change(contract, proposal) is not var (current, changed))
        {
            return MetadataDecisionStatus.NotApplicable;
        }

        if (Compare(proposal, current) is { } known)
        {
            return known;
        }

        var result = await _contracts.UpsertAsync(
            changed with { Assertions = [.. changed.Assertions.Select(a => a.WithoutResult())], UpdatedBy = decider.Context.UserSid.Value, UpdatedAt = decider.At }, contract.RowVersion, ct).ConfigureAwait(false);
        _contractSnapshots.Invalidate();
        return result.Status == ContractWriteStatus.Conflict ? MetadataDecisionStatus.StateChanged : MetadataDecisionStatus.Decided;
    }

    /// <summary>The current value of the field and the contract with the proposed one; null for a field or value that cannot be written.</summary>
    private static (string? Current, StoredContract Changed)? Change(StoredContract contract, MetadataProposal proposal)
    {
        var value = proposal.ProposedValue!;
        switch (proposal.ChangeKind)
        {
            case MetadataProposalKinds.ContractStatus when value is "RETIRED" or "DRAFT":
                // The store has no retired state: a retired contract is kept as deprecated.
                var status = contract.Status switch { DataContractStatus.Active or DataContractStatus.Broken => "ACTIVE", DataContractStatus.Deprecated => "DEPRECATED", _ => "DRAFT" };
                return (status, contract with { Status = value == "DRAFT" ? DataContractStatus.Draft : DataContractStatus.Deprecated });
            case MetadataProposalKinds.ContractEnforcement when Enum.TryParse<ContractEnforcement>(value, ignoreCase: true, out var enforcement) && Enum.IsDefined(enforcement):
                return (contract.Enforcement.ToString().ToUpperInvariant(), contract with { Enforcement = enforcement });
            case MetadataProposalKinds.ContractResultMaxAge when int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var minutes) && minutes > 0:
                return ((contract.ResultMaxAgeMinutes ?? (int)DataContractKeys.DefaultResultMaxAge.TotalMinutes).ToString(CultureInfo.InvariantCulture), contract with { ResultMaxAgeMinutes = minutes });
            default:
                var assertion = contract.Assertions.FirstOrDefault(a => MetadataProposalKinds.Of(MetadataProposalKinds.AssertionPrefix + a.AssertionId) == proposal.ChangeKind);
                return assertion is not null && AssertionDefinition.Parse(assertion.AssertionId, value) is { } definition
                    ? (AssertionDefinition.Serialize(assertion), contract with { Assertions = [.. contract.Assertions.Select(a => a == assertion ? definition : a)] })
                    : null;
        }
    }
}

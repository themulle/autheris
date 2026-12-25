namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Contracts;
using Autheris.Application.Governance.Metadata;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Odcs;

public enum ContractApplyStatus
{
    Applied,

    /// <summary>The plan holds a rejected item. Nothing was written.</summary>
    Rejected,

    /// <summary>The plan holds a proposal and the caller did not name its hash (or named another one). Nothing was written.</summary>
    HashRequired,

    /// <summary>A contract was changed by someone else since the plan was built. Nothing further was written.</summary>
    Conflict,
}

/// <summary>
/// What an apply did. <see cref="Proposals"/> counts the new proposals; one that is already pending with the same value is not stored again.
/// <see cref="NotApplied"/> counts the items of kinds the apply does not write yet (table and column controls).
/// </summary>
public sealed record ContractApplyResult(ContractApplyStatus Status, string RunId, int Contracts, int Proposals, int NotApplied);

/// <summary>
/// Applies a plan: it writes the contract level items that the plan marks <see cref="PlanAction.Apply"/> and stores every
/// <see cref="PlanAction.Propose"/> item as a proposal that a second person decides. It never lowers a protection: a relaxation exists only as a
/// proposal. Table and column controls are planned and proposed, but their direct application waits for the catalog write path and is counted in
/// <see cref="ContractApplyResult.NotApplied"/>. A plan with a rejection is never applied, a plan with a proposal needs its hash, and a contract that
/// changed since the plan was built stops the apply (the contracts written before it stay, the run is not marked applied).
/// </summary>
public sealed class ContractPlanApplier(IDataContractStore contracts, IMetadataProposalStore proposals, TimeProvider? timeProvider = null)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull };

    private readonly IDataContractStore _contracts = contracts ?? throw new ArgumentNullException(nameof(contracts));
    private readonly IMetadataProposalStore _proposals = proposals ?? throw new ArgumentNullException(nameof(proposals));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<ContractApplyResult> ApplyAsync(
        ContractPlan plan,
        string? expectedPlanHash,
        string actor,
        TimeSpan proposalLifetime,
        string? commitId = null,
        string? repository = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentException.ThrowIfNullOrWhiteSpace(actor);
        var runId = Guid.NewGuid().ToString("D");
        if (plan.HasRejections)
        {
            return new ContractApplyResult(ContractApplyStatus.Rejected, runId, 0, 0, 0);
        }

        if (plan.HasProposals && !string.Equals(expectedPlanHash, plan.PlanHash, StringComparison.Ordinal))
        {
            return new ContractApplyResult(ContractApplyStatus.HashRequired, runId, 0, 0, 0);
        }

        var now = _time.GetUtcNow();
        var targets = plan.Targets.ToDictionary(t => t.Key, StringComparer.Ordinal);
        var proposed = plan.Items.Where(i => i.Action == PlanAction.Propose).Select(i => ToProposal(i, targets, runId, actor, now, now + proposalLifetime)).ToList();
        var desired = plan.Targets.Select(t => (Target: t, Contract: Fold(t, plan.ItemsOf(t.Key), actor, now))).ToList();
        foreach (var (_, contract) in desired)
        {
            if (contract is not null)
            {
                DataContractKeys.Validate(contract);
            }
        }

        await _proposals.RecordRunAsync(new MetadataImportRun(runId, "odcs", commitId, repository, plan.PlanHash, plan.DocumentCount, actor), ct).ConfigureAwait(false);
        var written = 0;
        foreach (var (target, contract) in desired)
        {
            if (contract is null)
            {
                continue;
            }

            var result = await _contracts.UpsertAsync(contract, target.Existing?.RowVersion ?? 0, ct).ConfigureAwait(false);
            if (result.Status == ContractWriteStatus.Conflict)
            {
                return new ContractApplyResult(ContractApplyStatus.Conflict, runId, written, 0, 0);
            }

            written++;
        }

        var count = await _proposals.AddMissingAsync(proposed, ct).ConfigureAwait(false);
        var notApplied = plan.Items.Count(i => i.IsUnappliedControl);
        await _proposals.MarkRunAppliedAsync(
            runId,
            now,
            JsonSerializer.Serialize(new { contracts = written, proposals = count, notApplied }, Json),
            ct).ConfigureAwait(false);
        return new ContractApplyResult(ContractApplyStatus.Applied, runId, written, count, notApplied);
    }

    private static MetadataProposal ToProposal(PlanItem item, Dictionary<string, ContractTarget> targets, string runId, string actor, DateTimeOffset now, DateTimeOffset expiresAt)
    {
        var (current, proposed) = (item.OldValue, item.NewValue);
        if (AssertionIdOf(item.Field) is { } id)
        {
            // The plan shows a digest of the rule. The reviewer needs both definitions, and the approval writes the new one.
            var target = targets[item.Table];
            current = AssertionDefinition.Serialize(target.Existing!.Assertions.First(a => a.AssertionId == id));
            proposed = AssertionDefinition.Serialize(target.Assertions[id]);
        }

        return new MetadataProposal(
            Guid.NewGuid().ToString("D"),
            runId,
            item.Table,
            item.Column,
            ChangeKind(item.Field),
            current,
            proposed,
            MetadataStateHash.Compute(item.Table, item.Column, item.Field, current),
            MetadataProposalStatus.Pending,
            actor,
            now,
            expiresAt)
        {
            Justification = item.Justification,
        };
    }

    private static string? AssertionIdOf(string field) => field.StartsWith("assertion.", StringComparison.Ordinal) ? field["assertion.".Length..] : null;

    /// <summary>The field as a change kind. A longer field (it holds the id of an assertion) keeps its start and gets a hash, so two of them stay distinct.</summary>
    internal static string ChangeKind(string field) => field.Length <= MetadataProposal.MaxChangeKindLength
        ? field
        : string.Concat(field.AsSpan(0, MetadataProposal.MaxChangeKindLength - 17), "~", MetadataStateHash.Compute(field).AsSpan(0, 16));

    /// <summary>The contract with the applicable items folded in; null when no item changes the contract.</summary>
    internal static StoredContract? Fold(ContractTarget target, IEnumerable<PlanItem> items, string actor, DateTimeOffset now)
    {
        var apply = items.Where(i => i.Action == PlanAction.Apply && !PlanItem.IsControl(i.Field)).ToList();
        if (apply.Count == 0)
        {
            return null;
        }

        var table = target.Table.Table;
        var contract = target.Existing ?? new StoredContract(
            "odcs-" + Guid.NewGuid().ToString("N"),
            target.Key,
            table.Domain,
            table.Schema,
            table.TableName,
            target.Document.Version,
            DataContractStatus.Draft,
            ContractEnforcement.Warn,
            [],
            actor,
            now,
            now,
            SourceContractId: target.Document.Id,
            SourceObject: target.SchemaObject.Name);
        var assertions = contract.Assertions.ToDictionary(a => a.AssertionId, StringComparer.OrdinalIgnoreCase);
        foreach (var item in apply)
        {
            switch (item.Field)
            {
                case "contract.create":
                    contract = contract with
                    {
                        Version = target.Document.Version,
                        Status = target.Document.Status switch { Documents.DocumentStatus.Active => DataContractStatus.Active, Documents.DocumentStatus.Deprecated => DataContractStatus.Deprecated, _ => DataContractStatus.Draft },
                    };
                    break;
                case "contract.source":
                    contract = contract with { SourceContractId = target.Document.Id, SourceObject = target.SchemaObject.Name };
                    break;
                case "contract.version":
                    contract = contract with { Version = item.NewValue! };
                    break;
                case "contract.status":
                    contract = contract with { Status = item.NewValue == "ACTIVE" ? DataContractStatus.Active : item.NewValue == "DEPRECATED" ? DataContractStatus.Deprecated : DataContractStatus.Draft };
                    break;
                case "contract.enforcement":
                    contract = contract with { Enforcement = item.NewValue == "BLOCK" ? ContractEnforcement.Block : ContractEnforcement.Warn };
                    break;
                case "contract.resultMaxAgeMinutes":
                    contract = contract with { ResultMaxAgeMinutes = int.Parse(item.NewValue!, CultureInfo.InvariantCulture) };
                    break;
                default:
                    if (AssertionIdOf(item.Field) is { } id && target.Assertions.TryGetValue(id, out var assertion))
                    {
                        assertions[id] = assertion;
                    }

                    break;
            }
        }

        return contract with { Assertions = [.. assertions.Values.Select(a => a.WithoutResult()).OrderBy(a => a.AssertionId, StringComparer.Ordinal)], UpdatedBy = actor, UpdatedAt = now };
    }
}

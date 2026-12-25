namespace Autheris.Modules.DataProducts.Plan;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Governance.Contracts;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Odcs;
using Microsoft.Extensions.Options;

/// <summary>A document of an import request. The content is released as soon as it has been read.</summary>
public sealed class ImportDocument(string? path, string content)
{
    /// <summary>The path in the source repository, for messages only.</summary>
    public string? Path { get; } = path;

    internal string? Content { get; set; } = content;
}

public sealed record ContractImportRequest(IReadOnlyList<ImportDocument> Documents, string? Commit, string? Repository, string? PlanHash, bool DryRun);

/// <summary>A document that was read, or refused with the reason. <paramref name="Contract"/> is null for a refused one.</summary>
public sealed record ReadDocument(int Index, string? Path, OdcsContract? Contract, IReadOnlyList<DocumentFinding> Findings, DocumentRejectedException? Rejection);

public enum ContractImportStatus
{
    Planned,
    Applied,

    /// <summary>A document or an item of the plan is refused. Nothing was written.</summary>
    Rejected,

    PlanHashRequired,
    PlanHashMismatch,

    /// <summary>A contract was changed by someone else during the apply. The contracts written before it stay; the run is not marked applied.</summary>
    Conflict,
}

/// <summary>The outcome of an import. <paramref name="Applied"/> is set after an apply that started to write.</summary>
public sealed record ContractImportOutcome(ContractImportStatus Status, ContractPlan Plan, IReadOnlyList<ReadDocument> Documents, ContractApplyResult? Applied = null)
{
    /// <summary>
    /// The bound terms no glossary holds, with their document and place. They are not part of the plan or its hash: a glossary import in between never
    /// invalidates the plan.
    /// </summary>
    public IReadOnlyList<(int Document, string Path, string Term)> UnknownTerms { get; init; } = [];

    /// <summary>True when no document and no item is refused, so the plan can be applied with its hash.</summary>
    public bool IsApplicable => Documents.All(d => d.Rejection is null) && !Plan.HasRejections;
}

/// <summary>
/// Reads the documents of one request, plans them together and applies the plan. An apply needs the hash of the plan of the same documents against the
/// current state, so what is written is what was reviewed. The start of an apply is on the required audit chain before the first write.
/// </summary>
public sealed class ContractImportService(
    ContractPlanBuilder builder,
    ContractPlanApplier applier,
    IDiscoveryService discovery,
    IDataContractSnapshotProvider snapshots,
    GlossaryProvider glossary,
    IAuditWriter audit,
    IOptions<DataProductsModuleOptions> options,
    TimeProvider? timeProvider = null)
{
    private readonly ContractPlanBuilder _builder = builder ?? throw new ArgumentNullException(nameof(builder));
    private readonly ContractPlanApplier _applier = applier ?? throw new ArgumentNullException(nameof(applier));
    private readonly IDiscoveryService _discovery = discovery ?? throw new ArgumentNullException(nameof(discovery));
    private readonly IDataContractSnapshotProvider _snapshots = snapshots ?? throw new ArgumentNullException(nameof(snapshots));
    private readonly GlossaryProvider _glossary = glossary ?? throw new ArgumentNullException(nameof(glossary));
    private readonly IAuditWriter _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly DataProductsModuleOptions _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<ContractImportOutcome> ImportAsync(ContractImportRequest request, ClaimsPrincipal user, Sid actor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);
        var documents = Read(request.Documents, ct);
        var caller = new CatalogCaller(user, CatalogChannel.Rest);
        var plan = await _builder.BuildAsync(
            [.. documents.Where(d => d.Contract is not null).Select(d => new PlanDocument(d.Index, d.Contract!))],
            new PlanEnvironment(_options.Environment) { DataSources = _options.ServerDataSources },
            (candidates, token) => _discovery.ResolveVisibleColumnsAsync(candidates, caller, token),
            ct).ConfigureAwait(false);
        var outcome = new ContractImportOutcome(ContractImportStatus.Planned, plan, documents)
        {
            UnknownTerms = UnknownTerms(documents, await _glossary.GetAsync(ct).ConfigureAwait(false)),
        };
        if (request.DryRun)
        {
            return outcome;
        }

        if (!outcome.IsApplicable)
        {
            return outcome with { Status = ContractImportStatus.Rejected };
        }

        if (string.IsNullOrWhiteSpace(request.PlanHash))
        {
            return outcome with { Status = ContractImportStatus.PlanHashRequired };
        }

        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(request.PlanHash), Encoding.UTF8.GetBytes(plan.PlanHash)))
        {
            return outcome with { Status = ContractImportStatus.PlanHashMismatch };
        }

        await _audit.RecordRequiredAsync(Started(request, plan, actor), ct).ConfigureAwait(false);
        try
        {
            var result = await _applier.ApplyAsync(plan, plan.PlanHash, actor.Value, TimeSpan.FromDays(_options.ProposalLifetimeDays), request.Commit, request.Repository, ct).ConfigureAwait(false);
            return outcome with { Status = result.Status == ContractApplyStatus.Applied ? ContractImportStatus.Applied : ContractImportStatus.Conflict, Applied = result };
        }
        finally
        {
            _snapshots.Invalidate();
        }
    }

    private static List<(int, string, string)> UnknownTerms(List<ReadDocument> documents, CatalogGlossary glossary)
    {
        var unknown = new List<(int, string, string)>();
        foreach (var document in documents.Where(d => d.Contract is not null))
        {
            for (var t = 0; t < document.Contract!.Schema.Count; t++)
            {
                var table = document.Contract.Schema[t];
                unknown.AddRange(table.Controls.Terms.Where(id => !glossary.Knows(id)).Select(id => (document.Index, $"$.schema[{t}]", id)));
                for (var c = 0; c < table.Properties.Count; c++)
                {
                    unknown.AddRange(table.Properties[c].Controls.Terms.Where(id => !glossary.Knows(id)).Select(id => (document.Index, $"$.schema[{t}].properties[{c}]", id)));
                }
            }
        }

        return unknown;
    }

    private List<ReadDocument> Read(IReadOnlyList<ImportDocument> documents, CancellationToken ct)
    {
        var readOptions = DocumentReadOptions.From(_options);
        var result = new List<ReadDocument>(documents.Count);
        for (var i = 0; i < documents.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var content = documents[i].Content ?? string.Empty;
            documents[i].Content = null;
            try
            {
                var read = OdcsReader.Read(content, readOptions);
                result.Add(new ReadDocument(i, documents[i].Path, read.Contract, read.Findings, null));
            }
            catch (DocumentRejectedException ex)
            {
                result.Add(new ReadDocument(i, documents[i].Path, null, [], ex));
            }
        }

        return result;
    }

    // Codes and counts only, no content of a document.
    private AuditLogEntry Started(ContractImportRequest request, ContractPlan plan, Sid actor) => new()
    {
        EventType = AuditEventTypes.ContractImportApplied,
        ActorSid = actor,
        TargetTable = "contracts.import",
        Decision = "ALLOW",
        DetailsJson = JsonSerializer.Serialize(new
        {
            phase = "apply_started",
            commit = request.Commit,
            planHash = plan.PlanHash,
            documents = plan.DocumentCount,
            tables = plan.Targets.Count,
            proposals = plan.Items.Count(i => i.Action == PlanAction.Propose),
        }),
        OccurredAt = _time.GetUtcNow(),
    };
}

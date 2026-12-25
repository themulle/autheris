namespace Autheris.Modules.DataProducts.Glossaries;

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
using Autheris.Application.Catalog;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Glossary;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Modules.DataProducts.Documents;
using Autheris.Modules.DataProducts.Plan;
using Microsoft.Extensions.Options;

public sealed record GlossaryImportRequest(string Content, string? Path, string? Commit, string? Repository, string? PlanHash, bool DryRun);

public enum GlossaryChange
{
    Add,
    Change,
    Remove,
    Unchanged,
}

/// <summary>What the import does with one term.</summary>
/// <param name="AffectedTables">
/// For a term that stops counting: the number of tables bound to it, counted over the tables the caller of the import may discover. Their bindings stay stored.
/// Null for other changes.
/// </param>
public sealed record GlossaryPlanItem(string Term, GlossaryChange Action, GlossaryTermStatus? Status, int? AffectedTables);

/// <summary>A term another glossary holds. It has to be removed there first.</summary>
public sealed record GlossaryTermConflict(string Term, string GlossaryId);

/// <summary>The outcome of a glossary import. Without a document only <see cref="Rejection"/> is set.</summary>
public sealed record GlossaryImportOutcome(ContractImportStatus Status, GlossaryDocument? Glossary)
{
    public DocumentRejectedException? Rejection { get; init; }

    public IReadOnlyList<DocumentFinding> Findings { get; init; } = [];

    /// <summary>The changes; unchanged terms are only counted.</summary>
    public IReadOnlyList<GlossaryPlanItem> Items { get; init; } = [];

    public int Unchanged { get; init; }

    public IReadOnlyList<GlossaryTermConflict> Conflicts { get; init; } = [];

    /// <summary>Null when the plan cannot be applied.</summary>
    public string? PlanHash { get; init; }

    /// <summary>False when the stored glossary already was the document, so nothing was written.</summary>
    public bool Written { get; init; }
}

/// <summary>
/// Plans and applies a glossary document. The document replaces the glossary with the same id, so a term it no longer holds is removed; the plan names every
/// change and an apply needs its hash. An apply is on the required audit chain before the write.
/// </summary>
public sealed class GlossaryImportService(
    IGlossaryStore store,
    GlossaryProvider glossaries,
    ICatalogSnapshotProvider catalog,
    IDiscoveryService discovery,
    IAuditWriter audit,
    IOptions<DataProductsModuleOptions> options,
    TimeProvider? timeProvider = null)
{
    private readonly IGlossaryStore _store = store ?? throw new ArgumentNullException(nameof(store));
    private readonly GlossaryProvider _glossaries = glossaries ?? throw new ArgumentNullException(nameof(glossaries));
    private readonly ICatalogSnapshotProvider _catalog = catalog ?? throw new ArgumentNullException(nameof(catalog));
    private readonly IDiscoveryService _discovery = discovery ?? throw new ArgumentNullException(nameof(discovery));
    private readonly IAuditWriter _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly DataProductsModuleOptions _options = (options ?? throw new ArgumentNullException(nameof(options))).Value;
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    public async Task<GlossaryImportOutcome> ImportAsync(GlossaryImportRequest request, ClaimsPrincipal user, Sid actor, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(user);
        GlossaryReadResult read;
        try
        {
            read = GlossaryReader.Read(request.Content, DocumentReadOptions.From(_options));
        }
        catch (DocumentRejectedException ex)
        {
            return new GlossaryImportOutcome(request.DryRun ? ContractImportStatus.Planned : ContractImportStatus.Rejected, null) { Rejection = ex };
        }

        var stored = await _store.LoadAllAsync(ct).ConfigureAwait(false);
        var current = stored.Glossaries.FirstOrDefault(g => string.Equals(g.Document.Id, read.Glossary.Id, StringComparison.OrdinalIgnoreCase));
        var plan = await PlanAsync(read, current, stored, user, ct).ConfigureAwait(false);
        if (request.DryRun)
        {
            return plan;
        }

        if (plan.PlanHash is null)
        {
            return plan with { Status = ContractImportStatus.Rejected };
        }

        if (string.IsNullOrWhiteSpace(request.PlanHash))
        {
            return plan with { Status = ContractImportStatus.PlanHashRequired };
        }

        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(request.PlanHash), Encoding.UTF8.GetBytes(plan.PlanHash)))
        {
            return plan with { Status = ContractImportStatus.PlanHashMismatch };
        }

        if (plan.Items.Count == 0 && string.Equals(current?.Document.Version, read.Glossary.Version, StringComparison.Ordinal))
        {
            return plan with { Status = ContractImportStatus.Applied };
        }

        await _audit.RecordRequiredAsync(Started(request, plan, actor), ct).ConfigureAwait(false);
        return await _glossaries.ReplaceAsync(read.Glossary, current?.RowVersion ?? 0, actor.Value, ct).ConfigureAwait(false)
            ? plan with { Status = ContractImportStatus.Applied, Written = true }
            : plan with { Status = ContractImportStatus.Conflict };
    }

    private async Task<GlossaryImportOutcome> PlanAsync(GlossaryReadResult read, StoredGlossary? current, GlossaryStoreSnapshot stored, ClaimsPrincipal user, CancellationToken ct)
    {
        var before = (current?.Document.Concepts ?? []).ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var changes = new List<GlossaryPlanItem>();
        foreach (var concept in read.Glossary.Concepts)
        {
            if (!before.Remove(concept.Id, out var old))
            {
                changes.Add(new GlossaryPlanItem(concept.Id, GlossaryChange.Add, concept.Status, null));
            }
            else if (Canonical(old) != Canonical(concept))
            {
                changes.Add(new GlossaryPlanItem(concept.Id, GlossaryChange.Change, concept.Status, StopsCounting(old, concept) ? 0 : null));
            }
        }

        changes.AddRange(before.Values.Select(c => new GlossaryPlanItem(c.Id, GlossaryChange.Remove, null, 0)));
        var others = stored.Glossaries.Where(g => g != current)
            .SelectMany(g => g.Document.Concepts.Select(c => (c.Id, Glossary: g.Document.Id)))
            .ToDictionary(c => c.Id, c => c.Glossary, StringComparer.OrdinalIgnoreCase);
        var conflicts = read.Glossary.Concepts.Where(c => others.ContainsKey(c.Id)).Select(c => new GlossaryTermConflict(c.Id, others[c.Id])).ToList();
        return new GlossaryImportOutcome(ContractImportStatus.Planned, read.Glossary)
        {
            Findings = read.Findings,
            Items = [.. (await CountTablesAsync(changes, user, ct).ConfigureAwait(false)).OrderBy(i => i.Term, StringComparer.OrdinalIgnoreCase)],
            Unchanged = read.Glossary.Concepts.Count - changes.Count(i => i.Action != GlossaryChange.Remove),
            Conflicts = conflicts,
            PlanHash = conflicts.Count == 0 ? Hash(read.Glossary, current) : null,
        };
    }

    // Counts the bound tables of the terms that stop counting. A table the caller may not discover is not counted, so the number says nothing about it.
    private async Task<List<GlossaryPlanItem>> CountTablesAsync(List<GlossaryPlanItem> changes, ClaimsPrincipal user, CancellationToken ct)
    {
        var ending = changes.Where(i => i.AffectedTables is not null).Select(i => i.Term).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (ending.Count == 0)
        {
            return changes;
        }

        var snapshot = await _catalog.GetSnapshotAsync(ct).ConfigureAwait(false);
        var bound = snapshot.Tables.Where(t => t.Glossary is not null)
            .Select(t => (t.Identifier, Terms: t.Glossary!.TableTerms.Concat(t.Glossary.ColumnTerms.Values.SelectMany(c => c)).Select(c => c.Id).Where(ending.Contains).ToHashSet(StringComparer.OrdinalIgnoreCase)))
            .Where(t => t.Terms.Count > 0)
            .ToList();
        var known = await _discovery.FilterDiscoverableAsync([.. bound.Select(t => t.Identifier)], new CatalogCaller(user, CatalogChannel.Rest), ct).ConfigureAwait(false);
        var counts = bound.Where(t => known.Contains(t.Identifier)).SelectMany(t => t.Terms).CountBy(id => id, StringComparer.OrdinalIgnoreCase).ToDictionary(StringComparer.OrdinalIgnoreCase);
        return changes.ConvertAll(i => i.AffectedTables is null ? i : i with { AffectedTables = counts.GetValueOrDefault(i.Term) });
    }

    private static bool StopsCounting(GlossaryConcept before, GlossaryConcept after) =>
        before.Status != GlossaryTermStatus.Deprecated && after.Status == GlossaryTermStatus.Deprecated;

    /// <summary>Binds an apply to this document and to the stored state it replaces. The number of affected tables is information and not part of it.</summary>
    private static string Hash(GlossaryDocument document, StoredGlossary? current)
    {
        var text = new StringBuilder("glossary-plan-v1\n").Append(document.Id).Append('\n').Append(document.Version).Append('\n').Append(current?.RowVersion ?? 0).Append('\n');
        foreach (var concept in document.Concepts)
        {
            text.Append(Canonical(concept)).Append('\n');
        }

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text.ToString())));
    }

    private static string Canonical(GlossaryConcept concept) => JsonSerializer.Serialize(concept);

    // Codes and counts only, no content of the document.
    private AuditLogEntry Started(GlossaryImportRequest request, GlossaryImportOutcome plan, Sid actor) => new()
    {
        EventType = AuditEventTypes.GlossaryImportApplied,
        ActorSid = actor,
        TargetTable = "glossary.import",
        Decision = "ALLOW",
        DetailsJson = JsonSerializer.Serialize(new
        {
            phase = "apply_started",
            commit = request.Commit,
            planHash = plan.PlanHash,
            added = plan.Items.Count(i => i.Action == GlossaryChange.Add),
            changed = plan.Items.Count(i => i.Action == GlossaryChange.Change),
            removed = plan.Items.Count(i => i.Action == GlossaryChange.Remove),
        }),
        OccurredAt = _time.GetUtcNow(),
    };
}

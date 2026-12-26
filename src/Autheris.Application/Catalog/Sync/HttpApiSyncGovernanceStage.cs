namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>Assigns a Git-synced table to the governance container of its declared owner group (#1940).</summary>
public interface IHttpApiSyncOwnerAssigner
{
    /// <summary>Assigns <paramref name="datasetId"/> to the container <paramref name="domainId"/> as <paramref name="caller"/>; false when refused.</summary>
    Task<bool> AssignAsync(SecurityPrincipalContext caller, Guid domainId, string datasetId, CancellationToken ct);
}

/// <summary>
/// #1940: the governance part of an HTTP/REST API (and plugin table) Git sync. A commit may declare per table a description, an owner group, a
/// protection class, per-column protection class, PII flag and masking rule, and consent entries. The stage plans them with the table plan
/// (same dry run, same <c>planHash</c>) and applies them after the table writes.
/// <list type="bullet">
/// <item>Authorization: any declaration except a description needs the governance role of the sync identity (fail closed, whole commit).</item>
/// <item>Tighten only (the rule of the dbt governance import, R-24): a declared value below the stored one (protection class, PII flag,
/// masking rule) or a move of the table to another container rejects the whole commit before anything is written.</item>
/// <item>Consent reuses the declarative consent manifest (validation, four-eyes / self-grant refusal, secret rule, GITOPS_CONSENT_APPLY audit).</item>
/// <item>Protection classes are written as the ingestion writer (a Data Governance decision keeps precedence, as for the dbt sync).</item>
/// </list>
/// </summary>
public sealed partial class HttpApiSyncGovernanceStage(
    ITableMetadataRepository tables,
    IGovernanceDomainRepository domains,
    IProtectionSnapshotProvider protection,
    IGovernanceCapabilities capabilities,
    IIngestionColumnWriter protectionWriter,
    IDeclarativeManifestPlanner consentPlanner,
    IHttpApiSyncOwnerAssigner ownerAssigner,
    IAuditWriter audit,
    TimeProvider? timeProvider = null)
{
    /// <summary>The system actor of the protection writes; the sync identity is recorded in the governance audit entry.</summary>
    internal const string ProtectionActor = "system:http-api-sync";
    private const int MaxDomainPages = 20;
    private const int DomainPageSize = 100;

    private readonly ITableMetadataRepository _tables = tables ?? throw new ArgumentNullException(nameof(tables));
    private readonly IGovernanceDomainRepository _domains = domains ?? throw new ArgumentNullException(nameof(domains));
    private readonly IProtectionSnapshotProvider _protection = protection ?? throw new ArgumentNullException(nameof(protection));
    private readonly IGovernanceCapabilities _capabilities = capabilities ?? throw new ArgumentNullException(nameof(capabilities));
    private readonly IIngestionColumnWriter _protectionWriter = protectionWriter ?? throw new ArgumentNullException(nameof(protectionWriter));
    private readonly IDeclarativeManifestPlanner _consentPlanner = consentPlanner ?? throw new ArgumentNullException(nameof(consentPlanner));
    private readonly IHttpApiSyncOwnerAssigner _ownerAssigner = ownerAssigner ?? throw new ArgumentNullException(nameof(ownerAssigner));
    private readonly IAuditWriter _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;

    /// <summary>
    /// Plans the declared governance of <paramref name="items"/>; null when the commit declares none (the plan hash is then unchanged). A commit
    /// with declarations and no stage is rejected (fail closed).
    /// </summary>
    internal static Task<HttpApiSyncGovernancePlan?> PlanAsync(
        HttpApiSyncGovernanceStage? stage,
        HttpApiSyncRequest request,
        IReadOnlyList<ParsedHttpApiEntry> entries,
        IReadOnlyList<HttpApiSyncItem> items,
        CancellationToken ct)
    {
        var declared = CollectDeclarations(entries);
        if (declared.Count == 0)
        {
            return Task.FromResult<HttpApiSyncGovernancePlan?>(null);
        }

        if (stage is null)
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceUnavailable, detail: "Declared governance needs the governance services.");
        }

        return stage.PlanCoreAsync(request, declared, items, ct);
    }

    /// <summary>The declarations per (source, table), in file order.</summary>
    private static Dictionary<(string Source, string Table), (ParsedTableGovernance Governance, int FileIndex)> CollectDeclarations(IReadOnlyList<ParsedHttpApiEntry> entries)
    {
        var result = new Dictionary<(string, string), (ParsedTableGovernance, int)>(SourceTableComparer.Instance);
        foreach (var entry in entries)
        {
            var tables = entry.IsPlugin
                ? entry.PluginTables!.Select(static t => (t.Name, t.Governance))
                : (entry.Tables ?? new Dictionary<string, ParsedHttpApiTableOverride>()).Select(static kv => (Name: kv.Key, kv.Value.Governance));
            foreach (var (name, governance) in tables)
            {
                if (governance is not null)
                {
                    result[(entry.SourceName, name)] = (governance, entry.MetadataFileIndex);
                }
            }
        }

        return result;
    }

    private async Task<HttpApiSyncGovernancePlan?> PlanCoreAsync(
        HttpApiSyncRequest request,
        Dictionary<(string Source, string Table), (ParsedTableGovernance Governance, int FileIndex)> declared,
        IReadOnlyList<HttpApiSyncItem> items,
        CancellationToken ct)
    {
        var security = AuthorizeOrThrow(request, declared.Values.Any(static d => d.Governance.NeedsGovernanceRole), _capabilities);
        var context = new PlanContext(this, security);
        var planned = new List<GovernedTable>();
        var warnings = new List<string>();
        var used = new HashSet<(string, string)>(SourceTableComparer.Instance);
        foreach (var item in items)
        {
            if (!declared.TryGetValue((item.SourceName, item.Name), out var declaration))
            {
                continue;
            }

            used.Add((item.SourceName, item.Name));
            if (item.Action is not (HttpApiSyncAction.Create or HttpApiSyncAction.Update or HttpApiSyncAction.Unchanged))
            {
                // A drifted or deactivated table is not owned by this commit: its governance is not touched.
                warnings.Add($"Governance of table '{item.Domain}.{item.Schema}.{item.Name}' was not planned ({item.Action}).");
                continue;
            }

            planned.Add(await PlanTableAsync(context, item, declaration.Governance, declaration.FileIndex, ct).ConfigureAwait(false));
        }

        warnings.AddRange(context.Warnings);
        foreach (var key in declared.Keys.Where(k => !used.Contains(k)))
        {
            warnings.Add($"Governance of 'tables.{key.Table}' in source '{key.Source}' did not match a planned table.");
        }

        if ((planned.Any(static t => t.TableClass is not null) && !_protectionWriter.CanWriteTableProtection) ||
            (planned.Any(static t => t.ColumnProtections.Count > 0) && !_protectionWriter.CanWriteColumns))
        {
            throw new HttpApiSyncRejectedException(HttpApiSyncReasons.GovernanceUnavailable, detail: "Protection writes are not available.");
        }

        var consent = await PlanConsentAsync(request, security, planned, ct).ConfigureAwait(false);
        var reportItems = planned.SelectMany(static t => t.Items).Concat(consent.Items).ToList();
        return new HttpApiSyncGovernancePlan(planned, reportItems, warnings, consent.Manifest, ComputeDigest(reportItems, consent.Manifest));
    }

    /// <summary>
    /// The security context of the sync identity when a declaration needs the governance role; otherwise null. A missing context, a context of
    /// another identity or a missing governance role rejects the commit (fail closed, nothing is written).
    /// </summary>
    private static SecurityPrincipalContext? AuthorizeOrThrow(HttpApiSyncRequest request, bool needsRole, IGovernanceCapabilities capabilities)
    {
        if (!needsRole)
        {
            return null;
        }

        var security = request.Caller?.Security;
        if (security is null ||
            !security.IsAuthenticated ||
            security.Principal is null ||
            security.UserSid != request.Caller!.Sid ||
            !capabilities.IsGovernance(security.Principal))
        {
            throw new HttpApiSyncRejectedException(
                HttpApiSyncReasons.GovernanceRoleRequired,
                detail: "Declaring owner, classification, column governance or consent needs the governance role of the sync identity.");
        }

        return security;
    }

    private static string ComputeDigest(IReadOnlyList<HttpApiSyncGovernanceItem> items, DeclarativeConsentManifest? manifest)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteStartArray("governance");
            foreach (var item in items
                .OrderBy(static i => i.Domain, StringComparer.Ordinal)
                .ThenBy(static i => i.Schema, StringComparer.Ordinal)
                .ThenBy(static i => i.Name, StringComparer.Ordinal)
                .ThenBy(static i => i.Kind, StringComparer.Ordinal)
                .ThenBy(static i => i.Target ?? string.Empty, StringComparer.Ordinal)
                .ThenBy(static i => i.Action, StringComparer.Ordinal)
                .ThenBy(static i => i.Value ?? string.Empty, StringComparer.Ordinal))
            {
                w.WriteStringValue(string.Join('|', item.Domain, item.Schema, item.Name, item.Kind, item.Action, item.Target ?? string.Empty, item.Value ?? string.Empty));
            }

            w.WriteEndArray();

            // The consent justifications are not part of the report lines, but a changed justification changes what is applied.
            w.WriteStartArray("consent");
            foreach (var policy in (manifest?.Policies ?? [])
                .OrderBy(static p => $"{p.Domain}.{p.Schema}.{p.TableName}|{p.GranteeRef}", StringComparer.Ordinal))
            {
                w.WriteStringValue(string.Join(
                    '|',
                    policy.Domain,
                    policy.Schema,
                    policy.TableName,
                    policy.GranteeType,
                    policy.GranteeRef,
                    policy.Effect,
                    policy.ValidUntil?.UtcTicks.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
                    policy.Description ?? string.Empty));
            }

            w.WriteEndArray();
            w.WriteEndObject();
        }

        return Convert.ToHexStringLower(SHA256.HashData(ms.ToArray()));
    }

    /// <summary>Source name and table name, both case-insensitive.</summary>
    private sealed class SourceTableComparer : IEqualityComparer<(string Source, string Table)>
    {
        public static readonly SourceTableComparer Instance = new();

        public bool Equals((string Source, string Table) x, (string Source, string Table) y) =>
            StringComparer.OrdinalIgnoreCase.Equals(x.Source, y.Source) && StringComparer.OrdinalIgnoreCase.Equals(x.Table, y.Table);

        public int GetHashCode((string Source, string Table) obj) =>
            HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Source), StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Table));
    }
}

/// <summary>#1940: the planned governance of one sync commit.</summary>
public sealed class HttpApiSyncGovernancePlan
{
    internal HttpApiSyncGovernancePlan(
        IReadOnlyList<GovernedTable> tables,
        IReadOnlyList<HttpApiSyncGovernanceItem> items,
        IReadOnlyList<string> warnings,
        DeclarativeConsentManifest? manifest,
        string digest)
    {
        Tables = tables;
        Items = items;
        Warnings = warnings;
        Manifest = manifest;
        Digest = digest;
    }

    /// <summary>The planned governance lines (dry run and apply report).</summary>
    public IReadOnlyList<HttpApiSyncGovernanceItem> Items { get; }

    /// <summary>Plan warnings (declarations that did not match a planned table).</summary>
    public IReadOnlyList<string> Warnings { get; }

    internal IReadOnlyList<GovernedTable> Tables { get; }

    internal DeclarativeConsentManifest? Manifest { get; }

    internal string Digest { get; }

    /// <summary>What the apply wrote that an undo reverts: owner container assignments and the consents it created or replaced.</summary>
    internal GovernanceUndoLog Undo { get; } = new();

    /// <summary>
    /// The plan hash of a commit with governance: the table plan hash combined with the governance digest. A commit without governance keeps
    /// the table plan hash unchanged (no plan is built).
    /// </summary>
    internal string CombinePlanHash(string tablePlanHash) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"governance:{tablePlanHash}:{Digest}")));
}

/// <summary>The owner assignments and consents written by one governance apply, in write order.</summary>
internal sealed class GovernanceUndoLog
{
    public List<TableIdentifier> Assigned { get; } = [];

    public List<Autheris.Domain.Model.DeclarativeApplyResult> Consents { get; } = [];

    public bool IsEmpty => Assigned.Count == 0 && Consents.Count == 0;
}

/// <summary>#1940: the planned governance writes of one table.</summary>
internal sealed record GovernedTable(
    TableIdentifier Identifier,
    HttpApiSyncAction Action,
    IReadOnlyList<HttpApiSyncGovernanceItem> Items,
    ProtectionClass? TableClass,
    string? StoredTableMask,
    IReadOnlyDictionary<string, ProtectionEdit> ColumnProtections,
    Guid? AssignToDomain,
    IReadOnlyList<ParsedConsentEntry> Consent,
    bool DeclaresSecret);

/// <summary>
/// #1940: assigns the table through <see cref="Autheris.Application.Governance.Domains.GovernanceDomainService"/>, which checks the governance
/// capability of the caller, writes the assignment audit entry and synchronises the owner grants.
/// </summary>
public sealed class GovernanceDomainOwnerAssigner(Autheris.Application.Governance.Domains.GovernanceDomainService domains) : IHttpApiSyncOwnerAssigner
{
    private readonly Autheris.Application.Governance.Domains.GovernanceDomainService _domains = domains ?? throw new ArgumentNullException(nameof(domains));

    public async Task<bool> AssignAsync(SecurityPrincipalContext caller, Guid domainId, string datasetId, CancellationToken ct)
    {
        var result = await _domains.AssignTablesAsync(caller, domainId, tableIds: null, datasets: [datasetId], dryRun: false, ct).ConfigureAwait(false);
        return result.Status == Autheris.Application.Governance.Domains.DomainServiceStatus.Ok;
    }
}

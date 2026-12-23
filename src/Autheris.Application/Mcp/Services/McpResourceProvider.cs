namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>
/// Default <see cref="IMcpResourceProvider"/>: renders the native catalog, governance and API resources from the
/// catalog discovery and API dispatcher services for the calling session.
/// </summary>
public sealed class McpResourceProvider : IMcpResourceProvider
{
    private const string CatalogSummaryUri = "autheris://catalog/summary";
    private const string CatalogDatasourcesUri = "autheris://catalog/datasources";
    private const string MyAccessUri = "autheris://governance/my-access";
    private const string OpenApiUri = "autheris://api/openapi.json";
    private const string EndpointsDocUri = "autheris://api/docs/endpoints";
    private const string McpToolsDocUri = "autheris://api/docs/mcp-tools";
    public const string QueryGuideDocUri = "autheris://api/docs/query-guide";
    public const string SkillBaseUri = McpQueryGuideBuilder.SkillBaseUri;
    public const string QuerySkillUri = SkillBaseUri + McpQueryGuideBuilder.SkillFileName;
    public const string QuerySkillLimitsUri = SkillBaseUri + McpQueryGuideBuilder.YourLimitsFileName;
    private const string SchemaPrefix = "autheris://catalog/datasets/";
    private const string SchemaSuffix = "/schema";
    private const string Markdown = "text/markdown";
    private const string Json = "application/json";

    private readonly ICatalogDiscoveryService _discovery;
    private readonly IApiDispatcherService _dispatcher;

    private readonly IReadPathSwitches? _switches;
    private readonly McpAccessHints _hints;
    private readonly TimeProvider _timeProvider;
    private readonly Autheris.Application.Common.Quota.ICallerQueryLimitsService? _queryLimits;

    public McpResourceProvider(
        ICatalogDiscoveryService discovery,
        IApiDispatcherService dispatcher,
        IReadPathSwitches? switches = null,
        TimeProvider? timeProvider = null,
        Autheris.Application.Common.Quota.ICallerQueryLimitsService? queryLimits = null)
    {
        _queryLimits = queryLimits;
        _discovery = discovery ?? throw new ArgumentNullException(nameof(discovery));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _switches = switches;
        _hints = new McpAccessHints(switches);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool IsResourceEnabled(string uri) => IsResourceEnabled(uri, _switches);

    public bool IsResourceEnabled(string uri, IReadPathSwitches? switches) =>
        IsResourceEnabledCore(uri, switches ?? _switches);

    private bool IsResourceEnabledCore(string uri, IReadPathSwitches? switches)
    {
        if (uri is not null && uri.StartsWith("skill://", StringComparison.OrdinalIgnoreCase))
        {
            return IsSkillUriEnabled(uri, switches);
        }

        return switches?.IsResourceEnabled(uri!) ?? true;
    }

    private bool IsSkillUriEnabled(string uri, IReadPathSwitches? switches)
    {
        if (!TryExtractKnownSkillFile(uri, out var fileName))
        {
            return false;
        }

        if (!(switches?.IsResourceEnabled(QueryGuideDocUri) ?? true))
        {
            return false;
        }

        if (string.Equals(fileName, McpQueryGuideBuilder.SkillFileName, StringComparison.Ordinal) ||
            string.Equals(fileName, McpQueryGuideBuilder.YourLimitsFileName, StringComparison.Ordinal))
        {
            return true;
        }

        var enabled = switches is not null && !ReferenceEquals(switches, _switches)
            ? _dispatcher.IsQueryGuidePartEnabled(fileName, switches)
            : _dispatcher.IsQueryGuidePartEnabled(fileName);
        return enabled ?? McpQueryGuideBuilder.IsPartEnabled(fileName, graphQlOptions: null, webSqlOptions: null, switches);
    }

    private static bool TryExtractKnownSkillFile(string? uri, out string fileName)
    {
        if (!string.IsNullOrEmpty(uri) && uri.StartsWith(SkillBaseUri, StringComparison.Ordinal))
        {
            var candidate = uri[SkillBaseUri.Length..];
            if (McpQueryGuideBuilder.IsKnownSkillFile(candidate))
            {
                fileName = candidate;
                return true;
            }
        }

        fileName = string.Empty;
        return false;
    }

    private static readonly TableIdentifier DatasourcesTable = new("governance", "catalog", "datasources");
    private static readonly TableIdentifier ApiDescribeTable = new("governance", "api", "describe");
    private static readonly TableIdentifier MyAccessTable = new("mcp", "tool", McpDatasetTools.DescribeMyAccess);

    /// <summary>
    /// The ABAC objects a native resource discloses, the same as the equivalent tool call: the dataset of a schema resource
    /// (<c>describe_dataset</c> compact), the catalog for the summary (<c>search_catalog</c>), the data sources object (<c>list_datasources</c>),
    /// the self-access object (<c>describe_my_access</c>) and the API description object (<c>describe_api</c>). Null for a URI that names
    /// no native resource (including a schema URI without a valid dataset id): such a read is answered as not found without reading.
    /// </summary>
    public static IReadOnlyList<TableIdentifier>? GuardTargets(string uri)
    {
        if (string.IsNullOrWhiteSpace(uri))
        {
            return null;
        }

        if (Is(uri, CatalogSummaryUri))
        {
            return [McpDatasetTools.CatalogTable];
        }

        if (uri.StartsWith(SchemaPrefix, StringComparison.OrdinalIgnoreCase) && uri.EndsWith(SchemaSuffix, StringComparison.OrdinalIgnoreCase) &&
            uri.Length > SchemaPrefix.Length + SchemaSuffix.Length)
        {
            try
            {
                return McpDatasetCatalog.TryParseDatasetId(uri[SchemaPrefix.Length..^SchemaSuffix.Length], out var tableId) ? [tableId] : null;
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        if (Is(uri, CatalogDatasourcesUri))
        {
            return [DatasourcesTable];
        }

        if (Is(uri, MyAccessUri))
        {
            return [MyAccessTable];
        }

        if (IsStaticDocumentation(uri))
        {
            return [ApiDescribeTable];
        }

        return null;
    }

    /// <summary>
    /// The full OpenAPI document lists every table and is not filtered per caller: as over REST (GET /api/v1/openapi) it is for gateway
    /// administrators only. Everyone else gets the static specification of the endpoints.
    /// </summary>
    private async Task<string> ReadOpenApiAsync(McpSessionContext session, CancellationToken ct) =>
        Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(McpProtocolHandler.BuildPrincipalFromSession(session, _timeProvider))
            ? await _dispatcher.GetOpenApiJsonAsync(ct).ConfigureAwait(false)
            : await _dispatcher.GetStaticOpenApiJsonAsync(ct).ConfigureAwait(false);

    /// <summary>
    /// The static API documentation resources (OpenAPI document, endpoint and tool references, and query guide skill files).
    /// They carry no catalog data for ordinary callers, so the token budget, which would cut a JSON document in half, does not apply to
    /// them; ABAC, PII scrubbing and audit do. The full OpenAPI document (every table's schema) is read only by a gateway administrator.
    /// </summary>
    public static bool IsStaticDocumentation(string uri) =>
        Is(uri, OpenApiUri) ||
        Is(uri, EndpointsDocUri) ||
        Is(uri, McpToolsDocUri) ||
        Is(uri, QueryGuideDocUri) ||
        TryExtractKnownSkillFile(uri, out _);

    /// <summary>
    /// The fixed catalog-level resources (catalog summary, data source list, the caller's own access, static API documentation): they read no
    /// data table, so the guardrail decides no table for them. Keyed on the URI, never on a table name.
    /// </summary>
    public static bool IsCatalogLevelResource(string uri) =>
        Is(uri, CatalogSummaryUri) || Is(uri, CatalogDatasourcesUri) || Is(uri, MyAccessUri) || IsStaticDocumentation(uri);

    public bool IsNativeResource(string uri) =>
        !string.IsNullOrEmpty(uri) &&
        (uri.StartsWith("autheris://catalog/", StringComparison.OrdinalIgnoreCase) ||
         uri.StartsWith("autheris://governance/", StringComparison.OrdinalIgnoreCase) ||
         uri.StartsWith("autheris://api/", StringComparison.OrdinalIgnoreCase) ||
         uri.StartsWith("skill://", StringComparison.OrdinalIgnoreCase));

    public async Task<McpResourceContent> ReadAsync(string uri, McpSessionContext session, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(uri);
        ArgumentNullException.ThrowIfNull(session);

        var switches = session.EffectiveSwitches as IReadPathSwitches ?? _switches;

        // 115 C-115-6: first statement; a closed resource never reaches a catalog or dispatcher call and answers like an unknown URI.
        if (!IsResourceEnabledCore(uri, switches))
        {
            throw new McpResourceNotFoundException(uri);
        }

        if (Is(uri, CatalogSummaryUri))
        {
            var datasets = await _discovery.ListDatasetsAsync(BuildRequestContext(session), ct).ConfigureAwait(false);
            var sb = new StringBuilder();
            sb.AppendLine("# Autheris Data Catalog Summary\n");

            if (datasets.Count > 50)
            {
                var domains = datasets.GroupBy(d => d.Domain).OrderByDescending(g => g.Count()).ToList();
                sb.AppendLine($"Total Datasets: {datasets.Count} across {domains.Count} business domains.\n");
                sb.AppendLine("| Domain | Table Count | Sample Tables |");
                sb.AppendLine("|---|---|---|");
                foreach (var g in domains)
                {
                    var sample = string.Join(", ", g.Take(3).Select(d => $"`{McpMarkdown.EscapeCell(d.Table)}`"));
                    sb.AppendLine($"| **{McpMarkdown.EscapeCell(g.Key)}** | {g.Count()} | {sample} |");
                }
                var hints = switches is null ? _hints : new McpAccessHints(switches);
                if (hints.CatalogSummaryTip() is { } tip) sb.AppendLine("\n" + tip);
            }
            else
            {
                sb.AppendLine("| Dataset | Domain | Schema | Table | Type | Sensitivity | Description |");
                sb.AppendLine("|---|---|---|---|---|---|---|");
                foreach (var d in datasets)
                {
                    sb.AppendLine($"| `{McpMarkdown.EscapeCell(d.DatasetId)}` | {McpMarkdown.EscapeCell(d.Domain)} | {McpMarkdown.EscapeCell(d.Schema)} | {McpMarkdown.EscapeCell(d.Table)} | {McpMarkdown.EscapeCell(d.SourceType)} | {McpMarkdown.EscapeCell(d.Sensitivity)} | {McpMarkdown.EscapeCell(d.Description)} |");
                }
            }
            return new McpResourceContent(uri, Markdown, sb.ToString());
        }

        if (uri.StartsWith(SchemaPrefix, StringComparison.OrdinalIgnoreCase) && uri.EndsWith(SchemaSuffix, StringComparison.OrdinalIgnoreCase))
        {
            var datasetId = uri[SchemaPrefix.Length..^SchemaSuffix.Length];
            if (McpDatasetCatalog.TryParseDatasetId(datasetId, out var tableId))
            {
                var detail = await _discovery.GetDatasetDetailAsync(tableId, BuildRequestContext(session), ct).ConfigureAwait(false);
                if (detail != null)
                {
                    var sb = new StringBuilder();
                    sb.AppendLine($"# Schema for `{detail.DatasetId}`\n");
                    sb.AppendLine($"- **Domain:** {detail.Domain}");
                    sb.AppendLine($"- **Table:** {detail.Table}");
                    sb.AppendLine($"- **Sensitivity:** {detail.Sensitivity}");
                    sb.AppendLine($"- **Active:** {detail.IsActive}\n");
                    sb.AppendLine("| Column | Type | Sensitivity | Masking | PK | PII |");
                    sb.AppendLine("|---|---|---|---|---|---|");
                    foreach (var c in Autheris.Application.Catalog.Discovery.DiscoveryColumnVisibility.VisibleColumns(detail))
                    {
                        sb.AppendLine($"| `{McpMarkdown.EscapeCell(c.Name)}` | {McpMarkdown.EscapeCell(c.Type)} | {McpMarkdown.EscapeCell(c.Sensitivity)} | {McpMarkdown.EscapeCell(c.MaskingState)} | {(c.IsPrimaryKey ? "✓" : "-")} | {(c.IsPiiIndicator ? "✓" : "-")} |");
                    }
                    return new McpResourceContent(uri, Markdown, sb.ToString());
                }
            }
            throw new McpResourceNotFoundException(uri);
        }

        if (Is(uri, CatalogDatasourcesUri))
        {
            var datasources = await _discovery.ListDatasourcesAsync(BuildRequestContext(session), ct).ConfigureAwait(false);
            var sb = new StringBuilder();
            sb.AppendLine("# Registered Enterprise Datasources\n");
            sb.AppendLine("| Datasource ID | Name | Domain | Type | Status | Configured |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var ds in datasources)
            {
                sb.AppendLine($"| `{McpMarkdown.EscapeCell(ds.Id)}` | {McpMarkdown.EscapeCell(ds.Name)} | {McpMarkdown.EscapeCell(ds.Domain)} | {McpMarkdown.EscapeCell(ds.Type)} | {McpMarkdown.EscapeCell(ds.Status)} | {(ds.IsConfigured ? "✓" : "-")} |");
            }
            return new McpResourceContent(uri, Markdown, sb.ToString());
        }

        if (Is(uri, MyAccessUri))
        {
            var sb = new StringBuilder();
            sb.AppendLine("# Autheris Governance - Current Session Access Profile\n");
            sb.AppendLine($"- **Principal:** `{session.UserSid ?? session.ServicePrincipalId}`");
            sb.AppendLine($"- **Roles:** {(session.Roles != null && session.Roles.Count > 0 ? string.Join(", ", session.Roles) : "None")}");
            var groups = EffectiveGroupSids(session);
            sb.AppendLine($"- **Groups:** {(groups.Count > 0 ? string.Join(", ", groups) : "None")}");
            sb.AppendLine($"- **Read-Only:** {session.IsReadOnly}");
            return new McpResourceContent(uri, Markdown, sb.ToString());
        }

        if (Is(uri, OpenApiUri))
        {
            return new McpResourceContent(uri, Json, await ReadOpenApiAsync(session, ct).ConfigureAwait(false));
        }

        if (Is(uri, EndpointsDocUri))
        {
            return new McpResourceContent(uri, Markdown, await _dispatcher.GetEndpointsDocumentationAsync(ct).ConfigureAwait(false));
        }

        if (Is(uri, McpToolsDocUri))
        {
            var doc = session.EffectiveSwitches is IReadPathSwitches effectiveSwitches
                ? await _dispatcher.GetMcpToolsDocumentationAsync(effectiveSwitches, ct).ConfigureAwait(false)
                : await _dispatcher.GetMcpToolsDocumentationAsync(ct).ConfigureAwait(false);
            return new McpResourceContent(uri, Markdown, doc);
        }

        if (Is(uri, QueryGuideDocUri))
        {
            var guide = session.EffectiveSwitches is IReadPathSwitches effectiveSwitches
                ? await _dispatcher.GetQueryGuideDocumentationAsync(effectiveSwitches, ct).ConfigureAwait(false)
                : await _dispatcher.GetQueryGuideDocumentationAsync(ct).ConfigureAwait(false);
            return new McpResourceContent(uri, Markdown, guide + await CallerLimitsSectionAsync(session, switches, ct).ConfigureAwait(false));
        }

        if (TryExtractKnownSkillFile(uri, out var skillFile))
        {
            if (string.Equals(skillFile, McpQueryGuideBuilder.SkillFileName, StringComparison.Ordinal))
            {
                var (skillMarkdown, _) = await BuildQuerySkillAsync(session, switches, ct).ConfigureAwait(false);
                return new McpResourceContent(uri, Markdown, skillMarkdown);
            }

            if (string.Equals(skillFile, McpQueryGuideBuilder.YourLimitsFileName, StringComparison.Ordinal))
            {
                var limits = await CallerLimitsSectionAsync(session, switches, ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(limits))
                {
                    throw new McpResourceNotFoundException(uri);
                }

                return new McpResourceContent(uri, Markdown, limits.TrimStart('\r', '\n'));
            }

            var parts = (session.EffectiveSwitches is IReadPathSwitches effectiveSwitches
                ? await _dispatcher.GetQueryGuidePartsAsync(effectiveSwitches, ct).ConfigureAwait(false)
                : await _dispatcher.GetQueryGuidePartsAsync(ct).ConfigureAwait(false)) ?? [];
            foreach (var part in parts)
            {
                if (string.Equals(part.FileName, skillFile, StringComparison.Ordinal))
                {
                    return new McpResourceContent(uri, Markdown, part.Content);
                }
            }

            throw new McpResourceNotFoundException(uri);
        }

        throw new McpResourceNotFoundException(uri);
    }

    public async Task<McpSkillDescriptor?> GetQuerySkillAsync(McpSessionContext session, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        var switches = session.EffectiveSwitches as IReadPathSwitches ?? _switches;
        if (!IsResourceEnabledCore(QuerySkillUri, switches))
        {
            return null;
        }

        var (skillMarkdown, parts) = await BuildQuerySkillAsync(session, switches, ct).ConfigureAwait(false);
        var resources = new List<McpSkillResource>(parts.Count + 1)
        {
            McpQueryGuideBuilder.ComputeSkillResource(QuerySkillUri, skillMarkdown)
        };
        foreach (var part in parts)
        {
            resources.Add(McpQueryGuideBuilder.ComputeSkillResource(SkillBaseUri + part.FileName, part.Content));
        }

        return new McpSkillDescriptor(
            QuerySkillUri,
            McpQueryGuideBuilder.SkillName,
            McpQueryGuideBuilder.SkillDescription,
            resources);
    }

    private async Task<(string SkillMarkdown, IReadOnlyList<QueryGuidePart> Parts)> BuildQuerySkillAsync(
        McpSessionContext session,
        IReadPathSwitches? switches,
        CancellationToken ct)
    {
        var staticParts = (session.EffectiveSwitches is IReadPathSwitches effectiveSwitches
            ? await _dispatcher.GetQueryGuidePartsAsync(effectiveSwitches, ct).ConfigureAwait(false)
            : await _dispatcher.GetQueryGuidePartsAsync(ct).ConfigureAwait(false)) ?? [];
        var limits = await CallerLimitsSectionAsync(session, switches, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(limits))
        {
            return (McpQueryGuideBuilder.BuildSkillIndex(staticParts), staticParts);
        }

        var allParts = new List<QueryGuidePart>(staticParts.Count + 1);
        allParts.AddRange(staticParts);
        allParts.Add(new QueryGuidePart(
            McpQueryGuideBuilder.YourLimitsFileName,
            McpQueryGuideBuilder.YourLimitsTitle,
            McpQueryGuideBuilder.YourLimitsSummary,
            limits.TrimStart('\r', '\n')));
        return (McpQueryGuideBuilder.BuildSkillIndex(allParts), allParts);
    }

    /// <summary>The caller's own limits, or nothing when the session is anonymous or the limits cannot be resolved (never the installation defaults).</summary>
    internal Task<string> CallerLimitsSectionAsync(McpSessionContext session, CancellationToken ct) =>
        CallerLimitsSectionAsync(session, _switches, ct);

    private async Task<string> CallerLimitsSectionAsync(McpSessionContext session, IReadPathSwitches? switches, CancellationToken ct)
    {
        if (_queryLimits is null || IsAnonymousCaller(session))
        {
            return string.Empty;
        }

        try
        {
            var principal = McpProtocolHandler.BuildPrincipalFromSession(session, _timeProvider)!;
            var limits = await _queryLimits.ResolveAsync(principal, apiKey: null, session.ClientIp, ct).ConfigureAwait(false);
            return McpCallerLimitsGuideSection.Render(limits, switches);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return string.Empty;
        }
    }

    private static bool IsAnonymousCaller(McpSessionContext session)
    {
        var sid = session.UserSid ?? session.ServicePrincipalId;
        if (string.IsNullOrWhiteSpace(sid) || string.Equals(sid, AnonymousMcpClientSid, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.IsNullOrWhiteSpace(session.UserSid) &&
               (string.Equals(session.ServicePrincipalId, "anonymous-ai-agent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(session.ServicePrincipalId, "unknown-agent", StringComparison.OrdinalIgnoreCase));
    }

    private static bool Is(string uri, string expected) => string.Equals(uri, expected, StringComparison.OrdinalIgnoreCase);

    /// <summary>SR-M-08: an app-only session (no user SID) has no group SIDs; stale/degraded group snapshots carry none.</summary>
    private IReadOnlyList<string> EffectiveGroupSids(McpSessionContext session)
    {
        if (string.IsNullOrWhiteSpace(session.UserSid)
            || session.GroupsDegraded
            || (session.GroupsExpireAt is { } expiresAt && expiresAt <= _timeProvider.GetUtcNow()))
        {
            return [];
        }

        return session.GroupSids ?? [];
    }

    private RequestContext BuildRequestContext(McpSessionContext session)
    {
        var roles = session.Roles ?? [];
        var context = RequestContext.FromCaller(
            new CallerSecurityContext(
                UserSid: new Sid(!string.IsNullOrWhiteSpace(session.UserSid) ? session.UserSid : session.ServicePrincipalId),
                GroupSids: EffectiveGroupSids(session).Select(g => new Sid(g)).ToArray(),
                Roles: roles,
                IsGovernanceAdmin: false),
            session.SessionId);

        // The administrator flags above are deliberately false: the discovery service decides the caller class from the principal only, so the
        // principal is built exactly as for the MCP tools. The synthetic anonymous MCP client keeps the empty principal (nothing visible).
        var sid = session.UserSid ?? session.ServicePrincipalId;
        if (string.Equals(sid, AnonymousMcpClientSid, StringComparison.OrdinalIgnoreCase))
        {
            return context;
        }

        return context with { User = McpProtocolHandler.BuildPrincipalFromSession(session, _timeProvider)! };
    }

    private const string AnonymousMcpClientSid = "ANONYMOUS_MCP_CLIENT";
}

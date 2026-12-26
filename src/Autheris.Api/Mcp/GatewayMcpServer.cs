namespace Autheris.Api.Mcp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Mcp;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

/// <summary>
/// MCP server on the official SDK. The SDK owns protocol and transport (Streamable HTTP, current protocol revisions,
/// stateless: every request runs with the identity of its own HTTP request); tools, resources and all governance
/// (guardrails, ABAC, four-eyes, PII scrubbing, token budget, audit) stay in the gateway services.
/// </summary>
public static partial class GatewayMcpServer
{
    public const string ServerName = "Autheris.McpServer";
    public const string DatasetResourceTemplate = "autheris://datasets/{dataset}";
    public const string CatalogSchemaResourceTemplate = "autheris://catalog/datasets/{datasetId}/schema";
    private const string DatasetResourcePrefix = "autheris://datasets/";
    private const string CatalogDatasetPrefix = "autheris://catalog/datasets/";

    private static readonly JsonElement EmptyObjectSchema = JsonDocument.Parse("""{"type":"object","properties":{}}""").RootElement.Clone();

    public static IServiceCollection AddGatewayMcpServer(this IServiceCollection services, GatewayOptions options)
    {
        if (!options.Mcp.Enabled)
        {
            return services;
        }

        var switches = ReadPathSwitches.From(options);
        services.AddMcpServer(o =>
            {
                o.ServerInfo = BuildServerInfo();
                o.ServerInstructions = McpDatasetTools.BuildServerInstructions(switches);
                ConfigureSkillsCapability(o, switches);
            })
            .WithHttpTransport(t =>
            {
                t.SessionMode = HttpServerSessionMode.Stateless;
                t.ConfigureSessionOptions = ConfigureSessionOptionsAsync;
            })
            .WithListToolsHandler(ListToolsAsync)
            .WithCallToolHandler(CallToolAsync)
            .WithListResourcesHandler(ListResourcesAsync)
            .WithReadResourceHandler(ReadResourceAsync)
            .WithListResourceTemplatesHandler(ListResourceTemplatesAsync)
            .WithListPromptsHandler(ListPromptsAsync)
            .WithGetPromptHandler(GetPromptAsync);

        return services;
    }

    internal static Task ConfigureSessionOptionsAsync(HttpContext httpContext, McpServerOptions serverOptions, CancellationToken cancellationToken)
    {
        var services = httpContext.RequestServices;
        var options = services?.GetService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>()?.Value ?? new GatewayOptions();
        var baseSwitches = services?.GetService<IReadPathSwitches>() ?? ReadPathSwitches.From(options);
        var registry = services?.GetService<IMcpToolRegistry>();
        var session = TryBuildSession(httpContext, options, services?.GetService<TimeProvider>());
        var selection = ParseClientToolSelection(httpContext);
        var effective = BuildEffectiveToolSet(registry, baseSwitches, session, options.IsMcpAuthBypassed, selection);

        httpContext.Items[McpTransportItems.EffectiveToolSetKey] = effective;
        serverOptions.ServerInstructions = McpDatasetTools.BuildServerInstructions(effective);
        if (services is not null)
        {
            ConfigureSkills(serverOptions, services, effective, httpContext);
        }
        else
        {
            ConfigureSkillsCapability(serverOptions, effective);
        }

        return Task.CompletedTask;
    }

    internal static ValueTask<ListToolsResult> ListToolsAsync(RequestContext<ListToolsRequestParams> context, CancellationToken ct)
    {
        var registry = context.Services!.GetRequiredService<IMcpToolRegistry>();
        var session = Caller(context.Services!);
        var options = context.Services!.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>().Value;
        var effective = session.EffectiveSwitches as IReadPathSwitches;

        // SR-H-02: admin tools are listed for the canonical cluster admin only (and never for read-only sessions).
        bool isAdmin = McpAdminTools.CanUseAdminTools(session, options.IsMcpAuthBypassed);

        var available = registry.GetAvailableTools();
        if (effective is not null)
        {
            available = available.Where(t => effective.IsToolEnabled(t.Name)).ToList();
        }
        else
        {
            if (!isAdmin)
            {
                available = available.Where(t => !McpAdminTools.IsAdminTool(t.Name)).ToList();
            }

            if (session.IsReadOnly)
            {
                available = available.Where(t => !McpDatasetTools.IsHiddenFromReadOnlySession(t.Name)).ToList();
            }
        }

        var tools = available
            .OrderBy(t => t.Name, StringComparer.Ordinal)
            .Select(t => ToTool(effective is not null ? McpDatasetTools.RenderDefinition(t, effective) : t, session.IsReadOnly, options.IsWebSqlDmlAllowed))
            .ToList();
        return ValueTask.FromResult(new ListToolsResult { Tools = tools });
    }

    /// <summary>Issue #706: every listed tool carries its behaviour hints from <see cref="McpToolAnnotations"/>.</summary>
    internal static Tool ToTool(McpToolDefinition definition, bool readOnlySession, bool sqlDmlAllowed)
    {
        var hints = McpToolAnnotations.For(definition.Name, readOnlySession, sqlDmlAllowed);
        return new Tool
        {
            Name = definition.Name,
            Description = definition.Description,
            InputSchema = Schema(definition.InputJsonSchema),
            Annotations = new ToolAnnotations
            {
                ReadOnlyHint = hints.ReadOnly,
                DestructiveHint = hints.ReadOnly ? null : hints.Destructive,
            },
        };
    }

    internal static async ValueTask<CallToolResult> CallToolAsync(RequestContext<CallToolRequestParams> context, CancellationToken ct)
    {
        var request = context.Params ?? throw new McpProtocolException("Missing tool call parameters.", McpErrorCode.InvalidParams);
        var argumentsJson = request.Arguments == null ? "{}" : JsonSerializer.Serialize(request.Arguments);
        string? approvalTicketId = null;
        if (request.Meta is not null &&
            (TryGetMetaString(request.Meta, "approvalTicketId", out var metaTicketId) ||
             TryGetMetaString(request.Meta, "approvalId", out metaTicketId)))
        {
            approvalTicketId = metaTicketId;
        }
        return await CallGuardedToolAsync(context.Services!, request.Name, argumentsJson, ct, approvalTicketId).ConfigureAwait(false);
    }

    private static bool TryGetMetaString(System.Text.Json.Nodes.JsonObject meta, string key, out string? value)
    {
        value = null;
        if (meta.TryGetPropertyValue(key, out var node) &&
            node is System.Text.Json.Nodes.JsonValue val &&
            val.TryGetValue<string>(out var raw) &&
            !string.IsNullOrWhiteSpace(raw))
        {
            value = raw.Trim();
            return true;
        }
        return false;
    }

    internal static async ValueTask<ListResourcesResult> ListResourcesAsync(RequestContext<ListResourcesRequestParams> context, CancellationToken ct)
    {
        var switches = ResolveEffectiveSwitches(context.Services!);
        var webSqlEnabled = context.Services!.GetService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>()?.Value.WebSql?.Enabled == true;
        var cursor = context.Params?.Cursor;
        // The native resources are listed on the first page only; semantic resources follow in pages of descriptors (MCP-14).
        var resources = string.IsNullOrEmpty(cursor) ? FilterResources(NativeResourceList(switches, webSqlEnabled), switches) : new List<Resource>();
        string? nextCursor = null;

        var compiler = context.Services!.GetService<ISemanticMcpCompiler>();
        if (compiler != null && (switches is null || switches.IsGroupEnabled(McpToolGroup.Catalog)))
        {
            var principal = McpProtocolHandler.BuildPrincipalFromSession(Caller(context.Services!), context.Services!.GetService<TimeProvider>());
            var page = await compiler.ListSemanticResourceUrisAsync(principal, cursor, ct: ct).ConfigureAwait(false);
            resources.AddRange(page.Items.Select(r => new Resource { Uri = r.Uri, Name = r.Name, Description = r.Description, MimeType = r.MimeType }));
            nextCursor = page.NextCursor;
        }

        return new ListResourcesResult { Resources = resources, NextCursor = nextCursor };
    }

    internal static List<Resource> NativeResourceList(IReadPathSwitches? switches = null, bool webSqlEnabled = false)
    {
        var hasGraphQl = switches is null || switches.IsToolEnabled(McpDatasetTools.QueryGraphQl);
        var hasSql = webSqlEnabled && (switches is null || switches.IsToolEnabled(McpDatasetTools.QuerySql));
        var queryGuideDescription = (hasGraphQl, hasSql) switch
        {
            (true, true) => "Markdown guide to the gateway's GraphQL and SQL (WebSQL) dialects and enabled query features",
            (true, false) => "Markdown guide to the gateway's GraphQL dialect and enabled query features",
            (false, true) => "Markdown guide to the gateway's SQL (WebSQL) dialect and enabled query features",
            (false, false) => "Markdown guide to enabled query features and governance rules"
        };

        return
        [
            new() { Uri = "autheris://catalog/summary", Name = "Catalog Summary", Description = "Summary of visible enterprise catalog datasets", MimeType = "text/markdown" },
            new() { Uri = "autheris://catalog/datasources", Name = "Datasources", Description = "Status of connected enterprise data sources", MimeType = "text/markdown" },
            new() { Uri = "autheris://governance/my-access", Name = "My Access", Description = "Effective access profile, roles and policies of current caller", MimeType = "text/markdown" },
            new() { Uri = "autheris://api/openapi.json", Name = "OpenAPI Specification", Description = "OpenAPI 3.1 specification for Autheris REST endpoints", MimeType = "application/json" },
            new() { Uri = "autheris://api/docs/endpoints", Name = "API Endpoints Documentation", Description = "Markdown documentation of available REST endpoints", MimeType = "text/markdown" },
            new() { Uri = "autheris://api/docs/mcp-tools", Name = "MCP Tools Reference", Description = "Markdown reference for available MCP tools", MimeType = "text/markdown" },
            new() { Uri = McpResourceProvider.QueryGuideDocUri, Name = "Agent Query Guide", Description = queryGuideDescription, MimeType = "text/markdown" }
        ];
    }

    /// <summary>115 A-6: omits the native resources whose group is switched off (the same gate<c>ReadAsync</c> applies).</summary>
    internal static List<Resource> FilterResources(IEnumerable<Resource> resources, IReadPathSwitches? switches) =>
        switches is null ? resources.ToList() : resources.Where(r => switches.IsResourceEnabled(r.Uri!)).ToList();

    internal static ValueTask<ListResourceTemplatesResult> ListResourceTemplatesAsync(RequestContext<ListResourceTemplatesRequestParams> context, CancellationToken ct)
    {
        var switches = ResolveEffectiveSwitches(context.Services!);
        return ValueTask.FromResult(new ListResourceTemplatesResult
        {
            ResourceTemplates = FilterResourceTemplates(NativeResourceTemplateList(switches), switches)
        });
    }

    internal static List<ResourceTemplate> NativeResourceTemplateList(IReadPathSwitches? switches = null)
    {
        var hasGraphQl = switches is null || switches.IsToolEnabled(McpDatasetTools.QueryGraphQl);
        var hasListDatasets = switches is null || switches.IsToolEnabled(McpDatasetTools.SearchCatalog);
        var datasetDetails = hasGraphQl
            ? "columns, types, GraphQL field and example query."
            : "columns, keys, sensitivity and relations.";
        var datasetSource = hasListDatasets
            ? " {dataset} is a dataset id from search_catalog (domain.schema.table)."
            : " {dataset} is a dataset id (domain.schema.table).";

        return
        [
            new ResourceTemplate
            {
                Name = "dataset",
                Title = "Dataset description",
                UriTemplate = DatasetResourceTemplate,
                Description = $"The description of a dataset as returned by describe_dataset: {datasetDetails}{datasetSource}",
                MimeType = "application/json"
            },
            new ResourceTemplate
            {
                Name = "dataset_schema",
                Title = "Catalog Dataset Schema",
                UriTemplate = CatalogSchemaResourceTemplate,
                Description = "Detailed schema and masking configuration for dataset {datasetId} (domain.schema.table).",
                MimeType = "text/markdown"
            }
        ];
    }

    internal static List<ResourceTemplate> FilterResourceTemplates(IEnumerable<ResourceTemplate> templates, IReadPathSwitches? switches) =>
        switches is null ? templates.ToList() : templates.Where(t => switches.IsResourceEnabled(t.UriTemplate)).ToList();

    internal static async ValueTask<ReadResourceResult> ReadResourceAsync(RequestContext<ReadResourceRequestParams> context, CancellationToken ct)
    {
        var uri = context.Params?.Uri ?? throw new McpProtocolException("Missing resource uri.", McpErrorCode.InvalidParams);

        var resourceProvider = context.Services!.GetRequiredService<IMcpResourceProvider>();
        if (resourceProvider.IsNativeResource(uri))
        {
            return await ReadGuardedNativeResourceAsync(context.Services!, uri, resourceProvider, ct).ConfigureAwait(false);
        }

        if (uri.StartsWith(DatasetResourcePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var switches = ResolveEffectiveSwitches(context.Services!);
            if (switches is not null && !switches.IsResourceEnabled(uri))
            {
                throw NotFound(uri);
            }

            // Same path as the describe_dataset tool, so guardrails, ABAC and audit apply to resource reads as well.
            var dataset = Uri.UnescapeDataString(uri[DatasetResourcePrefix.Length..]);
            var result = await CallGuardedToolAsync(
                context.Services!,
                McpDatasetTools.DescribeDataset,
                JsonSerializer.Serialize(new Dictionary<string, string> { ["dataset"] = dataset }),
                ct).ConfigureAwait(false);
            if (result.IsError == true)
            {
                throw new McpProtocolException($"Resource '{uri}' not found.", McpErrorCode.ResourceNotFound);
            }

            var text = result.Content.OfType<TextContentBlock>().First().Text;
            return new ReadResourceResult { Contents = [new TextResourceContents { Uri = uri, MimeType = "application/json", Text = text }] };
        }

        var compiler = context.Services!.GetService<ISemanticMcpCompiler>()
            ?? throw new McpProtocolException($"Resource '{uri}' not found.", McpErrorCode.ResourceNotFound);
        return await ReadGuardedSemanticResourceAsync(context.Services!, uri, compiler, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// A native resource read through the guardrail (the access decision point on the objects the resource discloses, PII scrubbing, token budget,
    /// MCP_TOOL_EXECUTION audit), like the dataset template's describe_dataset call. Unknown, closed and denied resources answer alike.
    /// </summary>
    internal static async Task<ReadResourceResult> ReadGuardedNativeResourceAsync(IServiceProvider services, string uri, IMcpResourceProvider provider, CancellationToken ct)
    {
        var session = Caller(services);
        var effective = session.EffectiveSwitches as IReadPathSwitches ?? services.GetService<IReadPathSwitches>();
        // 115 C-115-6: a closed resource answers like an unknown URI without reaching the guardrail or the provider.
        var enabled = effective is not null
            ? provider.IsResourceEnabled(uri, effective) && provider.IsResourceEnabled(uri)
            : provider.IsResourceEnabled(uri);
        var targets = enabled ? McpResourceProvider.GuardTargets(uri) : null;
        if (targets is null)
        {
            throw NotFound(uri);
        }

        McpResourceContent? content = null;
        var result = await services.GetRequiredService<IAiDataGuardrailService>().ReadResourceWithGuardrailAsync(
            uri,
            targets,
            async token =>
            {
                content = await provider.ReadAsync(uri, session, token).ConfigureAwait(false);
                return content.Text;
            },
            session,
            applyTokenBudget: !McpResourceProvider.IsStaticDocumentation(uri),
            ct).ConfigureAwait(false);

        if (result is not { IsSuccess: true } || content is null)
        {
            throw NotFound(uri);
        }

        return new ReadResourceResult { Contents = [new TextResourceContents { Uri = content.Uri, MimeType = content.MimeType, Text = result.ContentJson }] };
    }

    /// <summary>
    /// A semantic resource (glossary, dbt, examples) read through the guardrail; its ABAC object is the semantic catalog, like the
    /// semantic tools. The resource list is consent-filtered for the caller; a URI outside it answers as not found.
    /// </summary>
    internal static async Task<ReadResourceResult> ReadGuardedSemanticResourceAsync(IServiceProvider services, string uri, ISemanticMcpCompiler compiler, CancellationToken ct)
    {
        var session = Caller(services);
        var effective = session.EffectiveSwitches as IReadPathSwitches ?? services.GetService<IReadPathSwitches>();
        if (effective is not null && !effective.IsGroupEnabled(McpToolGroup.Catalog))
        {
            throw NotFound(uri);
        }

        McpResourceItem? resource = null;
        var result = await services.GetRequiredService<IAiDataGuardrailService>().ReadResourceWithGuardrailAsync(
            uri,
            [McpSemanticTools.SemanticCatalogTable],
            async token =>
            {
                var principal = McpProtocolHandler.BuildPrincipalFromSession(session, services.GetService<TimeProvider>());
                resource = await compiler.ReadSemanticResourceAsync(principal, uri, token).ConfigureAwait(false)
                    ?? throw new McpResourceNotFoundException(uri);
                return resource.Text;
            },
            session,
            applyTokenBudget: true,
            ct).ConfigureAwait(false);

        if (result is not { IsSuccess: true } || resource is null)
        {
            throw NotFound(uri);
        }

        return new ReadResourceResult { Contents = [new TextResourceContents { Uri = resource.Uri, MimeType = resource.MimeType, Text = result.ContentJson }] };
    }

    private static McpProtocolException NotFound(string uri) => new($"Resource '{uri}' not found.", McpErrorCode.ResourceNotFound);

    internal static ValueTask<ListPromptsResult> ListPromptsAsync(RequestContext<ListPromptsRequestParams> context, CancellationToken ct) =>
        ValueTask.FromResult(new ListPromptsResult { Prompts = GetAvailablePrompts(ResolveEffectiveSwitches(context.Services!)).ToList() });

    internal static ValueTask<GetPromptResult> GetPromptAsync(RequestContext<GetPromptRequestParams> context, CancellationToken ct)
    {
        var request = context.Params ?? throw new McpProtocolException("Missing get prompt parameters.", McpErrorCode.InvalidParams);
        var stringArgs = request.Arguments?.ToDictionary(
            k => k.Key,
            v => v.Value.ValueKind == JsonValueKind.String ? v.Value.GetString() : v.Value.ToString(),
            StringComparer.OrdinalIgnoreCase);
        var result = BuildPrompt(request.Name, stringArgs, ResolveEffectiveSwitches(context.Services!));
        return ValueTask.FromResult(result);
    }

    /// <summary>
    /// The provider read mapped to the SDK types, without the guardrail. The request path uses <see cref="ReadGuardedNativeResourceAsync"/>;
    /// this helper only maps the provider's not-found answer.
    /// </summary>
    internal static async Task<ReadResourceResult> ReadNativeResourceAsync(string uri, IMcpResourceProvider provider, McpSessionContext session, CancellationToken ct = default)
    {
        try
        {
            var content = await provider.ReadAsync(uri, session, ct).ConfigureAwait(false);
            return new ReadResourceResult { Contents = [new TextResourceContents { Uri = content.Uri, MimeType = content.MimeType, Text = content.Text }] };
        }
        catch (McpResourceNotFoundException)
        {
            throw new McpProtocolException($"Resource '{uri}' not found.", McpErrorCode.ResourceNotFound);
        }
    }

    /// <summary>The prompts the caller may see; a prompt whose tool groups are switched off is unlisted (hygiene, not a security control).</summary>
    public static IReadOnlyList<Prompt> GetAvailablePrompts(IReadPathSwitches? switches = null) =>
        switches is null
            ? AllPrompts()
            : AllPrompts().Where(p => switches.IsPromptEnabled(p.Name)).ToList();

    private static List<Prompt> AllPrompts() =>
    [
        new Prompt
        {
            Name = "explore_dataset",
            Description = "Guides an agent through exploring dataset schema, metadata, sample rows, and query best practices.",
            Arguments =
            [
                new PromptArgument
                {
                    Name = "dataset",
                    Description = "Dataset identifier in domain.schema.table format (e.g. sales.public.orders)",
                    Required = true
                }
            ]
        },
        new Prompt
        {
            Name = "audit_access_compliance",
            Description = "Audits access permissions, column masking rules, and compliance requirements of the current caller for a dataset.",
            Arguments =
            [
                new PromptArgument
                {
                    Name = "dataset",
                    Description = "Dataset identifier in domain.schema.table format",
                    Required = true
                }
            ]
        }
    ];

    /// <summary>The MCP <c>serverInfo</c>: the host release version (no build metadata, <c>0.0.0-dev</c> without a release build).</summary>
    internal static Implementation BuildServerInfo() => new() { Name = ServerName, Version = ResolveServerVersion() };

    private static string ResolveServerVersion()
    {
        try
        {
            return Autheris.Api.Hosting.ModuleLoader.ResolveHostVersion();
        }
        catch (InvalidOperationException)
        {
            return "0.0.0-dev";
        }
    }

    public static GetPromptResult BuildPrompt(string promptName, IReadOnlyDictionary<string, string?>? arguments, IReadPathSwitches? switches = null)
    {
        // A gated prompt answers exactly like an unknown one (115 ST-115-14).
        if (switches is not null && !switches.IsPromptEnabled(promptName))
        {
            throw new McpProtocolException($"Prompt '{promptName}' not found.", McpErrorCode.InvalidParams);
        }

        var isExplore = string.Equals(promptName, "explore_dataset", StringComparison.OrdinalIgnoreCase);
        var isAudit = string.Equals(promptName, "audit_access_compliance", StringComparison.OrdinalIgnoreCase);
        if (!isExplore && !isAudit)
        {
            throw new McpProtocolException($"Prompt '{promptName}' not found.", McpErrorCode.InvalidParams);
        }

        // The prompt text never contains an unvalidated string. Invalid input answers a fixed message (no echo).
        var ds = ValidatedPromptDataset(arguments);
        if (isExplore)
        {
            return new GetPromptResult
            {
                Description = $"Dataset Exploration Workflow for {ds}",
                Messages =
                [
                    new PromptMessage
                    {
                        Role = ModelContextProtocol.Protocol.Role.User,
                        Content = new TextContentBlock
                        {
                            Text = McpDatasetTools.BuildExplorePromptText(switches, ds)
                        }
                    }
                ]
            };
        }

        return new GetPromptResult
        {
            Description = $"Access and Compliance Audit for {ds} (current caller)",
            Messages =
            [
                new PromptMessage
                {
                    Role = ModelContextProtocol.Protocol.Role.User,
                    Content = new TextContentBlock
                    {
                        Text = McpDatasetTools.BuildAuditPromptText(switches, ds)
                    }
                }
            ]
        };
    }

    private const int MaxPromptDatasetLength = 256;

    /// <summary>
    /// The only accepted prompt argument is <c>dataset</c>; it must be present, at most 256 characters, free of control
    /// characters and newlines, and a valid <c>domain.schema.table</c> id. Anything else (including any principal override)
    /// answers InvalidParams with a fixed message.
    /// </summary>
    private static string ValidatedPromptDataset(IReadOnlyDictionary<string, string?>? arguments)
    {
        static McpProtocolException Invalid() => new("Invalid prompt arguments.", McpErrorCode.InvalidParams);

        if (arguments is null || arguments.Count != 1 || !arguments.TryGetValue("dataset", out var raw) ||
            string.IsNullOrWhiteSpace(raw) || raw.Length > MaxPromptDatasetLength)
        {
            throw Invalid();
        }

        foreach (var c in raw)
        {
            if (char.IsControl(c))
            {
                throw Invalid();
            }
        }

        if (!McpDatasetCatalog.TryParseDatasetId(raw, out var id))
        {
            throw Invalid();
        }

        return $"{id.Domain}.{id.Schema}.{id.TableName}";
    }

    internal static async ValueTask<CallToolResult> CallGuardedToolAsync(IServiceProvider services, string toolName, string argumentsJson, CancellationToken ct, string? approvalTicketId = null)
    {
        var session = Caller(services);
        var guardrail = services.GetRequiredService<IAiDataGuardrailService>();
        // The registry lookup ignores case, so the error envelope is shaped by the registered name, not by the spelling the caller sent.
        var canonicalName = services.GetService<IMcpToolRegistry>()?.FindTool(toolName)?.Name ?? toolName;
        McpToolCallResult result;
        // In-process executions (GraphQL) share this HttpContext; the marker keeps them off the transport's status and headers.
        var transport = services.GetRequiredService<IHttpContextAccessor>().HttpContext;
        if (transport is not null)
        {
            transport.Items[Autheris.Application.Mcp.McpTransportItems.ToolCallKey] = true;
            if (string.IsNullOrWhiteSpace(approvalTicketId) &&
                transport.Request.Headers.TryGetValue("X-Autheris-HitL-Ticket", out var ticketHeader))
            {
                approvalTicketId = Autheris.Application.Security.HitLStepUpTicketContext.NormalizeTicketId(ticketHeader.ToString());
            }
        }

        using var staleReads = Autheris.Application.Products.StaleReads.Collect();
        try
        {
            result = await guardrail.ExecuteToolWithGuardrailAsync(
                new McpToolCallRequest(toolName, argumentsJson, session.SessionId, ApprovalTicketId: approvalTicketId), session, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Autheris.Domain.Exceptions.HitLStepUpRequiredException stepUp)
        {
            // A step-up challenge is an expected governance outcome, not a server fault: the caller gets its ticket to approve.
            var logger = services.GetService<ILoggerFactory>()?.CreateLogger(typeof(GatewayMcpServer));
            logger?.LogInformation("MCP tool call requires step-up approval ({Code}).", McpErrorCodes.StepUpRequired);
            await McpToolFailureRecorder.RecordDenyAsync(
                services.GetService<Autheris.Application.Audit.IAuditWriter>(), services.GetService<TimeProvider>(), logger, session, toolName, McpErrorCodes.StepUpRequired, ct).ConfigureAwait(false);
            return ToolError(McpToolError.FailStepUpRequired(stepUp.TicketId).ContentJson, canonicalName);
        }
        catch (Exception ex) when (ex is not McpProtocolException)
        {
            // The one exit of every tool failure: no exception text or SDK message reaches the client.
            var code = ex switch
            {
                OperationCanceledException or TimeoutException => McpErrorCodes.QueryTimeout,
                Autheris.Domain.Exceptions.GatewaySecurityException or UnauthorizedAccessException or System.Security.SecurityException => McpErrorCodes.TargetDeniedCode(toolName),
                _ => McpErrorCodes.InternalError
            };
            var logger = services.GetService<ILoggerFactory>()?.CreateLogger(typeof(GatewayMcpServer));
            logger?.LogError(ex, "MCP tool call failed with {Code}.", code);
            await McpToolFailureRecorder.RecordDenyAsync(
                services.GetService<Autheris.Application.Audit.IAuditWriter>(), services.GetService<TimeProvider>(), logger, session, toolName, code, ct).ConfigureAwait(false);
            return ToolError(McpToolError.Fail(code).ContentJson, canonicalName);
        }
        finally
        {
            transport?.Items.Remove(Autheris.Application.Mcp.McpTransportItems.ToolCallKey);
        }

        // The guardrail classified the result once; a failed result is always an error result, a successful one never is.
        if (!result.IsSuccess)
        {
            return ToolError(result.ErrorMessage ?? result.ContentJson, canonicalName);
        }

        var meta = new System.Text.Json.Nodes.JsonObject
        {
            ["isMasked"] = result.IsMasked,
            ["estimatedTokens"] = result.EstimatedTokens,
            ["truncated"] = result.TruncatedDueToBudget
        };
        if (result.TruncatedDueToBudget)
        {
            meta["truncationReason"] = "TOKEN_BUDGET";
        }

        if (result.ReturnedRows is { } returnedRows)
        {
            meta["returnedRows"] = returnedRows;
        }

        if (result.PageSizeCapped)
        {
            meta["pageSizeCapped"] = true;
        }

        if (staleReads.AsOf is { } staleAsOf)
        {
            meta[Autheris.Application.Products.StaleReads.FieldName] = Autheris.Application.Products.StaleReads.Format(staleAsOf);
        }

        return new CallToolResult
        {
            Content = [new TextContentBlock { Text = Autheris.Application.Products.StaleReads.Mark(result.ContentJson, staleReads.AsOf) }],
            IsError = false,
            Meta = meta
        };
    }

    /// <summary>An error result: the normalised envelope is both the text content and the structured content (one source, so they cannot diverge).</summary>
    internal static CallToolResult ToolError(string? envelopeJson, string? toolName = null)
    {
        var envelope = McpToolError.Normalize(envelopeJson, toolName);
        using var parsed = JsonDocument.Parse(envelope);
        return new CallToolResult
        {
            Content = [new TextContentBlock { Text = envelope }],
            IsError = true,
            StructuredContent = parsed.RootElement.Clone()
        };
    }

    /// <summary>SEC H-16: the caller of this request, from its authenticated principal (no session state is kept).</summary>
    internal static McpSessionContext Caller(IServiceProvider services, HttpContext? httpContext = null)
    {
        httpContext ??= services.GetRequiredService<IHttpContextAccessor>().HttpContext
            ?? throw new McpProtocolException("No HTTP request context.", McpErrorCode.InternalError);
        var options = services.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>().Value;
        var session = BuildSession(httpContext, options, services.GetService<TimeProvider>());
        var selection = ParseClientToolSelection(httpContext);
        var baseSwitches = services.GetService<IReadPathSwitches>();
        if (baseSwitches is null && !selection.HasSelection)
        {
            return session;
        }

        var registry = services.GetService<IMcpToolRegistry>();
        var effective = BuildEffectiveToolSet(
            registry,
            baseSwitches ?? ReadPathSwitches.From(options),
            session,
            options.IsMcpAuthBypassed,
            selection);
        httpContext.Items[McpTransportItems.EffectiveToolSetKey] = effective;
        return session with { EffectiveSwitches = effective };
    }

    private static IReadPathSwitches? ResolveEffectiveSwitches(IServiceProvider services)
    {
        var httpContext = services.GetService<IHttpContextAccessor>()?.HttpContext;
        if (httpContext is null)
        {
            return services.GetService<IReadPathSwitches>();
        }

        var session = Caller(services);
        return session.EffectiveSwitches as IReadPathSwitches ?? services.GetService<IReadPathSwitches>();
    }

    private static McpSessionContext BuildSession(HttpContext httpContext, GatewayOptions options, TimeProvider? timeProvider)
    {
        var caller = McpEndpoints.ResolveCaller(httpContext, options.IsMcpAuthBypassed, options.CallerAttributes);
        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        return new McpSessionContext(
            "http-" + httpContext.TraceIdentifier,
            caller.PrincipalId,
            now,
            now,
            caller.UserSid,
            caller.Roles,
            caller.GroupSids,
            caller.ClientIp,
            caller.IsReadOnly,
            caller.AdditionalClaims,
            caller.GroupsExpireAt,
            caller.GroupsDegraded,
            IsAppOnly: string.IsNullOrWhiteSpace(caller.UserSid),
            IdentityFacts: caller.IdentityFacts)
        {
            AgentRestrictedScopes = caller.AgentRestrictedScopes,
            AgentUnrestricted = caller.AgentUnrestricted,
        };
    }

    private static McpSessionContext? TryBuildSession(HttpContext httpContext, GatewayOptions options, TimeProvider? timeProvider)
    {
        try
        {
            return BuildSession(httpContext, options, timeProvider);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return null;
        }
    }

    internal static ClientToolSelection ParseClientToolSelection(HttpContext httpContext)
    {
        var hasHeader = httpContext.Request.Headers.TryGetValue(ClientToolSelection.HeaderName, out var headerValues);
        var hasQuery = httpContext.Request.Query.TryGetValue(ClientToolSelection.QueryParameterName, out var queryValues);
        return ClientToolSelection.FromRequest(
            hasHeader,
            hasHeader ? headerValues.ToArray() : null,
            hasQuery,
            hasQuery ? queryValues.ToArray() : null);
    }

    private static McpEffectiveToolSet BuildEffectiveToolSet(
        IMcpToolRegistry? registry,
        IReadPathSwitches baseSwitches,
        McpSessionContext? session,
        bool isAuthBypassed,
        ClientToolSelection selection) =>
        registry is not null
            ? McpEffectiveToolSet.Create(registry, baseSwitches, session, isAuthBypassed, selection)
            : McpEffectiveToolSet.Create(McpToolGroups.BuiltInNames, baseSwitches, session, isAuthBypassed, selection);

    /// <summary>Low (JSON injection): only well-formed object schemas are passed on; anything else becomes an empty object schema.</summary>
    internal static JsonElement Schema(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return EmptyObjectSchema;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.ValueKind == JsonValueKind.Object &&
                   doc.RootElement.TryGetProperty("type", out var type) &&
                   type.ValueKind == JsonValueKind.String &&
                   type.GetString() == "object"
                ? doc.RootElement.Clone()
                : EmptyObjectSchema;
        }
        catch (JsonException)
        {
            return EmptyObjectSchema;
        }
    }
}

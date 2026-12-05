namespace Autheris.Api.Mcp;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;

#pragma warning disable MCPEXP002

public static partial class GatewayMcpServer
{
    public const string SkillsExtensionId = "io.modelcontextprotocol/skills";
    internal const string SkillsListMethod = "skills/list";
    internal const string SkillsGetMethod = "skills/get";

    /// <summary>
    /// Declares or omits the SEP-2640 Skills extension capability on <see cref="McpServerOptions"/>
    /// according to whether the agent query guide is enabled.
    /// </summary>
    internal static void ConfigureSkillsCapability(McpServerOptions options, IReadPathSwitches? switches)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (switches is not null && switches.IsResourceEnabled(McpResourceProvider.QueryGuideDocUri))
        {
            options.Capabilities ??= new();
            options.Capabilities.Extensions ??= new Dictionary<string, object>();
            options.Capabilities.Extensions[SkillsExtensionId] = new JsonObject();
            return;
        }

        options.Capabilities?.Extensions?.Remove(SkillsExtensionId);
    }

    /// <summary>
    /// Configures SEP-2640 Skills capability advertisement and <c>skills/list</c> / <c>skills/get</c> handlers
    /// on <paramref name="options"/> using the request-scoped <paramref name="services"/>.
    /// </summary>
    internal static void ConfigureSkills(
        McpServerOptions options,
        IServiceProvider services,
        IReadPathSwitches? switches = null,
        HttpContext? httpContext = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(services);

        switches ??= services.GetService<IReadPathSwitches>();
        ConfigureSkillsCapability(options, switches);

        if (options.RequestHandlers is not null)
        {
            for (var i = options.RequestHandlers.Count - 1; i >= 0; i--)
            {
                var method = options.RequestHandlers[i].Method;
                if (string.Equals(method, SkillsListMethod, StringComparison.Ordinal) ||
                    string.Equals(method, SkillsGetMethod, StringComparison.Ordinal))
                {
                    options.RequestHandlers.RemoveAt(i);
                }
            }
        }

        if (switches is null || !switches.IsResourceEnabled(McpResourceProvider.QueryGuideDocUri))
        {
            return;
        }

        options.RequestHandlers ??= [];
        options.RequestHandlers.Add(new McpServerRequestHandler
        {
            Method = SkillsListMethod,
            Handler = (request, ct) => HandleSkillsListAsync(request, services, httpContext, ct)
        });
        options.RequestHandlers.Add(new McpServerRequestHandler
        {
            Method = SkillsGetMethod,
            Handler = (request, ct) => HandleSkillsGetAsync(request, services, httpContext, ct)
        });
    }

    private static async ValueTask<JsonNode?> HandleSkillsListAsync(
        JsonRpcRequest request,
        IServiceProvider services,
        HttpContext? httpContext,
        CancellationToken ct)
    {
        if (request.Params is not null)
        {
            if (request.Params is not JsonObject paramsObj)
            {
                throw new McpProtocolException("Invalid params.", McpErrorCode.InvalidParams);
            }

            if (paramsObj.TryGetPropertyValue("cursor", out var cursorNode) && cursorNode is not null)
            {
                if (cursorNode is not JsonValue cursorValue ||
                    !cursorValue.TryGetValue<string>(out var cursor) ||
                    !string.IsNullOrEmpty(cursor))
                {
                    throw new McpProtocolException("Invalid cursor.", McpErrorCode.InvalidParams);
                }
            }
        }

        return await ResolveSkillPayloadWithGuardrailAsync(
            request.Method,
            McpResourceProvider.QuerySkillUri,
            services,
            httpContext,
            static skill => new JsonObject
            {
                ["resultType"] = "complete",
                ["skills"] = new JsonArray(SerializeSkill(skill))
            },
            ct).ConfigureAwait(false);
    }

    private static async ValueTask<JsonNode?> HandleSkillsGetAsync(
        JsonRpcRequest request,
        IServiceProvider services,
        HttpContext? httpContext,
        CancellationToken ct)
    {
        if (request.Params is not JsonObject paramsObj ||
            !paramsObj.TryGetPropertyValue("uri", out var uriNode) ||
            uriNode is not JsonValue uriValue ||
            !uriValue.TryGetValue<string>(out var uri) ||
            !string.Equals(uri, McpResourceProvider.QuerySkillUri, StringComparison.Ordinal))
        {
            throw new McpProtocolException("Skill not found.", McpErrorCode.InvalidParams);
        }

        return await ResolveSkillPayloadWithGuardrailAsync(
            request.Method,
            uri,
            services,
            httpContext,
            static skill => new JsonObject
            {
                ["resultType"] = "complete",
                ["skill"] = SerializeSkill(skill)
            },
            ct).ConfigureAwait(false);
    }

    private static async Task<JsonNode?> ResolveSkillPayloadWithGuardrailAsync(
        string method,
        string skillUri,
        IServiceProvider services,
        HttpContext? httpContext,
        Func<McpSkillDescriptor, JsonObject> buildPayload,
        CancellationToken ct)
    {
        var session = Caller(services, httpContext);
        var switches = session.EffectiveSwitches as IReadPathSwitches ?? services.GetService<IReadPathSwitches>();
        if (switches is not null && !switches.IsResourceEnabled(McpResourceProvider.QueryGuideDocUri))
        {
            throw new McpProtocolException($"Method '{method}' is not available.", McpErrorCode.MethodNotFound);
        }

        var targets = McpResourceProvider.GuardTargets(skillUri);
        if (targets is null)
        {
            throw new McpProtocolException($"Method '{method}' is not available.", McpErrorCode.MethodNotFound);
        }

        var provider = services.GetRequiredService<IMcpResourceProvider>();
        var guardrail = services.GetRequiredService<IAiDataGuardrailService>();
        var result = await guardrail.ReadResourceWithGuardrailAsync(
            skillUri,
            targets,
            async token =>
            {
                var skill = await provider.GetQuerySkillAsync(session, token).ConfigureAwait(false)
                    ?? throw new McpResourceNotFoundException(skillUri);
                return buildPayload(skill).ToJsonString();
            },
            session,
            applyTokenBudget: !McpResourceProvider.IsStaticDocumentation(skillUri),
            ct).ConfigureAwait(false);

        if (!result.IsSuccess)
        {
            throw new McpProtocolException($"Method '{method}' is not available.", McpErrorCode.MethodNotFound);
        }

        return JsonNode.Parse(result.ContentJson);
    }

    private static JsonObject SerializeSkill(McpSkillDescriptor skill)
    {
        var resourcesArray = new JsonArray();
        foreach (var resource in skill.Resources)
        {
            resourcesArray.Add(new JsonObject
            {
                ["uri"] = resource.Uri,
                ["digest"] = resource.Digest,
                ["size"] = resource.Size
            });
        }

        return new JsonObject
        {
            ["uri"] = skill.Uri,
            ["frontmatter"] = new JsonObject
            {
                ["name"] = skill.Name,
                ["description"] = skill.Description
            },
            ["resources"] = resourcesArray
        };
    }
}

#pragma warning restore MCPEXP002

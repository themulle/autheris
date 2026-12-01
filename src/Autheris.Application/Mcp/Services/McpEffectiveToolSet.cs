namespace Autheris.Application.Mcp.Services;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using Autheris.Application.Mcp.Interfaces;
using Autheris.Application.Mcp.Tools;
using Autheris.Domain.Model;

/// <summary>
/// Client-supplied narrowing selection parsed from the <c>X-Autheris-Tools</c> request header
/// and/or the <c>?tools=</c> query parameter. Presence of either narrows the effective tool set
/// (empty/unknown-only narrows to the empty set); absence of both leaves selection unfiltered.
/// When both are present, their sets are intersected.
/// </summary>
public sealed class ClientToolSelection
{
    public const string HeaderName = "X-Autheris-Tools";
    public const string QueryParameterName = "tools";
    public const int MaxInputLength = 4096;
    public const int MaxTokens = 256;
    public const int MaxTokenLength = 128;

    private static readonly FrozenSet<string> EmptySet = FrozenSet<string>.Empty;

    public static ClientToolSelection None { get; } = new(hasSelection: false, selectedTools: null);

    public static ClientToolSelection Empty { get; } = new(hasSelection: true, selectedTools: EmptySet);

    private ClientToolSelection(bool hasSelection, FrozenSet<string>? selectedTools)
    {
        HasSelection = hasSelection;
        SelectedTools = selectedTools;
    }

    public bool HasSelection { get; }

    public IReadOnlySet<string>? SelectedTools { get; }

    public static ClientToolSelection FromHeader(params string?[] values) =>
        FromRequest(hasHeader: true, headerValues: values, hasQuery: false, queryValues: null);

    public static ClientToolSelection FromQuery(params string?[] values) =>
        FromRequest(hasHeader: false, headerValues: null, hasQuery: true, queryValues: values);

    public static ClientToolSelection FromRequest(
        bool hasHeader,
        IEnumerable<string?>? headerValues,
        bool hasQuery,
        IEnumerable<string?>? queryValues)
    {
        if (!hasHeader && !hasQuery)
        {
            return None;
        }

        if (hasHeader && hasQuery)
        {
            var headerSet = ParseSource(headerValues);
            var querySet = ParseSource(queryValues);
            if (headerSet.Count == 0 || querySet.Count == 0)
            {
                return Empty;
            }

            var intersected = headerSet.Where(querySet.Contains).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
            return intersected.Count == 0 ? Empty : new ClientToolSelection(true, intersected);
        }

        var singleSet = ParseSource(hasHeader ? headerValues : queryValues);
        return singleSet.Count == 0 ? Empty : new ClientToolSelection(true, singleSet);
    }

    private static FrozenSet<string> ParseSource(IEnumerable<string?>? rawValues)
    {
        if (rawValues is null)
        {
            return EmptySet;
        }

        var totalLength = 0;
        var entries = new List<string>();
        foreach (var raw in rawValues)
        {
            if (raw is null)
            {
                continue;
            }

            if (entries.Count > 0)
            {
                totalLength += 1;
            }

            if (raw.Length > MaxInputLength - totalLength)
            {
                return EmptySet;
            }

            totalLength += raw.Length;
            entries.Add(raw);
        }

        if (entries.Count == 0)
        {
            return EmptySet;
        }

        var parsed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var tokenCount = 0;

        foreach (var entry in entries)
        {
            foreach (var rawRange in entry.AsSpan().Split(','))
            {
                var token = entry.AsSpan()[rawRange].Trim();
                if (token.IsEmpty)
                {
                    continue;
                }

                tokenCount++;
                if (tokenCount > MaxTokens)
                {
                    return EmptySet;
                }

                if (token.Length <= MaxTokenLength && IsValidToolName(token))
                {
                    parsed.Add(token.ToString());
                }
            }
        }

        return parsed.Count == 0 ? EmptySet : parsed.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    private static bool IsValidToolName(ReadOnlySpan<char> token)
    {
        foreach (var c in token)
        {
            if (c is not ((>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_' or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }
}

/// <summary>
/// Immutable per-request effective tool, resource, and prompt view computed as:
/// <c>RegistryTools(baseSwitches) ∩ CallerAllowedTools(session, isAuthBypassed) ∩ ClientSelection?</c>.
/// Wraps <see cref="IReadPathSwitches"/> without altering the startup snapshot.
/// </summary>
public sealed class McpEffectiveToolSet : IReadPathSwitches
{
    internal const string ExcludedAuditReason = "EffectiveToolSet";

    private readonly IReadPathSwitches _base;
    private readonly FrozenSet<string> _allowed;

    private McpEffectiveToolSet(IReadPathSwitches baseSwitches, FrozenSet<string> allowed, bool hasClientSelection)
    {
        _base = baseSwitches;
        _allowed = allowed;
        HasClientSelection = hasClientSelection;
    }

    public IReadOnlySet<string> AllowedTools => _allowed;

    public bool HasClientSelection { get; }

    public static McpEffectiveToolSet Create(
        IMcpToolRegistry registry,
        IReadPathSwitches baseSwitches,
        McpSessionContext? session,
        bool isAuthBypassed,
        ClientToolSelection? clientSelection = null)
    {
        ArgumentNullException.ThrowIfNull(registry);
        return Create(registry.GetAvailableTools().Select(t => t.Name), baseSwitches, session, isAuthBypassed, clientSelection);
    }

    public static McpEffectiveToolSet Create(
        IEnumerable<string> registryToolNames,
        IReadPathSwitches baseSwitches,
        McpSessionContext? session,
        bool isAuthBypassed,
        ClientToolSelection? clientSelection = null)
    {
        ArgumentNullException.ThrowIfNull(registryToolNames);
        ArgumentNullException.ThrowIfNull(baseSwitches);

        var selection = clientSelection ?? ClientToolSelection.None;
        var canUseAdmin = McpAdminTools.CanUseAdminTools(session, isAuthBypassed);
        var isReadOnly = session?.IsReadOnly == true;

        var effective = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawName in registryToolNames)
        {
            if (string.IsNullOrWhiteSpace(rawName))
            {
                continue;
            }

            var name = rawName.Trim();
            if (!baseSwitches.IsToolEnabled(name))
            {
                continue;
            }

            if (!canUseAdmin && McpAdminTools.IsAdminTool(name))
            {
                continue;
            }

            if (isReadOnly && McpDatasetTools.IsHiddenFromReadOnlySession(name))
            {
                continue;
            }

            if (selection.HasSelection && !selection.SelectedTools!.Contains(name))
            {
                continue;
            }

            effective.Add(name);
        }

        return new McpEffectiveToolSet(baseSwitches, effective.ToFrozenSet(StringComparer.OrdinalIgnoreCase), selection.HasSelection);
    }

    public bool RestDataEndpointEnabled => _base.RestDataEndpointEnabled;

    public bool BulkStreamEnabled => _base.BulkStreamEnabled;

    public bool QueryAnalysisEnabled => _base.QueryAnalysisEnabled;

    public bool ProceduresEnabled => _base.ProceduresEnabled;

    public bool AsyncJobsEnabled => _base.AsyncJobsEnabled;

    public bool IsGroupEnabled(McpToolGroup group) =>
        _base.IsGroupEnabled(group) && _allowed.Any(name => McpToolGroups.Of(name) == group);

    public bool IsToolEnabled(string toolName)
    {
        if (string.IsNullOrWhiteSpace(toolName))
        {
            return false;
        }

        var trimmed = toolName.Trim();
        return _base.IsToolEnabled(trimmed) && _allowed.Contains(trimmed);
    }

    public string? DisabledReason(string toolName)
    {
        if (toolName is null)
        {
            return null;
        }

        var baseReason = _base.DisabledReason(toolName);
        if (baseReason is not null)
        {
            return baseReason;
        }

        var trimmed = toolName.Trim();
        return trimmed.Length > 0 && _base.IsToolEnabled(trimmed) && !_allowed.Contains(trimmed)
            ? ExcludedAuditReason
            : null;
    }

    public bool IsResourceEnabled(string resourceUri)
    {
        if (resourceUri is null)
        {
            return true;
        }

        if (!_base.IsResourceEnabled(resourceUri))
        {
            return false;
        }

        if (string.Equals(resourceUri, McpResourceProvider.QueryGuideDocUri, StringComparison.OrdinalIgnoreCase))
        {
            return IsToolEnabled(McpDatasetTools.QueryGraphQl)
                || IsToolEnabled(McpDatasetTools.QuerySql)
                || (RestDataEndpointEnabled && IsToolEnabled(McpDatasetTools.QueryDataset));
        }

        if (resourceUri.StartsWith("skill://", StringComparison.OrdinalIgnoreCase))
        {
            return resourceUri.StartsWith(McpResourceProvider.SkillBaseUri, StringComparison.Ordinal)
                && IsResourceEnabled(McpResourceProvider.QueryGuideDocUri);
        }

        if (resourceUri.StartsWith("autheris://datasets/", StringComparison.OrdinalIgnoreCase))
        {
            return IsGroupEnabled(McpToolGroup.Catalog) && IsToolEnabled(McpDatasetTools.DescribeDataset);
        }

        if (resourceUri.StartsWith("autheris://catalog/", StringComparison.OrdinalIgnoreCase))
        {
            return IsGroupEnabled(McpToolGroup.Catalog);
        }

        if (resourceUri.StartsWith("autheris://governance/", StringComparison.OrdinalIgnoreCase))
        {
            return IsGroupEnabled(McpToolGroup.Access);
        }

        if (resourceUri.StartsWith("autheris://api/", StringComparison.OrdinalIgnoreCase))
        {
            return IsGroupEnabled(McpToolGroup.Api);
        }

        return true;
    }

    public bool IsPromptEnabled(string promptName)
    {
        if (!_base.IsPromptEnabled(promptName))
        {
            return false;
        }

        if (string.Equals(promptName, "explore_dataset", StringComparison.OrdinalIgnoreCase))
        {
            return IsGroupEnabled(McpToolGroup.Catalog) && IsGroupEnabled(McpToolGroup.Query);
        }

        if (string.Equals(promptName, "audit_access_compliance", StringComparison.OrdinalIgnoreCase))
        {
            return IsGroupEnabled(McpToolGroup.Access) && IsGroupEnabled(McpToolGroup.Catalog);
        }

        return true;
    }

    public void RecordDropped(string toolName)
    {
        // Per-request adapter never mutates startup state.
    }
}

/// <summary>
/// Carries the per-request <see cref="IReadPathSwitches"/> across async catalog calls invoked from the MCP executor
/// without modifying <see cref="IMcpDatasetCatalog"/> signatures.
/// </summary>
public static class McpEffectiveSwitchScope
{
    private static readonly AsyncLocal<IReadPathSwitches?> CurrentScope = new();

    public static IReadPathSwitches? Current => CurrentScope.Value;

    public static IDisposable Enter(IReadPathSwitches? switches)
    {
        var previous = CurrentScope.Value;
        CurrentScope.Value = switches;
        return new ScopeRestore(previous);
    }

    private sealed class ScopeRestore(IReadPathSwitches? previous) : IDisposable
    {
        public void Dispose() => CurrentScope.Value = previous;
    }
}

namespace Autheris.Application.Mcp.Interfaces;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>Content of a native MCP resource (SDK-independent).</summary>
public sealed record McpResourceContent(string Uri, string MimeType, string Text);

/// <summary>One composable, feature-gated markdown part of the agent query guide skill.</summary>
public sealed record QueryGuidePart(string FileName, string Title, string Summary, string Content);

/// <summary>Manifest entry for one file of an MCP skill (SEP-2640).</summary>
public sealed record McpSkillResource(string Uri, string Digest, int Size);

/// <summary>Metadata and file manifest for an MCP skill exposed via <c>skills/list</c> and <c>skills/get</c>.</summary>
public sealed record McpSkillDescriptor(
    string Uri,
    string Name,
    string Description,
    IReadOnlyList<McpSkillResource> Resources);

/// <summary>Raised when a native MCP resource does not exist or is not visible to the caller.</summary>
public sealed class McpResourceNotFoundException : Exception
{
    public McpResourceNotFoundException(string uri)
        : base($"Resource '{uri}' not found.")
    {
        Uri = uri;
    }

    public string Uri { get; }
}

/// <summary>
/// Reads the gateway's native MCP resources (<c>autheris://catalog/*</c>, <c>autheris://governance/*</c>,
/// <c>autheris://api/*</c>, <c>skill://*</c>) for a caller. The MCP adapter only maps the result to the SDK types.
/// </summary>
public interface IMcpResourceProvider
{
    /// <summary>True if <paramref name="uri"/> belongs to a native resource scheme handled by this provider.</summary>
    bool IsNativeResource(string uri);

    /// <summary>
    /// false when the read-path switches close this resource (its group is off). An unknown URI is reported enabled,
    /// so <see cref="ReadAsync"/> stays the single producer of the not-found answer.
    /// </summary>
    bool IsResourceEnabled(string uri);

    bool IsResourceEnabled(string uri, IReadPathSwitches? switches) =>
        (switches is null || switches.IsResourceEnabled(uri)) && IsResourceEnabled(uri);

    /// <exception cref="McpResourceNotFoundException">The resource does not exist or is not visible to the caller.</exception>
    Task<McpResourceContent> ReadAsync(string uri, McpSessionContext session, CancellationToken ct = default);

    /// <summary>
    /// Builds the caller-scoped query guide skill descriptor (including SHA-256 digests and byte sizes),
    /// or <see langword="null"/> when the query guide skill is disabled or unsupported by this provider.
    /// </summary>
    Task<McpSkillDescriptor?> GetQuerySkillAsync(McpSessionContext session, CancellationToken ct = default) =>
        Task.FromResult<McpSkillDescriptor?>(null);
}

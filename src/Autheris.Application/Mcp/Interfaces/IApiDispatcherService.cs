namespace Autheris.Application.Mcp.Interfaces;

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Model;

/// <summary>
/// Dynamic API dispatcher and endpoint documentation service for MCP tools (describe_api, invoke_api) and resources.
/// </summary>
public interface IApiDispatcherService
{
    Task<string> DescribeApiAsync(string endpoint, string? method = null, CancellationToken ct = default);

    Task<string> InvokeApiAsync(
        string endpoint,
        string method,
        IReadOnlyDictionary<string, object?>? parameters = null,
        object? body = null,
        RequestContext? context = null,
        CancellationToken ct = default);

    Task<string> GetOpenApiJsonAsync(CancellationToken ct = default);

    Task<string> GetEndpointsDocumentationAsync(CancellationToken ct = default);

    Task<string> GetMcpToolsDocumentationAsync(CancellationToken ct = default);

    Task<string> GetMcpToolsDocumentationAsync(IReadPathSwitches? switches, CancellationToken ct = default) =>
        GetMcpToolsDocumentationAsync(ct);

    Task<string> GetQueryGuideDocumentationAsync(CancellationToken ct = default);

    Task<string> GetQueryGuideDocumentationAsync(IReadPathSwitches? switches, CancellationToken ct = default) =>
        GetQueryGuideDocumentationAsync(ct);

    Task<IReadOnlyList<QueryGuidePart>> GetQueryGuidePartsAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<QueryGuidePart>>([]);

    Task<IReadOnlyList<QueryGuidePart>> GetQueryGuidePartsAsync(IReadPathSwitches? switches, CancellationToken ct = default) =>
        GetQueryGuidePartsAsync(ct);

    bool? IsQueryGuidePartEnabled(string fileName) => null;

    bool? IsQueryGuidePartEnabled(string fileName, IReadPathSwitches? switches) =>
        IsQueryGuidePartEnabled(fileName);
}

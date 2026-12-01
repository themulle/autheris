namespace Autheris.Domain.Interfaces;

/// <summary>
/// Read-only view of the effective read-path switches for an MCP request.
/// Implemented by <c>IReadPathSwitches</c> so <see cref="Autheris.Domain.Model.McpSessionContext"/>
/// can carry per-request tool, resource, and prompt availability across layers.
/// </summary>
public interface IMcpEffectiveSwitches
{
    bool RestDataEndpointEnabled { get; }

    bool BulkStreamEnabled { get; }

    bool QueryAnalysisEnabled { get; }

    bool ProceduresEnabled { get; }

    bool AsyncJobsEnabled { get; }

    bool IsToolEnabled(string toolName);

    string? DisabledReason(string toolName);

    bool IsResourceEnabled(string resourceUri);

    bool IsPromptEnabled(string promptName);
}

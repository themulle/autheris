namespace Autheris.Application.Mcp.Interfaces;

using Autheris.Application.Mcp.Services;

/// <summary>
/// the startup-only read-path switches (REST data endpoint, MCP tool groups, disabled tools). An immutable snapshot of
/// the configuration; no member takes request-derived data, so an agent can never select or widen a switch.
/// </summary>
public interface IReadPathSwitches : Autheris.Domain.Interfaces.IMcpEffectiveSwitches
{
    bool IsGroupEnabled(McpToolGroup group);

    /// <summary>Called by the registry at startup for a tool it refused to register (bounded set, feeds <see cref="Autheris.Domain.Interfaces.IMcpEffectiveSwitches.DisabledReason"/>).</summary>
    void RecordDropped(string toolName);
}

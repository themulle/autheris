namespace Autheris.Application.Plugins;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

/// <summary>A plugin manager without plugins: nothing is loaded and nothing can be registered (fail-closed default, #1930).</summary>
public sealed class NoPluginManager : IPluginManager
{
    public static NoPluginManager Instance { get; } = new();

    private NoPluginManager()
    {
    }

    public IReadOnlyCollection<IHttpDataSourcePlugin> GetAllPlugins() => [];

    public IHttpDataSourcePlugin? GetPlugin(string name) => null;

    public void RegisterPlugin(IHttpDataSourcePlugin plugin) => throw new NotSupportedException("No plugin manager is available.");

    public IReadOnlyCollection<IPluginEventListener> GetAllListeners() => [];

    public void RegisterListener(IPluginEventListener listener) => throw new NotSupportedException("No plugin manager is available.");

    public IReadOnlyCollection<IPluginActionHandler> GetAllActionHandlers() => [];

    public IPluginActionHandler? GetActionHandler(string actionName) => null;

    public void RegisterActionHandler(IPluginActionHandler handler) => throw new NotSupportedException("No plugin manager is available.");

    public Task<PluginActionResult> ExecuteActionAsync(string actionName, PluginActionContext context, CancellationToken ct = default) =>
        Task.FromResult(PluginActionResult.Failed($"Action handler '{actionName}' not found."));

    public int LoadPluginsFromDirectory(string directoryPath) => 0;
}

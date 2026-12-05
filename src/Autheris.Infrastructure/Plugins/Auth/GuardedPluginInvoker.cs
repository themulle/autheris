namespace Autheris.Infrastructure.Plugins.Auth;

using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Plugins.Auth;
using Microsoft.Extensions.Logging;

public sealed class GuardedPluginInvoker : IDisposable
{
    private readonly TimeProvider _timeProvider;
    private readonly ILogger<GuardedPluginInvoker> _logger;
    private readonly PluginExecutionBulkhead _bulkhead;

    public GuardedPluginInvoker(
        TimeProvider? timeProvider = null,
        ILogger<GuardedPluginInvoker>? logger = null)
        : this(
            timeProvider,
            logger,
            PluginExecutionBulkhead.DefaultMaxConcurrencyPerPlugin,
            PluginExecutionBulkhead.DefaultMaxAbandonedCallsPerPlugin)
    {
    }

    internal GuardedPluginInvoker(
        TimeProvider? timeProvider,
        ILogger<GuardedPluginInvoker>? logger,
        int maxConcurrencyPerPlugin,
        int maxAbandonedCallsPerPlugin,
        TimeSpan? circuitCooldown = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<GuardedPluginInvoker>.Instance;
        _bulkhead = new PluginExecutionBulkhead(maxConcurrencyPerPlugin, maxAbandonedCallsPerPlugin, circuitCooldown, _timeProvider);
    }

    public async ValueTask<TResult> InvokeAsync<TResult>(
        string pluginName,
        string extensionPoint,
        TimeSpan timeout,
        Func<CancellationToken, ValueTask<TResult>> invocation,
        Func<string, string, TResult> failureFactory,
        CancellationToken callerCt,
        string? tenant = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pluginName);
        ArgumentException.ThrowIfNullOrWhiteSpace(extensionPoint);
        ArgumentNullException.ThrowIfNull(invocation);
        ArgumentNullException.ThrowIfNull(failureFactory);

        callerCt.ThrowIfCancellationRequested();

        using var activity = AuthPluginDiagnostics.ActivitySource.StartActivity($"auth.plugin.{extensionPoint}");
        activity?.SetTag("plugin.name", pluginName);
        activity?.SetTag("plugin.extension_point", extensionPoint);
        if (!string.IsNullOrEmpty(tenant))
        {
            activity?.SetTag("tenant", tenant);
        }

        long startTimestamp = _timeProvider.GetTimestamp();
        string outcome = "success";

        if (!_bulkhead.TryEnter(pluginName, out var slot, out var circuitOpen, out var isHalfOpenProbe))
        {
            outcome = circuitOpen ? "circuit_open" : "bulkhead";
            if (circuitOpen)
            {
                _logger.LogError(
                    "Auth plugin '{PluginName}' ({ExtensionPoint}) circuit is open due to abandoned calls (Fail-Closed).",
                    pluginName, extensionPoint);
            }
            else
            {
                _logger.LogError(
                    "Auth plugin '{PluginName}' ({ExtensionPoint}) exceeded concurrency bulkhead (Fail-Closed).",
                    pluginName, extensionPoint);
            }

            var elapsed = _timeProvider.GetElapsedTime(startTimestamp);
            AuthPluginDiagnostics.RecordInvocation(pluginName, extensionPoint, outcome, elapsed.TotalSeconds, tenant);
            activity?.SetTag("auth.outcome", outcome);
            return failureFactory(
                "AUTH_PLUGIN_FAILED",
                circuitOpen
                    ? $"Plugin '{pluginName}' circuit is open due to abandoned executions."
                    : $"Plugin '{pluginName}' exceeded concurrency limit.");
        }

        try
        {
            // Offload execution before WaitAsync so synchronously blocking plugins cannot pin request threads past timeout.
            return await _bulkhead.ExecuteOffloadedAsync(
                slot,
                timeout,
                _timeProvider,
                invocation,
                callerCt,
                isHalfOpenProbe: isHalfOpenProbe).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            outcome = "timeout";
            _logger.LogError("Auth plugin '{PluginName}' ({ExtensionPoint}) exceeded execution timeout of {Timeout}ms (Fail-Closed).",
                pluginName, extensionPoint, timeout.TotalMilliseconds);
            return failureFactory("AUTH_PLUGIN_TIMEOUT", $"Plugin execution exceeded timeout of {timeout.TotalMilliseconds}ms.");
        }
        catch (OperationCanceledException) when (!callerCt.IsCancellationRequested)
        {
            outcome = "timeout";
            _logger.LogError("Auth plugin '{PluginName}' ({ExtensionPoint}) exceeded execution timeout of {Timeout}ms (Fail-Closed).",
                pluginName, extensionPoint, timeout.TotalMilliseconds);
            return failureFactory("AUTH_PLUGIN_TIMEOUT", $"Plugin execution exceeded timeout of {timeout.TotalMilliseconds}ms.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            outcome = "error";
            _logger.LogError(ex, "Auth plugin '{PluginName}' ({ExtensionPoint}) threw unhandled exception (Fail-Closed).",
                pluginName, extensionPoint);
            return failureFactory("AUTH_PLUGIN_FAILED", "Plugin execution encountered an unhandled fault.");
        }
        finally
        {
            var elapsed = _timeProvider.GetElapsedTime(startTimestamp);
            AuthPluginDiagnostics.RecordInvocation(pluginName, extensionPoint, outcome, elapsed.TotalSeconds, tenant);
            activity?.SetTag("auth.outcome", outcome);
        }
    }

    public void Dispose() => _bulkhead.Dispose();
}

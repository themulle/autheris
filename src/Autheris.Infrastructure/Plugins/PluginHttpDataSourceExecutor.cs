using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Plugins;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.Extensions.Logging;

namespace Autheris.Infrastructure.Plugins;

/// <summary>
/// Serves <see cref="DataSourceType.HttpPlugin"/> tables. Every call runs in a per-plugin <see cref="PluginExecutionBulkhead"/> (bounded
/// concurrency, offloaded execution, circuit after abandoned calls) with a deadline: the declared <c>timeoutSeconds</c> of the table, else
/// <see cref="DefaultTimeout"/> (#1930). A failed, timed-out or refused call surfaces as <see cref="HttpUpstreamException"/> with a fixed
/// message; the plugin's own exception text never reaches the caller.
/// </summary>
public sealed class PluginHttpDataSourceExecutor : IDataSourceExecutor, IDisposable
{
    /// <summary>Deadline of a call to a plugin table without a declared call contract.</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(PluginTableDefinition.DefaultTimeoutSeconds);

    private readonly IPluginManager _pluginManager;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IKeyVaultSecretProvider _secretProvider;
    private readonly ILogger<PluginHttpDataSourceExecutor> _logger;
    private readonly PluginExecutionBulkhead _bulkhead;
    private readonly TimeProvider _timeProvider;

    public DataSourceType SupportedType => DataSourceType.HttpPlugin;

    public PluginHttpDataSourceExecutor(
        IPluginManager pluginManager,
        IHttpClientFactory httpClientFactory,
        IKeyVaultSecretProvider secretProvider,
        ILogger<PluginHttpDataSourceExecutor> logger)
        : this(pluginManager, httpClientFactory, secretProvider, logger, TimeProvider.System, PluginExecutionBulkhead.DefaultMaxConcurrencyPerPlugin)
    {
    }

    internal PluginHttpDataSourceExecutor(
        IPluginManager pluginManager,
        IHttpClientFactory httpClientFactory,
        IKeyVaultSecretProvider secretProvider,
        ILogger<PluginHttpDataSourceExecutor> logger,
        TimeProvider timeProvider,
        int maxConcurrencyPerPlugin)
    {
        ArgumentNullException.ThrowIfNull(secretProvider);
        _pluginManager = pluginManager;
        _httpClientFactory = httpClientFactory;
        _secretProvider = secretProvider;
        _logger = logger;
        _timeProvider = timeProvider;
        _bulkhead = new PluginExecutionBulkhead(maxConcurrencyPerPlugin, PluginExecutionBulkhead.DefaultMaxAbandonedCallsPerPlugin, timeProvider: timeProvider);
    }

    public async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
        DataSourceExecutionContext context,
        CancellationToken ct = default)
    {
        var pluginName = PluginTableDefinition.ResolvePluginName(context.Metadata);
        if (string.IsNullOrWhiteSpace(pluginName))
        {
            throw new InvalidOperationException(
                $"Table '{context.Metadata.Identifier}' is configured as HttpPlugin but specifies neither PluginName nor SourceName.");
        }

        var plugin = _pluginManager.GetPlugin(pluginName);
        if (plugin == null)
        {
            throw new InvalidOperationException(
                $"The requested HTTP plugin '{pluginName}' for table '{context.Metadata.Identifier}' was not found or is not loaded.");
        }

        _logger.LogInformation("Routing query for table '{Table}' to HTTP DataSource Plugin '{PluginName}'",
            context.Metadata.Identifier, pluginName);

        var pluginContext = new PluginExecutionContext(
            OperationName: context.Metadata.Identifier.ToString(),
            Metadata: context.Metadata,
            Principal: context.Principal,
            // #1930: a declared plugin table hands only its declared, validated arguments to the plugin.
            Arguments: PluginTableArguments.Bind(context.Metadata, context.Arguments),
            HttpClientFactory: new SsrfProtectedHttpClientFactory(_httpClientFactory),
            RequestHeaders: context.RequestHeaders
        )
        {
            // #1935: only the declared secrets of this table, resolved on demand.
            Secrets = ScopedPluginSecrets.For(context.Metadata, _secretProvider)
        };
        if (context.Metadata.Table.HttpEndpoint?.PluginSettings is { Count: > 0 } settings)
        {
            // #1935: a read-only copy of the declared settings; the plugin cannot change the stored contract.
            pluginContext = pluginContext with
            {
                Settings = new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(
                    new Dictionary<string, string>(settings, StringComparer.OrdinalIgnoreCase))
            };
        }

        var timeout = context.Metadata.Table.HttpEndpoint?.Timeout ?? DefaultTimeout;
        return await InvokeGuardedAsync(plugin, pluginName, pluginContext, timeout, ct).ConfigureAwait(false);
    }

    private async Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> InvokeGuardedAsync(
        IHttpDataSourcePlugin plugin,
        string pluginName,
        PluginExecutionContext pluginContext,
        TimeSpan timeout,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!_bulkhead.TryEnter(pluginName, out var slot, out var circuitOpen, out var isHalfOpenProbe))
        {
            if (circuitOpen)
            {
                _logger.LogWarning("HTTP data source plugin '{PluginName}' circuit is open after abandoned calls.", pluginName);
            }
            else
            {
                _logger.LogWarning("HTTP data source plugin '{PluginName}' exceeded its concurrency bulkhead.", pluginName);
            }

            throw new HttpUpstreamException(HttpStatusCode.ServiceUnavailable);
        }

        try
        {
            return await _bulkhead.ExecuteOffloadedAsync(
                slot,
                timeout,
                _timeProvider,
                token => new ValueTask<IReadOnlyList<IReadOnlyDictionary<string, object?>>>(plugin.ExecuteAsync(pluginContext, token)),
                ct,
                isHalfOpenProbe: isHalfOpenProbe).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            _logger.LogWarning("HTTP data source plugin '{PluginName}' exceeded its deadline of {Timeout}.", pluginName, timeout);
            throw new HttpUpstreamException(HttpStatusCode.GatewayTimeout);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not HttpUpstreamException)
        {
            // the plugin's message may carry upstream bodies, URLs or argument values: only the status (or 502) is passed on.
            _logger.LogError(ex, "HTTP data source plugin '{PluginName}' failed.", pluginName);
            var status = ex is HttpRequestException { StatusCode: { } upstream } && (int)upstream >= 400 ? upstream : HttpStatusCode.BadGateway;
            throw new HttpUpstreamException(status);
        }
    }

    public void Dispose() => _bulkhead.Dispose();
}

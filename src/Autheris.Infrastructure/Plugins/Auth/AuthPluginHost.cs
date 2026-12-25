namespace Autheris.Infrastructure.Plugins.Auth;

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Plugins.Auth;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Plugins.Auth;
using Autheris.Infrastructure.Modules.Trust;
using Autheris.Infrastructure.Plugins;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

public sealed class AuthPluginHost : IAuthPluginHost, IDisposable
{
    internal static readonly TimeSpan DefaultDrainTimeout = TimeSpan.FromSeconds(5);

    private readonly ILogger<AuthPluginHost> _logger;
    private readonly IOptions<GatewayOptions> _options;
    private readonly IServiceProvider? _serviceProvider;
    private readonly TimeProvider _timeProvider;
    private readonly IAuditWriter _auditWriter;
    private readonly GuardedPluginInvoker _invoker;
    private readonly bool _ownsInvoker;
    private readonly AuthPluginRoleEscalationGuard _guard;

    private readonly List<IPluginRoleProvider> _roleProviders = [];
    private readonly ConcurrentDictionary<string, IPluginCallerAttributeProvider> _attributeProviders = new(StringComparer.Ordinal);
    private readonly List<IPluginAuthorizationHook> _hooks = [];
    private readonly List<PluginAssemblyLoadContext> _contexts = [];

    private readonly object _lock = new();
    private int _inFlightInvocations;
    private int _disposed;

    /// <summary>
    /// Upper bound for <see cref="Dispose"/> to wait for in-flight plugin invocations before it unloads plugins and disposes
    /// the invoker. Internal seam so tests can use <see cref="Timeout.InfiniteTimeSpan"/> and observe the drain without racing
    /// the wall clock; production always uses <see cref="DefaultDrainTimeout"/>.
    /// </summary>
    internal TimeSpan DrainTimeout { get; init; } = DefaultDrainTimeout;

    internal int LoadedContextCount
    {
        get
        {
            lock (_lock)
            {
                return _contexts.Count;
            }
        }
    }

    public AuthPluginHost(
        IOptions<GatewayOptions> options,
        IAuditWriter auditWriter,
        ILogger<AuthPluginHost>? logger = null,
        IServiceProvider? serviceProvider = null,
        TimeProvider? timeProvider = null,
        GuardedPluginInvoker? invoker = null,
        AuthPluginRoleEscalationGuard? guard = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _auditWriter = auditWriter ?? throw new ArgumentNullException(nameof(auditWriter));
        _logger = logger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger<AuthPluginHost>.Instance;
        _serviceProvider = serviceProvider;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _ownsInvoker = invoker is null;
        _invoker = invoker ?? new GuardedPluginInvoker(_timeProvider, serviceProvider?.GetService<ILogger<GuardedPluginInvoker>>());
        _guard = guard ?? new AuthPluginRoleEscalationGuard(
            _options.Value.Plugins.Auth,
            _auditWriter,
            serviceProvider?.GetService<ILogger<AuthPluginRoleEscalationGuard>>());
    }

    public bool HasRoleProviders
    {
        get
        {
            lock (_lock)
            {
                return _roleProviders.Count > 0;
            }
        }
    }

    public bool HasCallerAttributeProviders => !_attributeProviders.IsEmpty;

    public bool HasAuthorizationHooks
    {
        get
        {
            lock (_lock)
            {
                return _hooks.Count > 0;
            }
        }
    }

    public void RegisterRoleProvider(IPluginRoleProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        lock (_lock)
        {
            _roleProviders.Add(provider);
        }
        _logger.LogInformation("Directly registered auth role provider: {Name}", provider.Name);
    }

    public void RegisterCallerAttributeProvider(IPluginCallerAttributeProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        _attributeProviders[provider.Kind] = provider;
        _logger.LogInformation("Directly registered caller attribute provider: {Kind}", provider.Kind);
    }

    public void RegisterAuthorizationHook(IPluginAuthorizationHook hook)
    {
        ArgumentNullException.ThrowIfNull(hook);
        lock (_lock)
        {
            _hooks.Add(hook);
            _hooks.Sort((a, b) => a.Order.CompareTo(b.Order));
        }
        _logger.LogInformation("Directly registered auth hook: {HookName} (Order: {Order})", hook.HookName, hook.Order);
    }

    public int LoadPluginsFromDirectory(string directoryPath)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return 0;
        }

        var directory = TrustedPluginDirectory.Open(
            directoryPath,
            _options.Value.Plugins,
            TrustedPluginDirectory.IsDevelopment(_serviceProvider),
            _logger,
            "auth plugin");
        if (directory is null)
        {
            return 0;
        }

        int loadedCount = 0;

        foreach (var dllFile in directory.AssemblyFiles)
        {
            // SEC M-27 / Hash and load the SAME bytes (zero TOCTOU window)
            var verifiedBytes = directory.ReadVerifiedAssembly(dllFile);

            PluginAssemblyLoadContext? alc = null;
            bool contextOwnedByHost = false;
            try
            {
                alc = new PluginAssemblyLoadContext(dllFile, directory.TrustList);
                Assembly assembly;
                using (var assemblyStream = new MemoryStream(verifiedBytes, writable: false))
                {
                    assembly = alc.LoadFromStream(assemblyStream);
                }

                var candidateTypes = GetLoadableTypes(assembly, dllFile)
                    .Where(t => !t.IsAbstract && !t.IsInterface &&
                                (typeof(IPluginRoleProvider).IsAssignableFrom(t) ||
                                 typeof(IPluginCallerAttributeProvider).IsAssignableFrom(t) ||
                                 typeof(IPluginAuthorizationHook).IsAssignableFrom(t)));

                bool contextUsed = false;
                foreach (var type in candidateTypes)
                {
                    try
                    {
                        object? instance = null;
                        if (_serviceProvider != null)
                        {
                            try
                            {
                                instance = ActivatorUtilities.CreateInstance(_serviceProvider, type);
                            }
                            catch (Exception ex)
                            {
                                _logger.LogDebug(ex, "ActivatorUtilities could not instantiate auth plugin type '{Type}', falling back to default constructor.", type.FullName);
                            }
                        }

                        instance ??= Activator.CreateInstance(type);

                        if (instance is IPluginRoleProvider roleProvider)
                        {
                            RegisterRoleProvider(roleProvider);
                            contextUsed = true;
                            loadedCount++;
                        }

                        if (instance is IPluginCallerAttributeProvider attrProvider)
                        {
                            RegisterCallerAttributeProvider(attrProvider);
                            contextUsed = true;
                            loadedCount++;
                        }

                        if (instance is IPluginAuthorizationHook authHook)
                        {
                            RegisterAuthorizationHook(authHook);
                            contextUsed = true;
                            loadedCount++;
                        }
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Failed to instantiate auth plugin type '{Type}' from '{DllPath}'.", type.FullName, dllFile);
                        throw;
                    }
                }

                if (contextUsed)
                {
                    lock (_lock)
                    {
                        if (Volatile.Read(ref _disposed) == 0)
                        {
                            _contexts.Add(alc);
                            contextOwnedByHost = true;
                        }
                    }
                }
            }
            catch (BadImageFormatException)
            {
                // EXT-18: native libraries and resource assemblies share the plugin directory; they are not auth plugins.
                _logger.LogDebug("Skipping '{DllPath}': not a loadable .NET assembly.", dllFile);
            }
            catch (Exception ex) when (ex is not SecurityException)
            {
                _logger.LogError(ex, "Failed to load auth plugin assembly from '{DllPath}'.", dllFile);
                throw;
            }
            finally
            {
                if (!contextOwnedByHost && alc is not null)
                {
                    try
                    {
                        alc.Unload();
                    }
                    catch
                    {
                    }
                }
            }
        }

        return loadedCount;
    }

    /// <summary>
    /// EXT-18: a dependency that cannot be resolved hides only its own types, not the whole assembly. Outside Development that is fatal for an
    /// assembly that uses the plugin contracts: the hidden type can be an authorization hook, and without it every request would be allowed.
    /// </summary>
    private IEnumerable<Type> GetLoadableTypes(Assembly assembly, string dllFile)
    {
        try
        {
            return assembly.GetTypes();
        }
        catch (ReflectionTypeLoadException ex)
        {
            var contracts = typeof(IPluginAuthorizationHook).Assembly.GetName().Name;
            if (!TrustedPluginDirectory.IsDevelopment(_serviceProvider)
                && Array.Exists(assembly.GetReferencedAssemblies(), r => string.Equals(r.Name, contracts, StringComparison.OrdinalIgnoreCase)))
            {
                throw new SecurityException(
                    $"Security error: not every type of the plugin assembly '{Path.GetFileName(dllFile)}' could be loaded ({ex.LoaderExceptions.FirstOrDefault(static e => e is not null)?.Message}). Add the missing dependency to the plugin directory and to Plugins:TrustedPluginHashes.",
                    ex);
            }

            _logger.LogWarning(ex, "Some types of '{DllPath}' could not be loaded; continuing with the loadable ones.", dllFile);
            return ex.Types.OfType<Type>();
        }
    }

    public async ValueTask<PluginRoleEnrichmentExecutionResult> EnrichRolesAsync(
        PluginSecurityContext context,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        var authOptions = _options.Value.Plugins.Auth;
        if (!authOptions.Enabled || !authOptions.AllowRoleEnrichment)
        {
            return PluginRoleEnrichmentExecutionResult.Success(PluginRoleEnrichmentResult.Empty);
        }

        if (Volatile.Read(ref _disposed) != 0)
        {
            return PluginRoleEnrichmentExecutionResult.Failed("AUTH_PLUGIN_HOST_DISPOSED", "Auth plugin host has been disposed.");
        }

        List<IPluginRoleProvider> providers;
        lock (_lock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return PluginRoleEnrichmentExecutionResult.Failed("AUTH_PLUGIN_HOST_DISPOSED", "Auth plugin host has been disposed.");
            }

            if (_roleProviders.Count == 0)
            {
                return PluginRoleEnrichmentExecutionResult.Success(PluginRoleEnrichmentResult.Empty);
            }
            providers = [.. _roleProviders];
        }

        var timeout = TimeSpan.FromMilliseconds(authOptions.ExecutionTimeoutMilliseconds);
        var allAddedRoles = new List<string>();
        var allAddedSids = new List<Sid>();

        Interlocked.Increment(ref _inFlightInvocations);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return PluginRoleEnrichmentExecutionResult.Failed("AUTH_PLUGIN_HOST_DISPOSED", "Auth plugin host has been disposed.");
            }

            foreach (var provider in providers)
            {
                var execResult = await _invoker.InvokeAsync<(bool Success, PluginRoleEnrichmentResult? Result, string? ErrorCode, string? ErrorMessage)>(
                    provider.Name,
                    "role_enrichment",
                    timeout,
                    async token =>
                    {
                        var res = await provider.EnrichRolesAsync(context, token).ConfigureAwait(false);
                        return (true, res, null, null);
                    },
                    (code, msg) => (false, null, code, msg),
                    ct).ConfigureAwait(false);

                if (!execResult.Success)
                {
                    // Multi-provider fail-closed
                    return PluginRoleEnrichmentExecutionResult.Failed(execResult.ErrorCode ?? "AUTH_PLUGIN_FAILED", execResult.ErrorMessage);
                }

                var sanitized = _guard.Sanitize(provider.Name, execResult.Result ?? PluginRoleEnrichmentResult.Empty, context);
                allAddedRoles.AddRange(sanitized.AddedRoles);
                allAddedSids.AddRange(sanitized.AddedGroupSids);
            }

            var combined = new PluginRoleEnrichmentResult(allAddedRoles, allAddedSids);
            var finalSanitized = _guard.Sanitize("CombinedRoleEnrichment", combined, context);
            return PluginRoleEnrichmentExecutionResult.Success(finalSanitized);
        }
        finally
        {
            Interlocked.Decrement(ref _inFlightInvocations);
        }
    }

    public bool TryGetCallerAttributeProvider(string kind, out IPluginCallerAttributeProvider? provider)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            provider = null;
            return false;
        }

        var authOptions = _options.Value.Plugins.Auth;
        if (!authOptions.Enabled)
        {
            provider = null;
            return false;
        }

        return _attributeProviders.TryGetValue(kind, out provider);
    }

    public async ValueTask<PluginAuthorizationResult> EvaluateAuthorizationHooksAsync(
        PluginAuthorizationContext context,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        var authOptions = _options.Value.Plugins.Auth;
        if (!authOptions.Enabled || !authOptions.AllowAuthorizationHooks)
        {
            return PluginAuthorizationResult.Allow();
        }

        if (Volatile.Read(ref _disposed) != 0)
        {
            return PluginAuthorizationResult.Deny("AUTH_PLUGIN_HOST_DISPOSED", "Auth plugin host has been disposed.", nameof(AuthPluginHost));
        }

        List<IPluginAuthorizationHook> hooks;
        lock (_lock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return PluginAuthorizationResult.Deny("AUTH_PLUGIN_HOST_DISPOSED", "Auth plugin host has been disposed.", nameof(AuthPluginHost));
            }

            if (_hooks.Count == 0)
            {
                return PluginAuthorizationResult.Allow();
            }
            hooks = [.. _hooks];
        }

        var timeout = TimeSpan.FromMilliseconds(authOptions.ExecutionTimeoutMilliseconds);
        var deniedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? combinedRowFilterSql = null;

        Interlocked.Increment(ref _inFlightInvocations);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return PluginAuthorizationResult.Deny("AUTH_PLUGIN_HOST_DISPOSED", "Auth plugin host has been disposed.", nameof(AuthPluginHost));
            }

            foreach (var hook in hooks.OrderBy(h => h.Order))
            {
                var hookResult = await _invoker.InvokeAsync<PluginAuthorizationResult>(
                    hook.HookName,
                    "authorization_hook",
                    timeout,
                    async token => await hook.EvaluateAccessAsync(context, token).ConfigureAwait(false),
                    (code, msg) => PluginAuthorizationResult.Deny(code, msg, hook.HookName),
                    ct).ConfigureAwait(false);

                if (hookResult.Outcome == PluginAuthorizationOutcome.Deny)
                {
                    // Short circuit on first Deny
                    RecordHookDecisionAudit(context, hook.HookName, "DENY", hookResult.ReasonCode, hookResult.ClientMessage);
                    return hookResult;
                }

                if (hookResult.Outcome == PluginAuthorizationOutcome.Restrict)
                {
                    RecordHookDecisionAudit(context, hook.HookName, "RESTRICT", hookResult.ReasonCode, hookResult.ClientMessage);
                    if (hookResult.DeniedColumns != null)
                    {
                        foreach (var col in hookResult.DeniedColumns)
                        {
                            deniedCols.Add(col);
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(hookResult.AdditionalRowFilterSql))
                    {
                        combinedRowFilterSql = string.IsNullOrWhiteSpace(combinedRowFilterSql)
                            ? hookResult.AdditionalRowFilterSql
                            : $"({combinedRowFilterSql}) AND ({hookResult.AdditionalRowFilterSql})";
                    }
                }
            }

            if (deniedCols.Count > 0 || !string.IsNullOrWhiteSpace(combinedRowFilterSql))
            {
                return PluginAuthorizationResult.Restrict(deniedCols, combinedRowFilterSql);
            }

            return PluginAuthorizationResult.Allow();
        }
        finally
        {
            Interlocked.Decrement(ref _inFlightInvocations);
        }
    }

    private void RecordHookDecisionAudit(PluginAuthorizationContext context, string hookName, string decision, string? reasonCode, string? clientMessage)
    {
        try
        {
            var entry = new AuditLogEntry
            {
                EventType = AuthPluginAuditEventTypes.AuthPluginDecision,
                ActorSid = context.UserSid,
                TargetTable = context.TableIdentifier.ToString(),
                Decision = decision,
                DetailsJson = JsonSerializer.Serialize(new
                {
                    hook = hookName,
                    outcome = decision,
                    reasonCode = reasonCode,
                    message = clientMessage
                })
            };
            _ = _auditWriter.RecordBestEffortAsync(entry);
        }
        catch
        {
        }
    }

    /// <summary>
    /// EXT-18: same manifest formats as the data-source plugin host (including <c>{"plugins":[{file,sha256}]}</c>); a manifest that
    /// cannot be parsed is fatal (fail closed) instead of silently skipping the integrity check.
    /// </summary>

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        var drainForever = DrainTimeout == Timeout.InfiniteTimeSpan;
        var deadline = Environment.TickCount64 + (long)DrainTimeout.TotalMilliseconds;
        while (Volatile.Read(ref _inFlightInvocations) > 0 && (drainForever || Environment.TickCount64 < deadline))
        {
            Thread.Sleep(20);
        }

        lock (_lock)
        {
            foreach (var alc in _contexts)
            {
                try
                {
                    alc.Unload();
                }
                catch
                {
                }
            }
            _contexts.Clear();
            _roleProviders.Clear();
            _attributeProviders.Clear();
            _hooks.Clear();
        }

        if (_ownsInvoker)
        {
            _invoker.Dispose();
        }
    }
}

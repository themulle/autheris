using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Security;
using Autheris.Application.Plugins;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Autheris.Infrastructure.Plugins;

/// <summary>
/// #1935: creates plugin types (data source plugins, event listeners, action handlers). By default a plugin is created through
/// <see cref="PluginServiceProvider"/>, which offers only the plugin's own configuration section
/// (<c>Gateway:Plugins:Settings:&lt;Name&gt;</c>, a detached copy), logging, the SSRF-protected <see cref="IHttpClientFactory"/>,
/// <see cref="TimeProvider"/> and itself: no host configuration, no secret provider, no other host service. The section is keyed by the
/// plugin's <see cref="IHttpDataSourcePlugin.Name"/>, an action handler's <see cref="IPluginActionHandler.ActionName"/> or, for a pure event
/// listener, the type name; since the name is known only after construction, a type whose section exists is created once to read its name
/// and once more with the section. <c>Gateway:Plugins:AllowHostServices</c> (deprecated) restores creation through the host provider.
/// A type whose constructor cannot be satisfied falls back to its parameterless constructor, as before.
/// </summary>
internal sealed class PluginActivator
{
    /// <summary>Root of the per-plugin configuration sections (read raw, no options property).</summary>
    public const string SettingsSection = "Gateway:Plugins:Settings";

    private readonly IServiceProvider _hostServices;
    private readonly IConfiguration? _hostConfiguration;
    private readonly bool _allowHostServices;
    private readonly ILogger _logger;

    public PluginActivator(IServiceProvider hostServices, bool allowHostServices, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(hostServices);
        _hostServices = hostServices;
        _hostConfiguration = hostServices.GetService(typeof(IConfiguration)) as IConfiguration;
        _allowHostServices = allowHostServices;
        _logger = logger ?? NullLogger.Instance;
    }

    /// <summary>Whether plugins are created through the host provider (deprecated compatibility switch).</summary>
    public bool AllowHostServices => _allowHostServices;

    /// <summary>Creates <paramref name="type"/>; null when no constructor can be used.</summary>
    public object? Create(Type type)
    {
        ArgumentNullException.ThrowIfNull(type);
        if (_allowHostServices)
        {
            return CreateWith(_hostServices, type);
        }

        var probe = CreateWith(new PluginServiceProvider(EmptyConfiguration(), _hostServices), type);
        if (probe is null)
        {
            return null;
        }

        var name = ConfigurationName(probe);
        var section = SectionFor(name);
        if (section is null)
        {
            return probe;
        }

        (probe as IDisposable)?.Dispose();
        var instance = CreateWith(new PluginServiceProvider(section, _hostServices), type);
        if (instance is not null && !string.Equals(ConfigurationName(instance), name, StringComparison.Ordinal))
        {
            (instance as IDisposable)?.Dispose();
            throw new InvalidOperationException($"Plugin type '{type.FullName}' changed its name between two constructions.");
        }

        return instance;
    }

    /// <summary>The configuration section name of a created plugin: data source plugin name, action name, else the type name.</summary>
    internal static string? ConfigurationName(object instance) => instance switch
    {
        IHttpDataSourcePlugin plugin => plugin.Name,
        IPluginActionHandler handler => handler.ActionName,
        _ => instance.GetType().Name
    };

    /// <summary>A detached copy of <c>Gateway:Plugins:Settings:&lt;name&gt;</c>; null when the name is malformed or the section is absent.</summary>
    internal IConfiguration? SectionFor(string? name)
    {
        if (_hostConfiguration is null || !PluginTableDefinition.IsValidPluginName(name))
        {
            return null;
        }

        var section = _hostConfiguration.GetSection(SettingsSection + ":" + name);
        if (!section.Exists())
        {
            return null;
        }

        // a copy, so the plugin holds no reference into the host configuration root.
        var values = section.AsEnumerable(makePathsRelative: true)
            .Where(static pair => pair.Value is not null && !string.IsNullOrEmpty(pair.Key))
            .ToList();
        return new ConfigurationBuilder().AddInMemoryCollection(values).Build();
    }

    private static IConfiguration EmptyConfiguration() => new ConfigurationBuilder().Build();

    private object? CreateWith(IServiceProvider provider, Type type)
    {
        try
        {
            return ActivatorUtilities.CreateInstance(provider, type);
        }
        catch (Exception ex)
        {
            if (ex is SecurityException || ex.InnerException is SecurityException)
            {
                throw ex as SecurityException ?? ex.InnerException!;
            }

            if (provider is PluginServiceProvider)
            {
                _logger.LogWarning(
                    "Plugin type '{Type}' could not be created with the plugin services (its configuration section, logging, IHttpClientFactory, TimeProvider): {Reason}. Falling back to its parameterless constructor; Gateway:Plugins:AllowHostServices restores the host services (deprecated).",
                    type.FullName,
                    ex.GetType().Name);
            }
            else
            {
                _logger.LogDebug(ex, "ActivatorUtilities could not instantiate plugin type '{Type}', falling back to default constructor.", type.FullName);
            }
        }

        return type.GetConstructor(Type.EmptyTypes) is null ? null : Activator.CreateInstance(type);
    }
}

/// <summary>
/// #1935: the services a plugin may receive by default. Everything not listed resolves to null, so a constructor that asks for the host
/// configuration, the secret provider, options or any other host service cannot be satisfied.
/// </summary>
internal sealed class PluginServiceProvider : IServiceProvider, IServiceProviderIsService
{
    private readonly IConfiguration _configuration;
    private readonly ILoggerFactory _loggerFactory;
    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly TimeProvider _timeProvider;

    public PluginServiceProvider(IConfiguration configuration, IServiceProvider hostServices)
    {
        ArgumentNullException.ThrowIfNull(hostServices);
        _configuration = configuration;
        _loggerFactory = hostServices.GetService(typeof(ILoggerFactory)) as ILoggerFactory ?? NullLoggerFactory.Instance;
        _httpClientFactory = hostServices.GetService(typeof(IHttpClientFactory)) is IHttpClientFactory factory
            ? new SsrfProtectedHttpClientFactory(factory)
            : null;
        _timeProvider = hostServices.GetService(typeof(TimeProvider)) as TimeProvider ?? TimeProvider.System;
    }

    public object? GetService(Type serviceType)
    {
        ArgumentNullException.ThrowIfNull(serviceType);
        if (serviceType == typeof(IConfiguration))
        {
            return _configuration;
        }

        if (serviceType == typeof(ILoggerFactory))
        {
            return _loggerFactory;
        }

        if (serviceType.IsGenericType && serviceType.GetGenericTypeDefinition() == typeof(ILogger<>))
        {
            return Activator.CreateInstance(typeof(Logger<>).MakeGenericType(serviceType.GetGenericArguments()), _loggerFactory);
        }

        if (serviceType == typeof(IHttpClientFactory))
        {
            return _httpClientFactory;
        }

        if (serviceType == typeof(TimeProvider))
        {
            return _timeProvider;
        }

        if (serviceType == typeof(IServiceProvider) || serviceType == typeof(IServiceProviderIsService))
        {
            return this;
        }

        return null;
    }

    public bool IsService(Type serviceType) =>
        serviceType is not null &&
        (serviceType == typeof(IConfiguration) || serviceType == typeof(ILoggerFactory) || serviceType == typeof(TimeProvider) ||
         serviceType == typeof(IServiceProvider) || (serviceType == typeof(IHttpClientFactory) && _httpClientFactory is not null) ||
         (serviceType.IsGenericType && serviceType.GetGenericTypeDefinition() == typeof(ILogger<>)));
}

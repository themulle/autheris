using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

namespace Autheris.Application.Plugins;

public interface IHttpDataSourcePlugin
{
    /// <summary>Unique plugin identifier (referenced by Table.PluginName or Table.SourceName).</summary>
    string Name { get; }

    /// <summary>
    /// Executes the call and returns the raw rows as dictionaries.
    /// Column masking, row-level post-filtering and audit logging are enforced centrally by the gateway afterwards.
    /// </summary>
    Task<IReadOnlyList<IReadOnlyDictionary<string, object?>>> ExecuteAsync(
        PluginExecutionContext context,
        CancellationToken ct = default);
}

public sealed record PluginExecutionContext(
    string OperationName,
    TableMetadata Metadata,
    ClaimsPrincipal Principal,
    IReadOnlyDictionary<string, object?> Arguments,
    IHttpClientFactory HttpClientFactory,
    IReadOnlyDictionary<string, string[]>? RequestHeaders = null
)
{
    /// <summary>
    /// #1935: the non-secret settings declared for this table (source <c>settings</c> merged with the table's overrides), read-only and
    /// case-insensitive; empty when none are declared.
    /// </summary>
    public IReadOnlyDictionary<string, string> Settings { get; init; } = PluginTableConfiguration.EmptyMap;

    /// <summary>
    /// #1935: the secrets declared for this table. Only the declared names resolve; an undeclared or unavailable secret throws
    /// <see cref="PluginSecretUnavailableException"/>. Never log, return or forward secret values anywhere but to the upstream.
    /// </summary>
    public IPluginSecrets Secrets { get; init; } = PluginSecrets.None;
}

/// <summary>
/// #1935: the secrets of one plugin table call. Resolves only the secret names declared for the table (source and table level), each from
/// the operator-provisioned plugin namespace of its source; nothing else of the host's secret store is reachable.
/// </summary>
public interface IPluginSecrets
{
    /// <summary>The declared secret names.</summary>
    IReadOnlyCollection<string> Names { get; }

    /// <summary>Whether <paramref name="name"/> is declared for this table (case-insensitive); says nothing about availability.</summary>
    bool Contains(string name);

    /// <summary>The secret's bytes; throws <see cref="PluginSecretUnavailableException"/> when it is not declared or cannot be resolved.</summary>
    byte[] GetBytes(string name);

    /// <summary>The secret as UTF-8 text without a trailing line break; throws <see cref="PluginSecretUnavailableException"/> like <see cref="GetBytes"/>.</summary>
    string Get(string name);

    /// <summary>Like <see cref="Get"/>, but answers false instead of throwing.</summary>
    bool TryGet(string name, [NotNullWhen(true)] out string? value);
}

/// <summary>#1935: a declared plugin secret could not be resolved, or the name is not declared. The message names the secret name only.</summary>
public sealed class PluginSecretUnavailableException : Exception
{
    public PluginSecretUnavailableException()
        : base("The plugin secret is not available.")
    {
    }

    public PluginSecretUnavailableException(string message)
        : base(message)
    {
    }

    public PluginSecretUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>#1935: helpers for <see cref="IPluginSecrets"/>.</summary>
public static class PluginSecrets
{
    /// <summary>No declared secrets: every lookup fails closed.</summary>
    public static IPluginSecrets None { get; } = new NoSecrets();

    /// <summary>The text form of a secret: UTF-8 without a trailing line break (secret files usually end with one).</summary>
    public static string DecodeText(byte[] bytes)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        return System.Text.Encoding.UTF8.GetString(bytes).TrimEnd('\r', '\n');
    }

    /// <summary>A secret name for an error message: the name when it is well formed, otherwise a placeholder.</summary>
    public static string DescribeName(string? name) => PluginTableConfiguration.IsValidKey(name) ? name! : "<invalid name>";

    private sealed class NoSecrets : IPluginSecrets
    {
        public IReadOnlyCollection<string> Names => [];

        public bool Contains(string name) => false;

        public byte[] GetBytes(string name) =>
            throw new PluginSecretUnavailableException($"Secret '{DescribeName(name)}' is not declared for this plugin table.");

        public string Get(string name) => DecodeText(GetBytes(name));

        public bool TryGet(string name, [NotNullWhen(true)] out string? value)
        {
            value = null;
            return false;
        }

        public override string ToString() => "PluginSecrets { Count = 0 }";
    }
}

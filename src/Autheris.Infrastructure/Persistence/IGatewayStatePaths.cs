using Autheris.Domain.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Autheris.Infrastructure.Persistence;

/// <summary>Resolves the local gateway state directory from <see cref="StateOptions"/>.</summary>
/// <remarks>
/// The governance store is a server database (PostgreSQL or SQL Server) with an explicit connection string; this type never derives
/// a governance connection string from the state directory.
/// </remarks>
public interface IGatewayStatePaths
{
    /// <summary>Full path of the state directory.</summary>
    string StateDirectory { get; }
}

/// <inheritdoc />
public sealed class GatewayStatePaths(IOptions<StateOptions> options, IHostEnvironment environment) : IGatewayStatePaths
{
    // A relative directory is resolved against the application content root, not the (arbitrary) working directory.
    public string StateDirectory { get; } = Path.IsPathRooted(environment.ContentRootPath)
        ? Path.GetFullPath(options.Value.StateDirectory, environment.ContentRootPath)
        : Path.GetFullPath(options.Value.StateDirectory);

    /// <summary>The configured directory when set, otherwise <paramref name="fallback"/> (used by the Development presets).</summary>
    public static string ResolveDirectory(string? configured, string fallback) =>
        string.IsNullOrWhiteSpace(configured) ? fallback : configured;
}

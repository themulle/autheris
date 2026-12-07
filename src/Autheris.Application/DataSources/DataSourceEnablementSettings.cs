namespace Autheris.Application.DataSources;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Options;
using Microsoft.Extensions.Configuration;

/// <summary>
/// The only configuration inputs the live enablement decision needs: the default data source name and the allowlist. It is bound on its
/// own (with its own change token) so that a reload of these two keys reaches the enablement snapshot without re-running the
/// validators of the whole gateway options. It is not a user-facing options section; the keys stay under <c>Gateway:DataSources:Allowlist</c>
/// and <c>Gateway:WebSql:DefaultDataSourceName</c>. The first snapshot is the ceiling: a reload applies removals live, while an added
/// source or a changed default name needs a restart (the SQL pre-checks read the startup options, so applying them live would enable a
/// source on some channels only).
/// </summary>
public sealed class DataSourceEnablementSettings
{
    /// <summary>Configuration path of the allowlist.</summary>
    public const string AllowlistPath = GatewaySections.Root + ":DataSources:Allowlist";

    /// <summary>Configuration path of the default data source name.</summary>
    public const string DefaultNamePath = GatewaySections.Root + ":WebSql:DefaultDataSourceName";

    /// <summary>The default data source name; always enabled.</summary>
    public string DefaultDataSourceName { get; set; } = new WebSqlOptions().DefaultDataSourceName;

    /// <summary>The allowlist entries exactly as configured (validated by <see cref="DataSourceEnablement.TryValidate"/>).</summary>
    public List<string> Allowlist { get; set; } = [];

    /// <summary>Reads the two inputs from <paramref name="configuration"/>.</summary>
    public static void Bind(IConfiguration configuration, DataSourceEnablementSettings target)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(target);

        var name = configuration[DefaultNamePath];
        if (name is not null)
        {
            target.DefaultDataSourceName = name;
        }

        target.Allowlist = [.. configuration.GetSection(AllowlistPath).GetChildren().Select(c => c.Value ?? string.Empty)];
    }

    /// <summary>Copies the inputs from already bound gateway options.</summary>
    public static DataSourceEnablementSettings From(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return new DataSourceEnablementSettings
        {
            DefaultDataSourceName = options.WebSql?.DefaultDataSourceName ?? string.Empty,
            Allowlist = [.. options.DataSources?.Allowlist ?? []],
        };
    }
}

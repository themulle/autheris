namespace Autheris.Api.Extensions.DependencyInjection.StartupChecks;

using System;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using Autheris.Application.DataSources;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Options;
using Microsoft.Extensions.Logging;

/// <summary>Startup checks that relate mappings, procedures and tenant lists to the channel-neutral data source allowlist.</summary>
internal static class DataSourceEnablementStartupChecks
{
    /// <summary>Runs every check of this class.</summary>
    internal static void Validate(GatewayOptions options, ILogger? logger)
    {
        ValidateReservedDataSourceNames(options);
        ValidateMappingKeysEnabled(options);
        ValidateProcedureSourcesEnabled(options, logger);
        WarnTenantEntriesNotEnabled(options, logger);
    }

    /// <summary>
    /// The source name of the virtual system tables (<c>governance.system.*</c>) is reserved: a connection or a WebSQL mapping of that name
    /// would route those catalog names to a real database. Fails the start (fail closed); the message names no configured value but the reserved one.
    /// </summary>
    internal static void ValidateReservedDataSourceNames(GatewayOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        const string reserved = Autheris.Application.DataSources.VirtualSystemTables.Domain;
        var connectionNamed = options.DataSources?.Connections?.Keys.Any(key => string.Equals(key?.Trim(), reserved, StringComparison.OrdinalIgnoreCase)) == true;
        if (connectionNamed || SqlDataSourceResolver.ResolveConnectionKey(options, reserved) is not null || SqlDataSourceResolver.TryGetMapping(options.WebSql, reserved, out _))
        {
            throw new ValidationException(
                $"The data source name '{reserved}' is reserved for the gateway's virtual system tables ({reserved}.system.*); rename the Gateway:DataSources:Connections or Gateway:WebSql:DataSourceMappings entry.");
        }
    }

    /// <summary>A mapping only says which connection a logical source uses; an unreachable mapping fails the start.</summary>
    internal static void ValidateMappingKeysEnabled(GatewayOptions options)
    {
        foreach (var key in options.WebSql.DataSourceMappings.Keys.Order(StringComparer.Ordinal))
        {
            if (!DataSourceEnablement.IsEnabled(options, key))
            {
                throw new ValidationException(
                    $"Gateway:WebSql:DataSourceMappings:{key} maps a data source that is not enabled; add '{key}' to Gateway:DataSources:Allowlist.");
            }
        }
    }

    /// <summary>A tenant list can only narrow the global enablement; an entry that is not enabled can never grant access.</summary>
    internal static void WarnTenantEntriesNotEnabled(GatewayOptions options, ILogger? logger)
    {
        foreach (var entry in options.WebSql.TenantDataSourceAllowlist.Values
                     .SelectMany(list => list ?? [])
                     .Where(name => !string.IsNullOrWhiteSpace(name) && name != "*")
                     .Distinct(StringComparer.OrdinalIgnoreCase)
                     .Order(StringComparer.Ordinal))
        {
            if (!DataSourceEnablement.IsEnabled(options, entry))
            {
                logger?.LogWarning(
                    "Gateway:WebSql:TenantDataSourceAllowlist names data source '{DataSource}', which is not enabled in Gateway:DataSources:Allowlist; the entry has no effect.",
                    entry);
            }
        }
    }

    internal static void ValidateProcedureSourcesEnabled(GatewayOptions options, ILogger? logger)
    {
        var procedures = options.SqlEndpoints.Procedures;
        if (!procedures.Enabled)
        {
            return;
        }

        if (!DataSourceEnablement.IsEnabled(options, procedures.ConnectionName))
        {
            throw new ValidationException(
                $"Gateway:SqlEndpoints:Procedures:ConnectionName '{procedures.ConnectionName}' is not an enabled data source; add it to Gateway:DataSources:Allowlist.");
        }

        foreach (var name in procedures.AllowedDataSources.Order(StringComparer.Ordinal))
        {
            if (!DataSourceEnablement.IsEnabled(options, name))
            {
                throw new ValidationException(
                    $"Gateway:SqlEndpoints:Procedures:AllowedDataSources entry '{name}' is not an enabled data source; add it to Gateway:DataSources:Allowlist.");
            }
        }

        if (!string.Equals(procedures.ConnectionName, options.WebSql.DefaultDataSourceName, StringComparison.OrdinalIgnoreCase))
        {
            logger?.LogWarning(
                "Gateway:SqlEndpoints:Procedures:ConnectionName '{DataSource}' is an enabled data source, so every channel can name it. Its database principal must hold EXECUTE-only grants (no table reads).",
                procedures.ConnectionName);
        }
    }
}

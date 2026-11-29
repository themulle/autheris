namespace Autheris.Application.Governance.Provisioning;

using System;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Options;

/// <summary>
/// The configuration a data source needs before foreign privileges may be reverted (<see cref="DatabricksDriftMode.Revert"/>): every
/// principal that may legitimately hold a privilege on its managed tables must be known. No other provisioning-managed data source may
/// allow one of its schemas, and no Databricks data source may query with a personal access token or on behalf of users. Checked at
/// startup and again before every table is reverted, so a configuration that changed at runtime never removes anything.
/// </summary>
public static class UcRevertPreconditions
{
    /// <summary>Why <paramref name="dataSource"/> may not revert under <paramref name="options"/>, or null when it may.</summary>
    public static string? Violation(GatewayOptions options, string dataSource)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.DataSources.Connections.TryGetValue(dataSource, out var own) || own?.Databricks?.Provisioning is not { } provisioning)
        {
            return "the data source has no provisioning section.";
        }

        var schemas = UcSecurableNames.AllowedSchemaSet(provisioning.AllowedSchemas);
        foreach (var (otherName, other) in options.DataSources.Connections)
        {
            if (other?.Databricks is not { } db || !DataSourceProvider.Is(other.Provider, DatabaseDialect.Databricks))
            {
                continue;
            }

            if (UsesPersonalAccessToken(db.Auth))
            {
                return "Provisioning.DriftMode Revert is not accepted while a Databricks data source runs queries with a personal access token; that principal cannot be told apart from a foreign one.";
            }

            if (UsesOnBehalfOf(db.Auth))
            {
                return "Provisioning.DriftMode Revert is not accepted while a Databricks data source runs queries on behalf of users; their direct privileges may be justified by consents this data source cannot see.";
            }

            if (!string.Equals(otherName, dataSource, StringComparison.OrdinalIgnoreCase) &&
                db.Provisioning is { } otherProvisioning &&
                UcSecurableNames.AllowedSchemaSet(otherProvisioning.AllowedSchemas).Overlaps(schemas))
            {
                return "Provisioning.DriftMode Revert needs allowed schemas that no other provisioning-managed data source allows.";
            }
        }

        return null;
    }

    private static bool UsesOnBehalfOf(DatabricksAuthOptions? auth) =>
        auth is not null && (auth.Mode == DatabricksAuthMode.OAuthObo || auth.Obo is not null);

    private static bool UsesPersonalAccessToken(DatabricksAuthOptions? auth) =>
        auth is not null &&
        (auth.Mode == DatabricksAuthMode.Pat ||
         !string.IsNullOrWhiteSpace(auth.PatRef) ||
         auth.Tenants.Values.Any(t => !string.IsNullOrWhiteSpace(t?.PatRef)));
}

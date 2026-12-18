namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Plugins;
using Autheris.Domain.Model;

/// <summary>
/// #1930: HTTP plugin tables declared with <c>kind: plugin</c>. They are Git-managed exactly like declarative HTTP tables (create, update,
/// unchanged, deactivate, retire, drift, governance ratchet, plan hash); the plugin must be loaded on plan and apply.
/// </summary>
internal static class HttpApiSyncPluginTables
{
    public const string DataSourceTypeDiffersDriftReason = "DATA_SOURCE_TYPE_DIFFERS";

    /// <summary>The data source types Git HTTP/REST API sync owns: declarative HTTP tables and HTTP plugin tables.</summary>
    internal static bool IsSyncedTableType(DataSourceType type) =>
        type is DataSourceType.HttpDeclarative or DataSourceType.HttpPlugin;

    internal static List<TableMetadata> Extract(
        ParsedHttpApiEntry entry,
        string domain,
        string schema,
        string commit,
        string? normalizedRepository,
        IPluginManager? pluginManager)
    {
        bool IsPluginLoaded(string name) => pluginManager?.GetPlugin(name) is not null;

        var results = new List<TableMetadata>(entry.PluginTables!.Count);
        foreach (var declared in entry.PluginTables)
        {
            if (!TableIdentifier.TryCreate(domain, schema, declared.Name, out var tableId))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.TableNameInvalid, entry.MetadataFileIndex, $"Plugin table '{declared.Name}' has an invalid name.");
            }

            var plugin = declared.Spec.PluginName.Trim();
            if (!PluginTableDefinition.IsValidPluginName(plugin) || !IsPluginLoaded(plugin))
            {
                throw new HttpApiSyncRejectedException(
                    HttpApiSyncReasons.PluginNotLoaded,
                    entry.MetadataFileIndex,
                    $"tables.{declared.Name}: plugin '{HttpApiSyncFileParser.SanitizeSchemaKeyForDetail(plugin)}' is not loaded.");
            }

            // #1935: settings and secret references get their specific reasons before the shared definition rules run.
            var secretPrefix = PluginTableConfiguration.SecretPrefix(domain, entry.SourceName);
            if (!PluginTableConfiguration.TryNormalizeSettings(declared.Spec.Settings, out _, out var configError) ||
                !PluginTableConfiguration.TryNormalizeSecrets(declared.Spec.Secrets, secretPrefix, out _, out configError))
            {
                var reason = configError!.Kind switch
                {
                    PluginTableConfigurationErrorKind.PlaintextSecret => HttpApiSyncReasons.PlaintextSecretForbidden,
                    PluginTableConfigurationErrorKind.SecretRefInvalid => HttpApiSyncReasons.SecretRefInvalid,
                    _ => HttpApiSyncReasons.FieldInvalid
                };
                throw new HttpApiSyncRejectedException(reason, entry.MetadataFileIndex, $"tables.{declared.Name}: {configError.Message}");
            }

            if (!PluginTableDefinition.TryBuild(declared.Spec, IsPluginLoaded, secretPrefix, out var definition, out var error))
            {
                throw new HttpApiSyncRejectedException(HttpApiSyncReasons.FieldInvalid, entry.MetadataFileIndex, $"tables.{declared.Name}: {error}");
            }

            var sourceMeta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [HttpApiSyncService.ManagedByMetaKey] = HttpApiSyncService.ManagedByMetaValue,
                [HttpApiSyncService.ApiSourceMetaKey] = entry.SourceName,
                [HttpApiSyncService.GitCommitMetaKey] = commit
            };
            if (normalizedRepository is not null)
            {
                sourceMeta[HttpApiSyncService.GitRepositoryMetaKey] = normalizedRepository;
            }

            results.Add(HttpApiSyncGovernanceDeclarations.ApplyToMetadata(new TableMetadata
            {
                Identifier = tableId,
                Table = new Table
                {
                    SourceName = domain,
                    SchemaName = schema,
                    TableName = declared.Name,
                    DisplayName = declared.Name,
                    Description = declared.Description,
                    DocumentationSource = HttpApiSyncService.ManagedDocumentationSource,
                    DataSourceType = DataSourceType.HttpPlugin,
                    PluginName = definition!.CallContract.Name,
                    IsActive = true,
                    Tags = entry.Tags,
                    SourceMeta = sourceMeta,
                    HttpEndpoint = definition.CallContract
                },
                Columns = definition.Columns,
                ColumnClassifications = ClassificationMetadata.AssignPii(definition.SensitiveColumns, ClassificationSource.Ingestion),
                PrimaryKeyColumns = definition.PrimaryKey,
                ReplaceKeyDefinition = definition.PrimaryKey.Count > 0
            }, declared.Governance, entry.MetadataFileIndex));
        }

        return results;
    }

    /// <summary>The Git-owned plugin routing of a merged plugin table: plugin name and, when declared, the primary key.</summary>
    internal static TableMetadata ApplyGitOwnedRouting(TableMetadata merged, TableMetadata incoming)
    {
        if (incoming.Table.DataSourceType != DataSourceType.HttpPlugin)
        {
            return merged;
        }

        return merged with
        {
            Table = merged.Table with { PluginName = incoming.Table.PluginName },
            PrimaryKeyColumns = incoming.ReplaceKeyDefinition ? incoming.PrimaryKeyColumns : merged.PrimaryKeyColumns,
            PrimaryKeyDirections = incoming.ReplaceKeyDefinition ? incoming.PrimaryKeyDirections : merged.PrimaryKeyDirections,
            ReplaceKeyDefinition = incoming.ReplaceKeyDefinition
        };
    }

    /// <summary>Plugin routing equality for the Unchanged decision (plugin name and the declared primary key).</summary>
    internal static bool RoutingEqual(TableMetadata existing, TableMetadata candidate) =>
        string.Equals(existing.Table.PluginName, candidate.Table.PluginName, StringComparison.Ordinal) &&
        existing.Table.HttpEndpoint?.MaxConcurrentRequests == candidate.Table.HttpEndpoint?.MaxConcurrentRequests &&
        existing.Table.HttpEndpoint?.Timeout == candidate.Table.HttpEndpoint?.Timeout &&
        PluginTableConfiguration.MapsEqual(existing.Table.HttpEndpoint?.PluginSettings, candidate.Table.HttpEndpoint?.PluginSettings) &&
        PluginTableConfiguration.MapsEqual(existing.Table.HttpEndpoint?.PluginSecretRefs, candidate.Table.HttpEndpoint?.PluginSecretRefs) &&
        (!candidate.ReplaceKeyDefinition || existing.PrimaryKeyColumns.SequenceEqual(candidate.PrimaryKeyColumns, StringComparer.OrdinalIgnoreCase)) &&
        SensitiveColumnsEqual(existing, candidate);

    private static bool SensitiveColumnsEqual(TableMetadata existing, TableMetadata candidate)
    {
        if (candidate.Table.DataSourceType != DataSourceType.HttpPlugin)
        {
            return true;
        }

        // the ratchet only adds classifications, so a column flagged in Git that is not yet classified is a change.
        foreach (var column in candidate.ColumnClassifications.Keys)
        {
            if (!existing.ColumnClassifications.ContainsKey(column))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>The plugin part of the plan hash; written only for plugin payloads, so HTTP plan hashes do not change.</summary>
    internal static void WritePlanHash(Utf8JsonWriter w, TableMetadata payload)
    {
        if (payload.Table.DataSourceType != DataSourceType.HttpPlugin)
        {
            return;
        }

        var contract = payload.Table.HttpEndpoint;
        w.WriteString("dataSourceType", payload.Table.DataSourceType.ToString());
        w.WriteString("plugin", payload.Table.PluginName ?? string.Empty);
        w.WriteString("pluginContract", JsonSerializer.Serialize(new
        {
            contract?.ExpectedRows,
            contract?.MaxConcurrentRequests,
            TimeoutSeconds = contract?.Timeout.TotalSeconds,
            contract?.Parameters
        }));
        // #1935: written only when declared, so plan hashes of plugin tables without settings or secrets do not change. Secret
        // references are names of operator-mounted files, never values.
        if (contract?.PluginSettings is { Count: > 0 } settings)
        {
            w.WriteString("pluginSettings", PluginTableConfiguration.Canonical(settings));
        }

        if (contract?.PluginSecretRefs is { Count: > 0 } secrets)
        {
            w.WriteString("pluginSecretRefs", PluginTableConfiguration.Canonical(secrets));
        }

        w.WriteString("primaryKey", payload.ReplaceKeyDefinition ? string.Join(",", payload.PrimaryKeyColumns) : string.Empty);
        w.WriteString(
            "sensitiveColumns",
            string.Join(",", payload.ColumnClassifications.Keys.OrderBy(static k => k, StringComparer.OrdinalIgnoreCase)));
    }

    /// <summary>The plugin part of the existing-state digest (empty for every other table).</summary>
    internal static string StateDigestPart(TableMetadata existing) =>
        existing.Table.DataSourceType == DataSourceType.HttpPlugin
            ? $"|plugin:{existing.Table.PluginName}|{existing.Table.HttpEndpoint?.ExpectedRows}|{existing.Table.HttpEndpoint?.Parameters.Count}{ConfigurationDigestPart(existing.Table.HttpEndpoint)}"
            : string.Empty;

    private static string ConfigurationDigestPart(HttpEndpointDescriptor? contract) =>
        contract is { PluginSettings.Count: > 0 } or { PluginSecretRefs.Count: > 0 }
            ? $"|settings:{PluginTableConfiguration.Canonical(contract.PluginSettings)}|secrets:{PluginTableConfiguration.Canonical(contract.PluginSecretRefs)}"
            : string.Empty;
}

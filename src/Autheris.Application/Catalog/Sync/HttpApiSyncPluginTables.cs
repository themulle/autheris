namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.Plugins;
using Autheris.Domain.Model;

/// <summary>
/// #1930: HTTP plugin tables declared with <c>kind: plugin</c>. They are Git-managed exactly like declarative HTTP tables (create, update,
/// unchanged, deactivate, retire, drift, governance ratchet, plan hash); the plugin must be loaded on plan and apply (SEC-1930-1).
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

            if (!PluginTableDefinition.TryBuild(declared.Spec, IsPluginLoaded, out var definition, out var error))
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

            results.Add(new TableMetadata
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
            });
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
        w.WriteString("primaryKey", payload.ReplaceKeyDefinition ? string.Join(",", payload.PrimaryKeyColumns) : string.Empty);
        w.WriteString(
            "sensitiveColumns",
            string.Join(",", payload.ColumnClassifications.Keys.OrderBy(static k => k, StringComparer.OrdinalIgnoreCase)));
    }

    /// <summary>The plugin part of the existing-state digest (empty for every other table).</summary>
    internal static string StateDigestPart(TableMetadata existing) =>
        existing.Table.DataSourceType == DataSourceType.HttpPlugin
            ? $"|plugin:{existing.Table.PluginName}|{existing.Table.HttpEndpoint?.ExpectedRows}|{existing.Table.HttpEndpoint?.Parameters.Count}"
            : string.Empty;
}

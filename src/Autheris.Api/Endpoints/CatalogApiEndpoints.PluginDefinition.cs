namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Catalog.Sync;
using Autheris.Application.Plugins;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// #1930: <c>PUT /api/v1/catalog/datasets/{datasetId}/definition</c> with <c>kind: "plugin"</c> declares an HTTP plugin table (plugin name,
/// columns, primary key, operation arguments, expected rows). <c>?dryRun=true</c> validates without writing. The plugin must be loaded
///; a Git-managed table is never overwritten and an update keeps the governance ratchet.
/// </summary>
public static partial class CatalogApiEndpoints
{
    internal const string PluginDefinitionKind = "plugin";

    private static async Task<IResult> PutPluginDefinitionAsync(
        TableIdentifier tableId,
        CatalogDatasetDefinitionRequest request,
        string? kind,
        Autheris.Application.Common.Interfaces.ITableMetadataRepository metadataRepository,
        Autheris.Application.Audit.IAuditWriter auditWriter,
        HttpContext httpContext,
        CancellationToken ct)
    {
        if (!DryRunQuery.TryRead(httpContext, out var dryRun, out var dryRunError))
        {
            return dryRunError!;
        }

        if (!string.Equals(kind, PluginDefinitionKind, StringComparison.Ordinal))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "dryRun is supported for kind 'plugin' only.", httpContext);
        }

        DryRunQuery.MarkAudit(httpContext, dryRun);
        if (request.Plugin is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The plugin member is required for kind 'plugin'.", httpContext);
        }

        if (request.Indexes is { Count: > 0 })
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Indexes are not supported for plugin tables.", httpContext);
        }

        var pluginManager = httpContext.RequestServices?.GetService<IPluginManager>();
        var pluginName = request.Plugin.Name?.Trim() ?? string.Empty;
        if (!PluginTableDefinition.IsValidPluginName(pluginName) || pluginManager?.GetPlugin(pluginName) is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The plugin is not loaded.", httpContext);
        }

        // #1935: secrets are declared through Git sync only (operator-mounted, bound to the source); the Catalog API accepts settings.
        if (request.Plugin.Secrets is { Count: > 0 })
        {
            return ApiProblems.BadRequest(
                ApiErrorCodes.BadRequest,
                "Plugin secrets cannot be declared through the Catalog API; declare them through Git sync (kind: plugin).",
                httpContext);
        }

        if (!PluginTableConfiguration.TryReadJsonScalars(request.Plugin.Settings, out var settings))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The plugin settings must be a map of scalar values.", httpContext);
        }

        var spec = ToSpec(request, pluginName, settings);
        if (!PluginTableDefinition.TryBuild(spec, name => pluginManager.GetPlugin(name) is not null, out var definition, out var error))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, $"The plugin table definition is invalid: {error}", httpContext);
        }

        var existing = await metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
        if (existing is not null && existing.Table.DataSourceType != DataSourceType.HttpPlugin)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The existing dataset is not a plugin dataset.", httpContext);
        }

        if (existing is not null && HttpApiSyncService.IsGitManaged(existing))
        {
            return ApiProblems.Conflict(ApiErrorCodes.Conflict, "The dataset is managed by Git sync; change its declaration in the repository.", httpContext);
        }

        var metadata = BuildPluginTable(tableId, definition!, existing);
        if (!dryRun)
        {
            await metadataRepository.UpsertTableMetadataAsync(metadata, ct).ConfigureAwait(false);
            await auditWriter.RecordRequiredAsync(new AuditLogEntry
            {
                EventType = AuditEventTypes.CatalogKeyDefinitionChanged,
                ActorSid = httpContext.User.GetUserSid()?.Value ?? httpContext.User.Identity?.Name ?? "system-admin",
                TargetTable = tableId.ToString(),
                Decision = "ALLOW",
                TraceId = httpContext.TraceIdentifier,
                DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
                {
                    datasetId = tableId.ToString(),
                    action = existing == null ? "create" : "replace",
                    kind = PluginDefinitionKind,
                    plugin = definition!.CallContract.Name,
                    columns = metadata.Columns.Count,
                    arguments = definition.CallContract.Parameters.Count,
                    settings = definition.CallContract.PluginSettings?.Count ?? 0,
                    primaryKey = definition.PrimaryKey
                })
            }, CancellationToken.None).ConfigureAwait(false);
        }

        return Results.Ok(new
        {
            datasetId = tableId.ToString(),
            domain = tableId.Domain,
            schema = tableId.Schema,
            table = tableId.TableName,
            kind = PluginDefinitionKind,
            action = existing == null ? "create" : "replace",
            dryRun,
            status = dryRun ? "VALID" : ApiStatusValues.Saved
        });
    }

    private static PluginTableSpec ToSpec(CatalogDatasetDefinitionRequest request, string pluginName, IReadOnlyDictionary<string, string?>? settings)
    {
        // a key column that does not parse keeps its raw text and is refused by the definition rules.
        var primaryKey = (request.PrimaryKey ?? [])
            .Select(item => KeyColumnSpec.TryParse(item, out var column, out _) ? column : item ?? string.Empty)
            .ToList();

        return new PluginTableSpec(
            pluginName,
            (request.Columns ?? []).Select(c => new PluginTableColumnSpec(c?.Name ?? string.Empty, c?.NativeType ?? string.Empty, c?.Description, c?.Sensitive ?? false)).ToList(),
            (request.Plugin!.Arguments ?? []).Select(a => new PluginTableArgumentSpec(a?.Name ?? string.Empty, a?.Type ?? "string", a?.Required ?? false, a?.Array ?? false, a?.Description)).ToList(),
            primaryKey,
            request.Plugin.ExpectedRows,
            request.Plugin.MaxConcurrentCalls,
            request.Plugin.TimeoutSeconds)
        {
            Settings = settings
        };
    }

    /// <summary>The persisted plugin table: a new row, or the existing one merged through the governance ratchet with the declared routing.</summary>
    private static TableMetadata BuildPluginTable(TableIdentifier tableId, PluginTableDefinitionResult definition, TableMetadata? existing)
    {
        var tableGuid = existing?.Table.Id ?? Guid.NewGuid();
        var incoming = new TableMetadata
        {
            Identifier = tableId,
            Table = new Table
            {
                Id = tableGuid,
                SourceName = tableId.Domain,
                SchemaName = tableId.Schema,
                TableName = tableId.TableName,
                DisplayName = tableId.TableName,
                IsActive = true,
                DataSourceType = DataSourceType.HttpPlugin,
                PluginName = definition.CallContract.Name,
                HttpEndpoint = definition.CallContract
            },
            Columns = definition.Columns,
            ColumnClassifications = ClassificationMetadata.AssignPii(definition.SensitiveColumns, ClassificationSource.Ingestion),
            PrimaryKeyColumns = definition.PrimaryKey,
            ReplaceKeyDefinition = true,
            ReplaceColumns = true
        };

        if (existing is null)
        {
            return incoming;
        }

        var merged = CatalogGovernanceRatchet.Merge(incoming, existing);
        var declared = new HashSet<string>(definition.Columns.Select(c => c.ColumnName), StringComparer.OrdinalIgnoreCase);
        var endpoint = existing.Table.HttpEndpoint is { Id: var endpointId } && endpointId != Guid.Empty
            ? PluginTableDefinition.WithId(definition.CallContract, endpointId)
            : definition.CallContract;
        return merged with
        {
            Table = merged.Table with { PluginName = definition.CallContract.Name, HttpEndpoint = endpoint, IsActive = existing.Table.IsActive },
            Columns = merged.Columns.Where(c => declared.Contains(c.ColumnName)).ToList(),
            ReplaceColumns = true
        };
    }
}

/// <summary>#1930: the plugin member of a <c>kind: "plugin"</c> dataset definition.</summary>
public sealed record CatalogDatasetPluginDefinition(
    string Name,
    System.Collections.Generic.IReadOnlyList<CatalogDatasetPluginArgument> Arguments,
    int? ExpectedRows = null,
    int? MaxConcurrentCalls = null,
    int? TimeoutSeconds = null)
{
    /// <summary>#1935: non-secret plugin settings (scalar values), handed to the plugin read-only.</summary>
    public System.Collections.Generic.IReadOnlyDictionary<string, System.Text.Json.JsonElement>? Settings { get; init; }

    /// <summary>#1935: refused; plugin secrets are declared through Git sync only.</summary>
    public System.Collections.Generic.IReadOnlyDictionary<string, string>? Secrets { get; init; }
}

/// <summary>#1930: one operation argument of a plugin table; <c>array</c> arguments take a list of <c>type</c> values.</summary>
public sealed record CatalogDatasetPluginArgument(
    string Name,
    string Type = "string",
    bool Required = false,
    bool Array = false,
    string? Description = null);

namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Sql.Services;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

public static partial class CatalogApiEndpoints
{
    [System.Text.RegularExpressions.GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_$#]{0,127}\z")]
    private static partial System.Text.RegularExpressions.Regex DefinitionColumnNameRegex();

    [System.Text.RegularExpressions.GeneratedRegex(@"^[a-z][a-z0-9 _]*(\((\d+(,\s*\d+)?|max)\))?\z", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant)]
    private static partial System.Text.RegularExpressions.Regex DefinitionNativeTypeRegex();

    internal static async Task<IResult> PutDatasetDefinitionHandler(
        string datasetId,
        CatalogDatasetDefinitionRequest? request,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Common.Interfaces.ITableMetadataRepository metadataRepository,
        [Microsoft.AspNetCore.Mvc.FromServices] Autheris.Application.Audit.IAuditWriter auditWriter,
        [Microsoft.AspNetCore.Mvc.FromServices] IOptions<GatewayOptions> gatewayOptions,
        HttpContext httpContext,
        CancellationToken ct)
    {
        httpContext.Request.ApplyMaxRequestBodySize(1024 * 1024);

        if (!TryParseDatasetRoute(datasetId, httpContext, out var tableId, out _, out var invalidDataset))
        {
            return invalidDataset!;
        }

        if (request == null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The definition request body is required.", httpContext);
        }

        if (request.SchemaVersion != 1)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Only schemaVersion 1 is supported.", httpContext);
        }

        if (string.IsNullOrWhiteSpace(request.DataSource))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The dataSource is required.", httpContext);
        }

        if (!string.Equals(request.DataSource.Trim(), tableId.Domain, StringComparison.OrdinalIgnoreCase))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The dataSource does not match the dataset identifier domain.", httpContext);
        }

        var kind = request.Kind?.Trim().ToLowerInvariant();
        if (kind is not ("table" or "view" or PluginDefinitionKind))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The kind must be 'table', 'view' or 'plugin'.", httpContext);
        }

        if (CatalogSourceNameValidator.IsReserved(tableId.Domain, tableId.Schema, tableId.TableName))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.CatalogReservedSourceName, "The dataset references a reserved system schema, catalog or dictionary view name.", httpContext);
        }

        // Same answer for "not allowed" and "not configured": no existence oracle.
        const string dataSourceNotConfiguredMessage = "The specified dataSource is not configured.";
        if (!DataSourceAllowlistGuard.IsAllowed(gatewayOptions.Value, tableId.Domain))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, dataSourceNotConfiguredMessage, httpContext);
        }

        // #1930: a plugin table needs no SQL connection; dryRun is answered there (and refused for SQL kinds).
        if (kind == PluginDefinitionKind || httpContext.Request.Query.ContainsKey(DryRunQuery.Name))
        {
            return await PutPluginDefinitionAsync(tableId, request, kind, metadataRepository, auditWriter, httpContext, ct).ConfigureAwait(false);
        }

        var connectionOptions = SqlDataSourceResolver.ResolveConnectionOptions(gatewayOptions.Value, tableId.Domain);
        if (connectionOptions == null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, dataSourceNotConfiguredMessage, httpContext);
        }

        if (!DataSourceProvider.TryResolveDialect(connectionOptions.Provider, out var dialect))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The configured dataSource provider does not map to a supported SQL dialect.", httpContext);
        }

        var resolvedSourceType = dialect.ToString();

        if (request.Columns == null || request.Columns.Count == 0)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "At least one column is required.", httpContext);
        }

        if (request.Columns.Count > 1024)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The column count exceeds the limit of 1024.", httpContext);
        }

        if (request.Indexes is { Count: > 32 })
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The index count exceeds the limit of 32.", httpContext);
        }

        var invalidColumn = ValidateDefinitionColumns(request.Columns, httpContext, out var colNames);
        if (invalidColumn is not null)
        {
            return invalidColumn;
        }

        var pkCols = new List<string>();
        var pkDirs = new List<KeyColumnDirection>();
        if (request.PrimaryKey is { Count: > 0 } pkList)
        {
            foreach (var item in pkList)
            {
                if (!KeyColumnSpec.TryParse(item, out var colName, out var dir))
                {
                    return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The primary key column specification is invalid.", httpContext);
                }

                if (!colNames.Contains(colName))
                {
                    return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "A primary key column does not exist among the declared columns.", httpContext);
                }

                pkCols.Add(colName);
                pkDirs.Add(dir);
            }
        }

        if (!TryParseIndexes(request.Indexes, colNames, out var indexDefs, out var indexError))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, indexError!, httpContext);
        }

        var existing = await metadataRepository.GetTableMetadataAsync(tableId, ct).ConfigureAwait(false);
        IReadOnlyList<RemovedColumnProtection> removedProtections = [];
        TableMetadata metadata;
        if (existing != null)
        {
            if (existing.Table.DataSourceType != DataSourceType.Sql)
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The existing dataset is not a SQL dataset.", httpContext);
            }

            removedProtections = await CatalogDefinitionProtection.FindRemovedAsync(existing, colNames, httpContext, ct).ConfigureAwait(false);
            if (removedProtections.Count > 0 && !request.AcknowledgeProtectionRemoval)
            {
                return ApiProblems.Conflict(ApiErrorCodes.Conflict, CatalogDefinitionProtection.RefusalMessage(removedProtections), httpContext);
            }

            var existingColsByName = existing.Columns.ToDictionary(c => c.ColumnName, StringComparer.OrdinalIgnoreCase);
            var columns = request.Columns.Select(c => new TableColumn
            {
                Id = existingColsByName.TryGetValue(c.Name, out var exCol) ? exCol.Id : Guid.NewGuid(),
                TableId = existing.Table.Id,
                ColumnName = c.Name,
                DataType = c.NativeType.Trim(),
                Collation = c.Collation,
                LengthSemantics = c.LengthSemantics,
                Description = c.Description ?? (existingColsByName.TryGetValue(c.Name, out var ec) ? ec.Description : null)
            }).ToList();

            metadata = existing with
            {
                Table = existing.Table with { SourceType = resolvedSourceType },
                Columns = columns,
                ColumnClassifications = SensitiveClassifications(request.Columns, columns, existing.ColumnClassifications),
                PrimaryKeyColumns = pkCols,
                PrimaryKeyDirections = pkDirs,
                Indexes = indexDefs,
                ReplaceKeyDefinition = true,
                ReplaceColumns = true,
                WriteIntent = new CatalogWriteIntent { IncomingOwnsRouting = true }
            };
        }
        else
        {
            var tableGuid = Guid.NewGuid();
            var columns = request.Columns.Select(c => new TableColumn
            {
                Id = Guid.NewGuid(),
                TableId = tableGuid,
                ColumnName = c.Name,
                DataType = c.NativeType.Trim(),
                Collation = c.Collation,
                LengthSemantics = c.LengthSemantics,
                Description = c.Description
            }).ToList();

            metadata = new TableMetadata
            {
                Identifier = tableId,
                Table = new Table
                {
                    Id = tableGuid,
                    SourceName = tableId.Domain,
                    SchemaName = tableId.Schema,
                    TableName = tableId.TableName,
                    SourceType = resolvedSourceType,
                    DisplayName = tableId.TableName,
                    IsActive = true,
                    DataSourceType = DataSourceType.Sql
                },
                Columns = columns,
                ColumnClassifications = SensitiveClassifications(request.Columns, columns),
                PrimaryKeyColumns = pkCols,
                PrimaryKeyDirections = pkDirs,
                Indexes = indexDefs,
                ReplaceKeyDefinition = true,
                ReplaceColumns = true
            };
        }

        try
        {
            metadata = TableKeyDefinitionValidator.Validate(metadata);
        }
        catch (TableDefinitionException)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The table key or index definition is invalid.", httpContext);
        }

        await metadataRepository.UpsertTableMetadataAsync(metadata, ct).ConfigureAwait(false);

        var actorSid = httpContext.User.GetUserSid()?.Value ?? httpContext.User.Identity?.Name ?? "system-admin";
        await auditWriter.RecordRequiredAsync(new AuditLogEntry
        {
            EventType = AuditEventTypes.CatalogKeyDefinitionChanged,
            ActorSid = actorSid,
            TargetTable = tableId.ToString(),
            Decision = "ALLOW",
            TraceId = httpContext.TraceIdentifier,
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                datasetId = tableId.ToString(),
                action = existing == null ? "create" : "replace",
                columns = metadata.Columns.Count,
                primaryKey = pkCols,
                indexes = indexDefs.Select(i => i.Name).ToArray(),
                removedProtections
            })
        }, CancellationToken.None).ConfigureAwait(false);

        return Results.Ok(new
        {
            datasetId = tableId.ToString(),
            domain = tableId.Domain,
            schema = tableId.Schema,
            table = tableId.TableName,
            status = ApiStatusValues.Saved
        });
    }

    /// <summary>Checks the declared columns (name, uniqueness, native type) and answers the first problem, or null with the set of names.</summary>
    /// <summary>The PII classification of the columns the definition flags as sensitive, as the plugin definition assigns it.</summary>
    private static IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>> SensitiveClassifications(
        IReadOnlyList<CatalogDatasetDefinitionColumn> declared,
        IReadOnlyList<TableColumn> columns,
        IReadOnlyDictionary<string, IReadOnlyList<ColumnClassification>>? stored = null)
    {
        var flagged = new HashSet<string>(declared.Where(c => c.Sensitive).Select(c => c.Name), StringComparer.OrdinalIgnoreCase);
        var assigned = ClassificationMetadata.AssignPii(columns.Where(c => flagged.Contains(c.ColumnName)), ClassificationSource.Ingestion);
        if (stored is not { Count: > 0 })
        {
            return assigned;
        }

        // Stored classifications of other columns, and of a flagged column, stay as governance set them.
        var merged = new Dictionary<string, IReadOnlyList<ColumnClassification>>(stored, StringComparer.OrdinalIgnoreCase);
        foreach (var (column, classifications) in assigned)
        {
            merged.TryAdd(column, classifications);
        }

        return merged;
    }

    private static IResult? ValidateDefinitionColumns(
        IReadOnlyList<CatalogDatasetDefinitionColumn> columns, HttpContext httpContext, out HashSet<string> colNames)
    {
        colNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var col in columns)
        {
            if (string.IsNullOrWhiteSpace(col.Name) || !DefinitionColumnNameRegex().IsMatch(col.Name))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "A column name is invalid.", httpContext);
            }

            if (!colNames.Add(col.Name))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Duplicate column names are not allowed.", httpContext);
            }

            if (string.IsNullOrWhiteSpace(col.NativeType) || !DefinitionNativeTypeRegex().IsMatch(col.NativeType.Trim()))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "A column declared an invalid native type.", httpContext);
            }
        }

        return null;
    }

    private static bool TryParseIndexes(
        IReadOnlyList<CatalogDatasetDefinitionIndex>? indexes,
        HashSet<string> colNames,
        out List<TableIndexDefinition> indexDefs,
        out string? error)
    {
        indexDefs = new List<TableIndexDefinition>();
        error = null;
        if (indexes is { Count: > 0 } idxList)
        {
            foreach (var idx in idxList)
            {
                if (string.IsNullOrWhiteSpace(idx.Name))
                {
                    error = "An index name is required.";
                    return false;
                }

                if (idx.Columns == null || idx.Columns.Count == 0)
                {
                    error = "An index must specify at least one column.";
                    return false;
                }

                var idxCols = new List<string>();
                var idxDirs = new List<KeyColumnDirection>();
                foreach (var colSpec in idx.Columns)
                {
                    if (!KeyColumnSpec.TryParse(colSpec, out var colName, out var dir))
                    {
                        error = "The index column specification is invalid.";
                        return false;
                    }

                    if (!colNames.Contains(colName))
                    {
                        error = "An index column does not exist among the declared columns.";
                        return false;
                    }

                    idxCols.Add(colName);
                    idxDirs.Add(dir);
                }

                indexDefs.Add(new TableIndexDefinition(idx.Name, idxCols, idx.Unique, idxDirs));
            }
        }

        return true;
    }
}

public sealed record CatalogDatasetDefinitionRequest(
    int SchemaVersion,
    string DataSource,
    string Kind,
    System.Collections.Generic.IReadOnlyList<CatalogDatasetDefinitionColumn> Columns,
    System.Collections.Generic.IReadOnlyList<string>? PrimaryKey = null,
    System.Collections.Generic.IReadOnlyList<CatalogDatasetDefinitionIndex>? Indexes = null,
    CatalogDatasetPluginDefinition? Plugin = null)
{
    /// <summary>
    /// Allows the definition to remove columns that carry a classification or a mask override; without it such a definition is refused
    /// with 409. The removed protections are recorded in the audit entry.
    /// </summary>
    public bool AcknowledgeProtectionRemoval { get; init; }
}

public sealed record CatalogDatasetDefinitionColumn(
    string Name,
    string NativeType,
    string? Collation = null,
    string? LengthSemantics = null,
    string? Description = null,
    bool Sensitive = false);

public sealed record CatalogDatasetDefinitionIndex(
    string Name,
    System.Collections.Generic.IReadOnlyList<string> Columns,
    bool Unique = false);

/// <summary>Partial update of the catalog settings of a dataset; an absent or null member is unchanged, removal is an explicit value.</summary>
public sealed record PatchDatasetCatalogSettingsDto(
    System.Collections.Generic.IReadOnlyList<string>? Tags = null,
    System.Collections.Generic.IReadOnlyList<string>? AddTags = null,
    System.Collections.Generic.IReadOnlyList<string>? RemoveTags = null,
    string? MinGroupSize = null,
    bool? NonPersonal = null,
    bool? Hidden = null,
    System.Collections.Generic.IReadOnlyList<string>? HiddenColumns = null,
    bool? SamplesDisabled = null,
    string? State = null,
    string? StateReason = null,
    Autheris.Application.Governance.Interfaces.SetDatasetKeysDto? Keys = null,
    Autheris.Application.Governance.Interfaces.SetDatasetRequiredFiltersDto? RequiredFilters = null,
    PatchDatasetProtectionDto? Protection = null);

/// <summary>The table protection member of the catalog settings PATCH: a missing class or mask clears that part of the table row.</summary>
public sealed record PatchDatasetProtectionDto(string? ProtectionClass = null, string? MaskCategory = null);

public sealed record DatasetTagDto(string Tag, string Source);

public sealed record DatasetCatalogSettingsDto(
    string DatasetId,
    System.Collections.Generic.IReadOnlyList<DatasetTagDto> Tags,
    int? MinGroupSize = null,
    bool? NonPersonal = null,
    string? Warning = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    System.Collections.Generic.IReadOnlyList<string>? RequiredFilterColumns = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    System.Collections.Generic.IReadOnlyList<System.Collections.Generic.IReadOnlyList<string>>? RequiredFilterColumnGroups = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? State = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    System.Collections.Generic.IReadOnlyDictionary<string, object>? Keys = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    object? Protection = null);

public sealed record SetRelationCrossDataSourceDto(bool AllowCrossDataSource);

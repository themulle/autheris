namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Common;

public sealed record CatalogDatasetSummary(
    string DatasetId,
    string Domain,
    string Schema,
    string Table,
    string SourceType,
    string Sensitivity,
    string? Description,
    bool IsActive,
    string? DisplayName = null,
    string? Language = null);

public sealed record CatalogColumnDetail(
    string Name,
    string Type,
    string Sensitivity,
    string MaskingState,
    bool IsPrimaryKey,
    bool IsPiiIndicator,
    string? DisplayName = null,
    string? Description = null,
    IReadOnlyList<DiscoveryColumnClassification>? Classifications = null,
    IReadOnlyList<string>? ClearRequestable = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Role = null);

/// <param name="RequiredFilterColumns">Issue #807: required filter columns the caller's answer lists; null when there are none.</param>
/// <param name="RequiredFilterColumnGroups">Issue #807: required filter column groups (one group must be filtered as a whole); null when none.</param>
public sealed record CatalogDatasetDetail(
    string DatasetId,
    string Domain,
    string Schema,
    string Table,
    IReadOnlyList<CatalogColumnDetail> Columns,
    IReadOnlyList<string> PrimaryKeys,
    string Sensitivity,
    bool IsActive,
    IReadOnlyList<DatasetIndexInfo>? Indexes = null,
    string? DisplayName = null,
    string? Description = null,
    string? LongDescription = null,
    string? Language = null,
    IReadOnlyList<string>? PrimaryKeyDirections = null,
    McpDatasetSize? Size = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? RequiredFilterColumns = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<IReadOnlyList<string>>? RequiredFilterColumnGroups = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Kind = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? SourceDescription = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyDictionary<string, string>? SourceMeta = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<string>? Warnings = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    IReadOnlyList<CatalogOperationArgumentDto>? OperationArguments = null)
{
    /// <summary>Opt-in (<c>include=examples</c>): curated example queries the caller may see; null when not requested.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<McpDatasetExample>? Examples { get; init; }

    /// <summary>Opt-in (<c>include=lineage</c>): the dataset's lineage node as the caller may see it; null when not requested.</summary>
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public CatalogDatasetLineage? Lineage { get; init; }
}

/// <summary>
/// Lineage of a dataset in the REST catalog detail: the node and only the direct upstream and downstream datasets the caller may see.
/// <paramref name="HasLineage"/> is false for a dataset without a node the caller may see (unknown, foreign and hidden nodes look alike);
/// <paramref name="Truncated"/> is set when a direction was cut by the per-direction node cap (100).
/// </summary>
public sealed record CatalogDatasetLineage(
    bool HasLineage,
    IReadOnlyList<string> DownstreamNodes,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Name = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? Type = null,
    [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    string? OwnerTeam = null,
    IReadOnlyList<string>? UpstreamNodes = null,
    bool Truncated = false);

public sealed record CatalogOperationArgumentDto(
    string Name,
    string Location,
    string Type,
    string? Format,
    bool Required,
    string? Description = null);

public sealed record CatalogDatasourceSummary(
    string Id,
    string Name,
    string Domain,
    string Type,
    string? BaseUrl,
    bool IsConfigured,
    string Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? UpdatedAt = null,
    IReadOnlyList<string>? AllowedTransports = null);

public sealed record PrincipalResolutionItem(
    string Sid,
    string DisplayName,
    string PrincipalType,
    bool ExactMatch,
    IReadOnlyList<string> Groups);

public sealed record DatasourceAuthDto(
    string? Type = null,
    string? Scheme = null,
    string? In = null,
    string? Name = null,
    string? Value = null,
    string? Username = null,
    string? TokenUrl = null,
    string? ClientId = null,
    string? ClientSecret = null,
    string? Scope = null,
    string? SecretRef = null,
    string? Secret = null,
    string? HeaderName = null);

public sealed record DatasourceTableConfigDto(
    string? JsonRootPath = null,
    HttpPaginationConfig? Pagination = null);

public sealed record DatasourceRegistrationRequest(
    string Name,
    string Domain,
    string? SpecContent = null,
    string? SpecUrl = null,
    string? BaseUrl = null,
    DatasourceAuthDto? Auth = null,
    bool DryRun = false,
    string? JsonRootPath = null,
    HttpPaginationConfig? Pagination = null,
    IReadOnlyDictionary<string, DatasourceTableConfigDto>? Tables = null);

public sealed record DatasourceRegistrationResult(
    string DatasourceId,
    string Name,
    string Domain,
    bool Success,
    bool DryRun,
    int CreatedDatasetsCount,
    IReadOnlyList<string> CreatedDatasets,
    IReadOnlyList<string> SkippedDatasets,
    IReadOnlyList<string> Warnings,
    bool IsConfigured,
    string? ErrorMessage = null);

public sealed record RequestContext(
    TenantId TenantId,
    Sid SubjectId,
    IReadOnlyCollection<string>? Roles = null,
    string? CorrelationId = null,
    ClaimsPrincipal? User = null,
    string? ClientIp = null,
    string? Language = null)
{
    public ClaimsPrincipal User { get; init; } = User ?? new ClaimsPrincipal(new ClaimsIdentity());

    public RequestContext() : this(default, new Sid("anonymous"), null, null, new ClaimsPrincipal(new ClaimsIdentity()), null, null) { }

    public RequestContext(ClaimsPrincipal user, TenantId tenantId, string? clientIp = null, string? language = null)
        : this(tenantId, user.GetUserSid() ?? new Sid("anonymous"), System.Linq.Enumerable.ToArray(System.Linq.Enumerable.Select(System.Linq.Enumerable.Where(user.Claims, c => c.Type == ClaimTypes.Role), c => c.Value)), null, user, clientIp, language)
    {
    }

    public static RequestContext FromCaller(CallerSecurityContext caller, string? correlationId = null, string? language = null) =>
        new(caller.Tenant, caller.UserSid, caller.Roles, correlationId, null, null, language);
}

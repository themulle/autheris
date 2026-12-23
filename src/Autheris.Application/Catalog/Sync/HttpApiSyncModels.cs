namespace Autheris.Application.Catalog.Sync;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Common;
using Autheris.Domain.Model;

/// <summary>Authenticated caller context for HTTP/REST API Git sync operations.</summary>
public sealed record HttpApiSyncCaller(
    Sid Sid,
    bool ViaSyncPath = false)
{
    /// <summary>
    /// #1940: the resolved security context of the sync identity (with its principal). Required for declared governance (owner,
    /// classification, columns, consent): without it, or without the governance role, such a commit is rejected (fail closed).
    /// </summary>
    public Autheris.Domain.Security.SecurityPrincipalContext? Security { get; init; }
}

/// <summary>One repository file submitted to HTTP/REST API Git sync.</summary>
public sealed record HttpApiSyncFile(
    string Path,
    string Content,
    bool IsSymlink = false);

/// <summary>Request payload for <see cref="HttpApiSyncService.PlanAsync"/> and <see cref="HttpApiSyncService.ApplyAsync"/>.</summary>
public sealed record HttpApiSyncRequest(
    HttpApiSyncCaller Caller,
    string Commit,
    IReadOnlyList<HttpApiSyncFile> Files,
    bool AllowEmpty = false,
    string? Repository = null,
    IReadOnlyList<string>? Retire = null,
    string? PlanHash = null,
    bool RequirePlanHash = false,
    string? Domain = null,
    string? ExpectedPreviousCommit = null,
    DateTimeOffset? CommitTimestamp = null,
    IReadOnlyList<string>? ParentCommits = null);

/// <summary>Planned or applied reconciliation action for one HTTP/REST API endpoint table.</summary>
public enum HttpApiSyncAction
{
    Create = 0,
    Update = 1,
    Unchanged = 2,
    Deactivate = 3,
    Drift = 4
}

/// <summary>One diff entry returned by HTTP/REST API Git sync.</summary>
public sealed record HttpApiSyncItem(
    string Domain,
    string Schema,
    string Name,
    string SourceName,
    HttpApiSyncAction Action,
    string? Reason = null);

/// <summary>Outcome of a HTTP/REST API Git sync plan or apply run.</summary>
public sealed record HttpApiSyncResult(
    string Commit,
    bool Applied,
    IReadOnlyList<HttpApiSyncItem> Items,
    IReadOnlyList<string> Warnings,
    string? PlanHash = null)
{
    public int Count(HttpApiSyncAction action) => Items.Count(i => i.Action == action);

    /// <summary>#1940: the declared governance (planned or applied); null when the commit declares none.</summary>
    public IReadOnlyList<HttpApiSyncGovernanceItem>? Governance { get; init; }
}

/// <summary>Closed rejection reason codes for HTTP/REST API Git sync (never echo secret values).</summary>
public static class HttpApiSyncReasons
{
    public const string NotAllowed = "NOT_ALLOWED";
    public const string CommitInvalid = "COMMIT_INVALID";
    public const string TooManyFiles = "TOO_MANY_FILES";
    public const string PathInvalid = "PATH_INVALID";
    public const string Symlink = "SYMLINK";
    public const string FileType = "FILE_TYPE";
    public const string FileTooLarge = "FILE_TOO_LARGE";
    public const string TotalTooLarge = "TOTAL_TOO_LARGE";
    public const string YamlInvalid = "YAML_INVALID";
    public const string YamlUnsafe = "YAML_UNSAFE";
    public const string UnpairedFile = "UNPAIRED_FILE";
    public const string DuplicateFile = "DUPLICATE_FILE";
    public const string UnknownKey = "UNKNOWN_KEY";
    public const string FieldInvalid = "FIELD_INVALID";
    public const string PlaintextSecretForbidden = "PLAINTEXT_SECRET_FORBIDDEN";
    public const string SecretRefRequired = "SECRET_REF_REQUIRED";
    public const string SecretRefInvalid = "SECRET_REF_INVALID";
    public const string BaseUrlInvalid = "BASE_URL_INVALID";
    public const string EgressPolicyViolation = "EGRESS_POLICY_VIOLATION";
    public const string OAuth2Invalid = "OAUTH2_INVALID";
    public const string OpenApiInvalid = "OPENAPI_INVALID";
    public const string DomainNotAllowed = "DOMAIN_NOT_ALLOWED";
    public const string DuplicateEndpoint = "DUPLICATE_ENDPOINT";
    public const string TooManyTables = "TOO_MANY_TABLES";
    public const string TooManyDeactivations = "TOO_MANY_DEACTIVATIONS";
    public const string EmptyCommit = "EMPTY_COMMIT";
    public const string EmptySchemaSpec = "EMPTY_SCHEMA_SPEC";
    public const string RepositoryMismatch = "REPOSITORY_MISMATCH";
    public const string PlanHashRequired = "PLAN_HASH_REQUIRED";
    public const string PlanHashMismatch = "PLAN_HASH_MISMATCH";
    public const string TableNameInvalid = "TABLE_NAME_INVALID";
    public const string StaleCommit = "STALE_COMMIT";
    public const string ExpectedPreviousCommitMismatch = "EXPECTED_PREVIOUS_COMMIT_MISMATCH";
    public const string ApplyFailed = "APPLY_FAILED";
    public const string PluginNotLoaded = "PLUGIN_NOT_LOADED";
    public const string GovernanceRoleRequired = "GOVERNANCE_ROLE_REQUIRED";
    public const string GovernanceUnavailable = "GOVERNANCE_UNAVAILABLE";
    public const string GovernanceLoweringRejected = "GOVERNANCE_LOWERING_REJECTED";
    public const string OwnerGroupInvalid = "OWNER_GROUP_INVALID";
    public const string ConsentRejected = "CONSENT_REJECTED";
    public const string GovernanceApplyFailed = "GOVERNANCE_APPLY_FAILED";
}

internal sealed record HttpApiSyncRollbackItem(
    HttpApiSyncItem Item,
    TableIdentifier Identifier,
    TableMetadata? PreviousState);

public sealed record HttpApiSyncCompensationOutcome(
    int FailedCount,
    IReadOnlyList<HttpApiSyncItem> CommittedItems,
    IReadOnlyList<HttpApiSyncItem> RolledBackItems);

/// <summary>
/// An apply failed after some of its changes were written and not all of them could be undone: the commit is partly applied. The tables
/// that remain are listed in <see cref="Compensation"/> (they are inactive when they were created by this commit).
/// </summary>
public sealed class HttpApiSyncPartialApplyException : Exception
{
    public const string StableCode = "HTTP_API_SYNC_PARTIAL_APPLY";

    public HttpApiSyncPartialApplyException(HttpApiSyncCompensationOutcome compensation, Exception inner)
        : base("The commit was partly applied; some changes could not be undone.", inner)
    {
        Compensation = compensation ?? throw new ArgumentNullException(nameof(compensation));
    }

    public HttpApiSyncCompensationOutcome Compensation { get; }
}

public sealed class HttpApiSyncApplyOutcome
{
    internal HttpApiSyncApplyOutcome(
        HttpApiSyncResult result,
        IReadOnlyList<HttpApiSyncRollbackItem> rollbackItems,
        HttpApiSyncGovernancePlan? governance = null)
    {
        Result = result;
        RollbackItems = rollbackItems;
        Governance = governance;
    }

    public HttpApiSyncResult Result { get; }
    internal IReadOnlyList<HttpApiSyncRollbackItem> RollbackItems { get; }
    internal HttpApiSyncGovernancePlan? Governance { get; }
}

/// <summary>Thrown when a HTTP/REST API Git sync commit is rejected before any mutation.</summary>
public sealed class HttpApiSyncRejectedException : Exception
{
    public const string StableCode = "HTTP_API_SYNC_REJECTED";

    public HttpApiSyncRejectedException(string reason, int? fileIndex = null, string? detail = null)
        : base(string.IsNullOrWhiteSpace(detail) ? reason : $"{reason}: {detail}")
    {
        Reason = reason;
        FileIndex = fileIndex;
        Detail = detail;
    }

    public string Reason { get; }
    public int? FileIndex { get; }
    public string? Detail { get; }
}

/// <summary>Parsed authentication settings for a declarative HTTP/REST API definition (secretRef-only).</summary>
internal sealed record ParsedHttpApiAuth(
    HttpAuthMode AuthMode,
    string? ApiKeyHeaderName,
    string? SecretRef,
    HttpOAuth2Config? OAuth2,
    string? BasicUsername = null);

/// <summary>Parsed per-table HTTP endpoint override declared under <c>tables.&lt;name&gt;</c> in <c>*.api.yaml</c>.</summary>
internal sealed record ParsedHttpApiTableOverride(
    HttpPaginationConfig? Pagination,
    string? JsonRootPath,
    bool? CompleteResponse = null,
    int? ExpectedRows = null,
    Dictionary<string, string>? FixedQuery = null,
    Dictionary<string, string>? QueryNames = null,
    ParsedTableGovernance? Governance = null);

/// <summary>Parsed metadata and OpenAPI JSON for one paired API artifact.</summary>
internal sealed record ParsedHttpApiEntry(
    int MetadataFileIndex,
    int OpenApiFileIndex,
    string SourceName,
    string? Domain,
    string? Schema,
    string BaseUrl,
    ParsedHttpApiAuth Auth,
    IReadOnlyList<string> Tags,
    HttpPaginationConfig? DefaultPagination,
    string OpenApiJson,
    IReadOnlyDictionary<string, ParsedHttpApiTableOverride>? Tables = null,
    bool RemoveAll = false,
    List<ParsedPluginTable>? PluginTables = null)
{
    /// <summary>#1930: a <c>kind: plugin</c> declaration (no OpenAPI specification, no transport settings).</summary>
    public bool IsPlugin => PluginTables is not null;
}

/// <summary>#1930: one table of a <c>kind: plugin</c> declaration under <c>tables.&lt;name&gt;</c>.</summary>
internal sealed record ParsedPluginTable(
    string Name,
    string? Description,
    Autheris.Application.Plugins.PluginTableSpec Spec,
    ParsedTableGovernance? Governance = null);

namespace Autheris.Application.Mcp.Tools;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// Model Context Protocol (MCP) administrative tool definitions for access planning and governance.
/// </summary>
public static class McpAdminTools
{
    public const string PlanAccess = "admin_plan_access";
    public const string ApplyAccess = "admin_apply_access";
    public const string RegisterDatasource = "admin_register_datasource";
    public const string ResolvePrincipal = "admin_resolve_principal";
    public const string SetDatasetCatalog = "admin_set_dataset_catalog";

    private static readonly TableIdentifier AdminControlPlaneTable = new("governance", "admin", "control_plane");

    private const string ConfirmationHint =
        "Two-phase (ADR-03): the first call only returns a planId; confirm it with TOTP (POST /api/v1/governance/plans/{planId}/confirm), " +
        "then repeat the call with the same arguments plus planId and confirmationToken.";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false
    };

    private static readonly JsonSerializerOptions StrictJsonOptions = new(JsonOptions)
    {
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        MaxDepth = 8
    };

    public static bool IsAdminTool(string? toolName) =>
        string.Equals(toolName, PlanAccess, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, ApplyAccess, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, RegisterDatasource, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, SetDatasetCatalog, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(toolName, ResolvePrincipal, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// SR-H-02 / SR-M-09: The admin tools mutate the shared catalog state, so only the gateway administrator
    /// (<see cref="GatewayAdminPolicy.IsGatewayAdminRole"/>) may call or even see them. Other admin roles (GovernanceAdmin,
    /// Admin, ...) never qualify, and read-only sessions never qualify (not even under the MCP auth bypass).
    /// </summary>
    public static bool CanUseAdminTools(McpSessionContext? session, bool authBypassed)
    {
        if (session == null || session.IsReadOnly)
        {
            return false;
        }

        return authBypassed || (session.Roles ?? []).Any(GatewayAdminPolicy.IsGatewayAdminRole);
    }

    public static IEnumerable<McpToolDefinition> Definitions()
    {
        yield return new McpToolDefinition(
            Name: PlanAccess,
            Description: "Generates a two-phase access plan preview with column diffs and PII warnings without mutating state (R-60).",
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["datasetId", "grants"],
              "properties": {
                "datasetId": { "type": "string", "description": "Target dataset identifier." },
                "grants": {
                  "type": "array",
                  "items": {
                    "type": "object",
                    "required": ["principal", "columns"],
                    "properties": {
                      "principal": { "type": "string" },
                      "columns": { "type": "object", "minProperties": 1, "additionalProperties": true, "description": "Access level (clear, mask or deny) per column; at least one column. Columns that are not named are not granted. Row filters are not supported." },
                      "validUntil": { "type": "string" }
                    }
                  }
                },
                "reason": { "type": "string", "description": "Business justification." }
              }
            }
            """,
            TargetGraphQLOperation: string.Empty,
            TargetTable: AdminControlPlaneTable);

        yield return new McpToolDefinition(
            Name: ApplyAccess,
            Description: "Applies an approved access plan. Requires a valid HMAC confirmation token issued via TOTP (R-62).",
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["planId", "confirmationToken"],
              "properties": {
                "planId": { "type": "string", "description": "Plan identifier." },
                "confirmationToken": { "type": "string", "description": "HMAC-signed confirmation token." }
              }
            }
            """,
            TargetGraphQLOperation: string.Empty,
            TargetTable: AdminControlPlaneTable);

        yield return new McpToolDefinition(
            Name: RegisterDatasource,
            Description: "Registers a new datasource in inactive state (SEC M-30). Credentials stored safely in vault. " + ConfirmationHint,
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["name", "domain"],
              "properties": {
                "name": { "type": "string" },
                "domain": { "type": "string" },
                "specContent": { "type": "string" },
                "specUrl": { "type": "string" },
                "baseUrl": { "type": "string" },
                "auth": { "type": "object", "additionalProperties": true },
                "dryRun": { "type": "boolean" },
                "planId": { "type": "string", "description": "Plan identifier returned by the first (planning) call." },
                "confirmationToken": { "type": "string", "description": "HMAC-signed confirmation token of the TOTP-confirmed plan." }
              }
            }
            """,
            TargetGraphQLOperation: string.Empty,
            TargetTable: AdminControlPlaneTable);

        yield return new McpToolDefinition(
            Name: SetDatasetCatalog,
            Description: "Sets the tags, privacy settings, lifecycle state, declared keys and required filters of a dataset (one atomic update; state, keys and requiredFilters need governance capacity). Every change is audited and returns the new ETag; ifMatch is required (read the ETag first with GET catalog-settings or a previous call) and a stale value is refused. " + ConfirmationHint,
            InputJsonSchema: """
            {
              "type": "object",
              "additionalProperties": false,
              "required": ["dataset"],
              "properties": {
                "dataset": { "type": "string", "description": "Dataset identifier (domain.schema.table)." },
                "tags": { "type": "array", "items": { "type": "string" }, "description": "Replaces the admin tags (empty list removes them). Omit to leave unchanged. Not combinable with addTags/removeTags." },
                "addTags": { "type": "array", "items": { "type": "string" }, "description": "Admin tags to add." },
                "removeTags": { "type": "array", "items": { "type": "string" }, "description": "Admin tags to remove." },
                "minGroupSize": { "type": "string", "description": "Minimum group size (1..1000000 or 'none'). Omit to leave unchanged." },
                "nonPersonal": { "type": "boolean", "description": "Flag indicating whether dataset contains non-personal data. Omit to leave unchanged." },
                "hidden": { "type": "boolean", "description": "Hides the dataset from discovery." },
                "hiddenColumns": { "type": "array", "items": { "type": "string" }, "description": "Columns hidden from discovery (empty list removes them)." },
                "samplesDisabled": { "type": "boolean", "description": "Disables discovery samples." },
                "state": { "type": "string", "enum": ["active", "quarantined", "deprecated", "inactive"], "description": "Lifecycle state. Needs governance capacity." },
                "stateReason": { "type": "string", "description": "Reason of the state change; only together with state." },
                "keys": {
                  "type": "object",
                  "additionalProperties": false,
                  "description": "Declared keys (replaces the definition; an empty object clears it). Needs governance capacity.",
                  "properties": {
                    "primaryKey": { "type": "array", "items": { "type": "string" } },
                    "primaryKeyColumns": { "type": "array", "items": { "type": "string" } },
                    "primaryKeyDirections": { "type": "array", "items": { "type": "string", "enum": ["ASC", "DESC"] } },
                    "indexes": {
                      "type": "array",
                      "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["name", "columns"],
                        "properties": {
                          "name": { "type": "string" },
                          "columns": { "type": "array", "items": { "type": "string" } },
                          "unique": { "type": "boolean" },
                          "isUnique": { "type": "boolean" },
                          "directions": { "type": "array", "items": { "type": "string", "enum": ["ASC", "DESC"] } }
                        }
                      }
                    }
                  }
                },
                "requiredFilters": {
                  "type": "object",
                  "additionalProperties": false,
                  "description": "Required filter columns and column groups (an empty object clears them). Needs governance capacity.",
                  "properties": {
                    "requiredFilterColumns": { "type": "array", "items": { "type": "string" } },
                    "requiredFilterColumnGroups": { "type": "array", "items": { "type": "array", "items": { "type": "string" } } }
                  }
                },
                "protection": {
                  "type": "object",
                  "additionalProperties": false,
                  "description": "Declared table protection, written in the same transaction as the other members. A missing class or mask clears that part. Owners of the dataset container and Data Governance may use it; an owner may also lower a Secret table.",
                  "properties": {
                    "protectionClass": { "type": "string", "description": "PUBLIC, INTERNAL, CONFIDENTIAL or SECRET." },
                    "maskCategory": { "type": "string" }
                  }
                },
                "ifMatch": { "type": "string", "description": "Required. ETag of the settings the change is based on (as returned by this tool or GET catalog-settings); a missing value is refused as PRECONDITION_REQUIRED, a stale one as PRECONDITION_FAILED." },
                "dryRun": { "type": "boolean", "description": "Validates and reports the result without writing anything or asking for confirmation." },
                "planId": { "type": "string", "description": "Plan identifier returned by the first (planning) call." },
                "confirmationToken": { "type": "string", "description": "HMAC-signed confirmation token of the TOTP-confirmed plan." }
              }
            }
            """,
            TargetGraphQLOperation: string.Empty,
            TargetTable: AdminControlPlaneTable);

        yield return new McpToolDefinition(
            Name: ResolvePrincipal,
            Description: "Fuzzy / unsharp resolution of principal names into SIDs and groups (R-61).",
            InputJsonSchema: """
            {
              "type": "object",
              "required": ["query"],
              "properties": {
                "query": { "type": "string", "description": "Name, account, or SID to resolve." }
              }
            }
            """,
            TargetGraphQLOperation: string.Empty,
            TargetTable: AdminControlPlaneTable);
    }

    public static async ValueTask<McpToolCallResult> ExecuteAdminToolAsync(
        string toolName,
        string argumentsJson,
        McpSessionContext sessionContext,
        IAccessPlanningService planningService,
        Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService? datasetCatalog = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(toolName);
        ArgumentNullException.ThrowIfNull(sessionContext);
        ArgumentNullException.ThrowIfNull(planningService);

        var adminSid = sessionContext.UserSid ?? sessionContext.ServicePrincipalId;

        try
        {
            if (string.Equals(toolName, PlanAccess, StringComparison.OrdinalIgnoreCase))
            {
                var req = JsonSerializer.Deserialize<AdminPlanAccessRequest>(argumentsJson, JsonOptions)
                    ?? throw new ArgumentException("Invalid arguments for admin_plan_access.");
                var result = await planningService.PlanAccessAsync(req, adminSid, Caller(sessionContext), ct).ConfigureAwait(false);
                return new McpToolCallResult(true, JsonSerializer.Serialize(result, JsonOptions));
            }

            if (string.Equals(toolName, ApplyAccess, StringComparison.OrdinalIgnoreCase))
            {
                var req = JsonSerializer.Deserialize<AdminApplyAccessRequest>(argumentsJson, JsonOptions)
                    ?? throw new ArgumentException("Invalid arguments for admin_apply_access.");
                var result = await planningService.ApplyAccessAsync(req, adminSid, Caller(sessionContext), ct).ConfigureAwait(false);
                return new McpToolCallResult(true, JsonSerializer.Serialize(result, JsonOptions));
            }

            if (string.Equals(toolName, RegisterDatasource, StringComparison.OrdinalIgnoreCase))
            {
                var req = JsonSerializer.Deserialize<AdminRegisterDatasourceRequest>(argumentsJson, JsonOptions)
                    ?? throw new ArgumentException("Invalid arguments for admin_register_datasource.");
                if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Domain))
                {
                    throw new ArgumentException("admin_register_datasource requires 'name' and 'domain'.");
                }

                // Two-phase confirmation (ADR-03): even a dry run stores an inline secret, so every registration is confirmed.
                var pending = await RequireConfirmationAsync(
                    RegisterDatasource, $"{req.Domain}.{req.Name}", JsonSerializer.Serialize(req, CanonicalJsonOptions), argumentsJson, adminSid, sessionContext, planningService, ct).ConfigureAwait(false);
                if (pending != null)
                {
                    return pending;
                }

                var result = await planningService.RegisterDatasourceAsync(req, adminSid, ct: ct).ConfigureAwait(false);
                return new McpToolCallResult(true, JsonSerializer.Serialize(result, JsonOptions));
            }

            if (string.Equals(toolName, SetDatasetCatalog, StringComparison.OrdinalIgnoreCase))
            {
                return await SetDatasetCatalogAsync(argumentsJson, sessionContext, planningService, datasetCatalog, ct).ConfigureAwait(false);
            }

            if (string.Equals(toolName, ResolvePrincipal, StringComparison.OrdinalIgnoreCase))
            {
                var req = JsonSerializer.Deserialize<AdminResolvePrincipalRequest>(argumentsJson, JsonOptions)
                    ?? throw new ArgumentException("Invalid arguments for admin_resolve_principal.");
                var result = await planningService.ResolvePrincipalAsync(req, adminSid, ct).ConfigureAwait(false);
                return new McpToolCallResult(true, JsonSerializer.Serialize(result, JsonOptions));
            }

            return new McpToolCallResult(false, "{}", $"Unsupported admin tool '{toolName}'.");
        }
        catch (SecurityException sex)
        {
            // The control plane raises SecurityException only with its own fixed texts (plan and confirmation checks).
            return new McpToolCallResult(false, "{}", sex.Message);
        }
        catch (Autheris.Application.Governance.Grants.GrantPolicyViolationException gex)
        {
            return new McpToolCallResult(false, "{}", $"Grant policy violation ({gex.ErrorCode}).");
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or NotSupportedException or FormatException)
        {
            // Fixed text: a parser or validation message can echo the arguments, inline secrets included.
            return new McpToolCallResult(false, "{}", $"Invalid arguments for admin tool '{toolName}'.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Fixed text: store, vault and repository errors can carry connection strings, secret references or internal names.
            return new McpToolCallResult(false, "{}", $"Admin tool '{toolName}' failed.");
        }
    }

    /// <summary>The session principal (roles, groups and their resolution status), so the grant rules see the same caller as over REST.</summary>
    private static System.Security.Claims.ClaimsPrincipal Caller(McpSessionContext session) =>
        Autheris.Application.Mcp.Services.McpProtocolHandler.BuildPrincipalFromSession(session)!;

    /// <summary>Property names of the second, confirming call of a mutating admin tool; they are not part of the confirmed arguments.</summary>
    private sealed record ConfirmationArguments(string? PlanId, string? ConfirmationToken);

    // Canonical form of the typed arguments for the confirmation digest (declaration order, no indentation, case-sensitive names).
    private static readonly JsonSerializerOptions CanonicalJsonOptions = new()
    {
        WriteIndented = false
    };

    /// <summary>
    /// Two-phase confirmation of a mutating admin tool (ADR-03, the mechanism of <c>admin_apply_access</c>). Without <c>planId</c> and
    /// <c>confirmationToken</c> the call only plans the operation: the plan binds the tool and the SHA-256 digest of the canonical
    /// arguments and is answered with its planId (nothing is changed). The administrator confirms the plan with TOTP
    /// (<c>POST /api/v1/governance/plans/{planId}/confirm</c>) and repeats the call with the same arguments plus <c>planId</c> and
    /// <c>confirmationToken</c>; the token is verified and consumed once before the operation runs (null is returned then). Any
    /// mismatch throws <see cref="SecurityException"/>.
    /// </summary>
    private static async Task<McpToolCallResult?> RequireConfirmationAsync(
        string operation,
        string target,
        string canonicalArguments,
        string argumentsJson,
        string adminSid,
        McpSessionContext sessionContext,
        IAccessPlanningService planningService,
        CancellationToken ct)
    {
        var confirmation = JsonSerializer.Deserialize<ConfirmationArguments>(argumentsJson, JsonOptions);
        var digest = ArgumentsDigest(operation, canonicalArguments);
        var hasPlan = !string.IsNullOrWhiteSpace(confirmation?.PlanId);
        var hasToken = !string.IsNullOrWhiteSpace(confirmation?.ConfirmationToken);

        if (!hasPlan && !hasToken)
        {
            var plan = await planningService.PlanAdminOperationAsync(operation, target, digest, adminSid, ct).ConfigureAwait(false);
            if (plan is null)
            {
                // Fail closed: without a stored plan there is nothing the administrator could confirm.
                return new McpToolCallResult(false, "{}", $"Admin tool '{operation}' could not create a confirmation plan.");
            }

            return new McpToolCallResult(true, JsonSerializer.Serialize(new
            {
                status = "CONFIRMATION_REQUIRED",
                operation,
                target,
                planId = plan.PlanId,
                expiresAt = plan.ExpiresAt,
                nextStep = $"Confirm the plan with TOTP (POST /api/v1/governance/plans/{plan.PlanId}/confirm), then call '{operation}' again with the same arguments plus 'planId' and 'confirmationToken'."
            }, JsonOptions));
        }

        if (!hasPlan || !hasToken)
        {
            throw new SecurityException("Both 'planId' and 'confirmationToken' are required to apply a confirmed administrator operation.");
        }

        await planningService.ConsumeAdminOperationAsync(
            new AdminApplyAccessRequest(confirmation!.PlanId!, confirmation.ConfirmationToken!), operation, digest, adminSid, ct).ConfigureAwait(false);
        return null;
    }

    private static string ArgumentsDigest(string operation, string canonicalArguments) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(operation + "\n" + canonicalArguments)));

    private sealed record McpProtectionArguments(string? ProtectionClass = null, string? MaskCategory = null);

    // The wire members of REST PATCH catalog-settings plus ifMatch/dryRun and the confirmation properties. Unknown members are refused.
    private sealed record SetDatasetCatalogArguments(
        string? Dataset,
        IReadOnlyList<string>? Tags = null,
        IReadOnlyList<string>? AddTags = null,
        IReadOnlyList<string>? RemoveTags = null,
        string? MinGroupSize = null,
        bool? NonPersonal = null,
        bool? Hidden = null,
        IReadOnlyList<string>? HiddenColumns = null,
        bool? SamplesDisabled = null,
        string? State = null,
        string? StateReason = null,
        SetDatasetKeysDto? Keys = null,
        SetDatasetRequiredFiltersDto? RequiredFilters = null,
        McpProtectionArguments? Protection = null,
        string? IfMatch = null,
        bool? DryRun = null,
        string? PlanId = null,
        string? ConfirmationToken = null);

    /// <summary>
    /// The same service as REST and the manifest, called with the principal rebuilt from the session, so the tool cannot widen anything beyond what
    /// the session principal may do (decided by the service, not by this tool). There is no argument that selects inactive datasets.
    /// </summary>
    private static async Task<McpToolCallResult> SetDatasetCatalogAsync(
        string argumentsJson,
        McpSessionContext sessionContext,
        IAccessPlanningService planningService,
        Autheris.Application.Governance.Interfaces.IDatasetCatalogAdminService? datasetCatalog,
        CancellationToken ct)
    {
        if (datasetCatalog is null)
        {
            return new McpToolCallResult(false, "{}", "UNAVAILABLE");
        }

        var req = JsonSerializer.Deserialize<SetDatasetCatalogArguments>(argumentsJson, StrictJsonOptions)
            ?? throw new ArgumentException("Invalid arguments for admin_set_dataset_catalog.");
        var anyField = req.Tags is not null || req.AddTags is not null || req.RemoveTags is not null || req.MinGroupSize is not null ||
            req.NonPersonal is not null || req.Hidden is not null || req.HiddenColumns is not null || req.SamplesDisabled is not null ||
            req.State is not null || req.Keys is not null || req.RequiredFilters is not null || req.Protection is not null;
        if (!DatasetId.TryParse(req.Dataset, out _))
        {
            throw new ArgumentException("admin_set_dataset_catalog 'dataset' must be domain.schema.table.");
        }

        if (string.IsNullOrWhiteSpace(req.Dataset) || !anyField ||
            (req.StateReason is not null && req.State is null) ||
            (req.Tags is not null && (req.AddTags is not null || req.RemoveTags is not null)))
        {
            throw new ArgumentException("admin_set_dataset_catalog requires 'dataset' and at least one settings member.");
        }

        var dryRun = req.DryRun == true;
        var ifMatchMissing = string.IsNullOrWhiteSpace(req.IfMatch);
        var ifMatchValid = TryParseIfMatch(req.IfMatch, out var expected);
        if (!dryRun)
        {
            // Two-phase confirmation (ADR-03): the confirmed arguments are the edit itself, including ifMatch and dryRun, without the confirmation
            // properties. A simulation writes nothing, so it creates no plan that could be confirmed into a write.
            var pending = await RequireConfirmationAsync(
                SetDatasetCatalog,
                req.Dataset,
                JsonSerializer.Serialize(req with { PlanId = null, ConfirmationToken = null }, CanonicalJsonOptions),
                argumentsJson,
                sessionContext.UserSid ?? sessionContext.ServicePrincipalId,
                sessionContext,
                planningService,
                ct).ConfigureAwait(false);
            if (pending != null)
            {
                return pending;
            }
        }

        var principal = Caller(sessionContext);

        // A key payload with a bad direction keeps an empty placeholder, so the capability for the member is still decided before the refusal.
        DatasetKeyEdit? keys = null;
        var malformed = false;
        if (req.Keys is not null && !req.Keys.TryToEdit(out keys))
        {
            keys = new DatasetKeyEdit([], []);
            malformed = true;
        }

        Autheris.Application.Governance.Interfaces.DatasetProtectionEdit? protection = null;
        if (req.Protection is not null)
        {
            if (string.IsNullOrWhiteSpace(req.Protection.ProtectionClass))
            {
                protection = new Autheris.Application.Governance.Interfaces.DatasetProtectionEdit(null, req.Protection.MaskCategory);
            }
            else if (Autheris.Domain.Security.ProtectionClassExtensions.TryParse(req.Protection.ProtectionClass, out var parsedClass))
            {
                protection = new Autheris.Application.Governance.Interfaces.DatasetProtectionEdit(parsedClass, req.Protection.MaskCategory);
            }
            else
            {
                // An unknown class keeps a placeholder so the capability for the member is still decided before the refusal.
                protection = new Autheris.Application.Governance.Interfaces.DatasetProtectionEdit(null, null);
                malformed = true;
            }
        }

        var edit = new Autheris.Application.Governance.Interfaces.DatasetCatalogEdit(
            req.Tags, req.AddTags, req.RemoveTags, req.MinGroupSize, req.NonPersonal, req.Hidden, req.HiddenColumns, req.SamplesDisabled,
            req.State, req.StateReason, keys, req.RequiredFilters?.ToDomain(), protection)
        {
            // A missing ifMatch never matches: the service refuses it after authorization, as REST answers a missing If-Match with 428.
            IfMatch = ifMatchMissing ? NeverMatchingPrecondition : expected,
            IfMatchMalformed = !ifMatchValid,
            Malformed = malformed
        };
        var result = await datasetCatalog.ApplyAsync(principal, req.Dataset, edit, "mcp", ct, dryRun).ConfigureAwait(false);
        if (!result.IsSuccess)
        {
            var code = result.Outcome switch
            {
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Forbidden =>
                    result.RequiredPolicy is { } policy ? $"FORBIDDEN (requiredPolicy: {policy})" : "FORBIDDEN",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidTag => "INVALID_TAG",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.TagLimitExceeded => "TAG_LIMIT_EXCEEDED",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidColumns => "INVALID_COLUMNS",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidRequest => "INVALID_REQUEST",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.InvalidKeyDefinition => "INVALID_KEY_DEFINITION",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.PreconditionFailed => ifMatchMissing ? "PRECONDITION_REQUIRED" : "PRECONDITION_FAILED",
                Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Unavailable => "UNAVAILABLE",
                _ => "NOT_FOUND"
            };
            return new McpToolCallResult(false, "{}", code);
        }

        var settings = result.Settings!;

        // The structural members go only to a session whose principal holds governance capacity, as on REST.
        var snapshot = result.StructuralVisible ? result.Snapshot : null;
        var response = new Dictionary<string, object?>
        {
            ["datasetId"] = result.Table!.Value.ToString(),
            ["changed"] = result.Outcome == Autheris.Application.Governance.Interfaces.DatasetCatalogOutcome.Applied,
            ["dryRun"] = dryRun,
            ["tags"] = settings.Tags.OrderBy(t => t.Tag, StringComparer.Ordinal).Select(t => new { tag = t.Tag, source = t.Source == DatasetTagSource.Dbt ? "dbt" : "admin" }),
            ["discoveryHidden"] = settings.DiscoveryHidden
        };
        if (result.ETag is not null)
        {
            response["etag"] = $"\"{result.ETag}\"";
        }

        if (result.Protection is { } protectionOutcome)
        {
            response["protection"] = new
            {
                outcome = protectionOutcome.Outcome.ToWire(),
                tableClass = protectionOutcome.Effective.TableClass.ToCanonicalName(),
                tableMaskCategory = protectionOutcome.Effective.TableMaskCategory,
                looserThanContainer = protectionOutcome.LooserThanContainer,
                keptColumns = protectionOutcome.KeptColumns
            };
        }

        if (snapshot is not null)
        {
            AddStructure(response, snapshot);
        }

        return new McpToolCallResult(true, JsonSerializer.Serialize(response, JsonOptions));
    }

    private static void AddStructure(Dictionary<string, object?> response, DatasetSettingsSnapshot snapshot)
    {
        response["state"] = snapshot.State;
        response["keys"] = DatasetSettingsView.Keys(snapshot.Keys);
        response["requiredFilters"] = new
        {
            requiredFilterColumns = snapshot.RequiredFilters.Columns,
            requiredFilterColumnGroups = snapshot.RequiredFilters.Groups
        };
        if (Autheris.Application.Catalog.Services.CatalogImportHold.HoldsOrNull(snapshot.Target?.Table) is { } held)
        {
            response["hiddenByImport"] = held;
        }
    }

    /// <summary>A precondition list that matches no entity tag (an entity tag is never empty).</summary>
    private static readonly IReadOnlyList<string> NeverMatchingPrecondition = [string.Empty];

    /// <summary>
    /// Parses the <c>ifMatch</c> argument into strong entity tags (weak prefix tolerated, <c>*</c> allowed), the same grammar as the REST header.
    /// Absent or blank yields no list (the caller treats it as missing); anything else that does not parse is reported as malformed (answered after
    /// authorization).
    /// </summary>
    private static bool TryParseIfMatch(string? raw, out IReadOnlyList<string>? tags)
    {
        tags = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        const int maxLength = 2048, maxTags = 16, maxTagLength = 128;
        var trimmed = raw.Trim();
        if (trimmed.Length > maxLength)
        {
            return false;
        }

        if (trimmed == Autheris.Application.Common.EntityTagMatch.Any)
        {
            tags = [Autheris.Application.Common.EntityTagMatch.Any];
            return true;
        }

        var parts = trimmed.Split(',');
        if (parts.Length > maxTags)
        {
            return false;
        }

        var list = new List<string>(parts.Length);
        foreach (var part in parts)
        {
            var tag = part.Trim();
            if (tag.StartsWith("W/", StringComparison.Ordinal))
            {
                tag = tag[2..];
            }

            if (tag.Length < 3 || tag[0] != '"' || tag[^1] != '"' || tag.Length - 2 > maxTagLength)
            {
                return false;
            }

            foreach (var c in tag.AsSpan(1, tag.Length - 2))
            {
                if (!(c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-'))
                {
                    return false;
                }
            }

            list.Add(tag[1..^1]);
        }

        tags = list;
        return true;
    }
}

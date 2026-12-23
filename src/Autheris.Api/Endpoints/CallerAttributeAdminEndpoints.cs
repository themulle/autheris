namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Endpoints.Support;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Catalog.External;
using Autheris.Application.Common;
using Autheris.Application.Governance.SingleApproval;
using Autheris.Application.Identity.Attributes;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Application.Security;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Caller attributes (129 A-7, A-11): administration API under<c>/api/v1/governance/caller-attributes</c>. A write
/// (save or delete) takes effect at once and returns the applied state; GovernanceAdmin or CallerAttributeApprover writes (an attribute-table
/// or service-set change needs the approver role, BC-129-03); the simulation needs GovernanceAdmin or FilterAdmin, and revealing values the
/// CallerAttributeInspector role. Every response omits attribute values.
/// </summary>
public static class CallerAttributeAdminEndpoints
{
    internal const string ListRouteId = "governance.caller-attributes.list";

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public static IEndpointRouteBuilder MapCallerAttributeAdminEndpoints(this IEndpointRouteBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var group = app.MapGroup("/api/v1/governance/caller-attributes")
            .WithAudit(AuditLevel.Full, AuditEventTypes.AuditConfigChanged);

        group.MapGet("", (HttpContext context, CallerAttributeAdministrationService service) => ListAsync(context, service))
            .RequireAuthorization(GatewayPolicies.CallerAttributeRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapPut("/{name}", (string name, HttpContext context, CallerAttributeAdministrationService service) => PutDefinitionAsync(name, context, service))
            .RequireAuthorization(GatewayPolicies.CallerAttributeApprove)
            .WithIfMatch();
        group.MapDelete("/{name}", (string name, HttpContext context, CallerAttributeAdministrationService service) => DeleteDefinitionAsync(name, context, service))
            .RequireAuthorization(GatewayPolicies.CallerAttributeApprove);
        group.MapGet("/service-sets", (HttpContext context, CallerAttributeAdministrationService service) => ListServiceSetsAsync(context, service))
            .RequireAuthorization(GatewayPolicies.CallerAttributeRead)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        group.MapPut("/service-sets", (HttpContext context, CallerAttributeAdministrationService service) => PutServiceSetAsync(context, service))
            .RequireAuthorization(GatewayPolicies.CallerAttributeApprove)
            .WithIfMatch();
        group.MapPost("/simulate", (HttpContext context, CallerAttributeSimulationService simulation) => SimulateAsync(context, simulation))
            .RequireAuthorization(GatewayPolicies.CallerAttributeSimulate)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CallerAttributeSimulationRead);
        return app;
    }

    // ---- definitions -----------------------------------------------------------------------------------------------------------------

    internal static async Task<IResult> ListAsync(HttpContext context, CallerAttributeAdministrationService service)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!CanRead(security))
        {
            return Forbidden(context);
        }

        if (!InMemoryListPaging.TryRead(context, ListRouteId, out var paging, out var pagingProblem))
        {
            return pagingProblem!;
        }

        var snapshot = await service.GetSnapshotAsync(context.RequestAborted).ConfigureAwait(false);
        var visible = snapshot.Attributes.ToList();
        if (InMemoryListPaging.CheckCeiling(context, visible.Count) is { } tooLarge)
        {
            return tooLarge;
        }

        var page = paging!.Slice(
            visible,
            static a => a.Definition.Name,
            static a => (object)new
            {
                name = a.Definition.Name,
                status = a.Definition.Status.ToWire(),
                hash = a.DefinitionHash,
                value_type = a.Definition.ValueType.ToWire(),
                cardinality = a.Definition.Cardinality.ToWire(),
                max_values = a.Definition.MaxValues,
                ttl_seconds = a.Definition.TtlSeconds,
                provider = new { kind = a.Definition.Provider.Kind, config = a.Definition.Provider.Config },
                created_by = a.CreatedBy,
                approved_by = a.ApprovedBy
            },
            withTotal: true);
        return Results.Ok(new CallerAttributeListPage(page.Items, page.NextCursor, page.TotalCount, snapshot.Generation));
    }

    internal static Task<IResult> PutDefinitionAsync(string name, HttpContext context, CallerAttributeAdministrationService service) =>
        ExecuteAsync(context, ControlPlanePrivileges.MayChangeCallerAttributes, async (security, actor) =>
        {
            if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
            {
                return dryRunError!;
            }

            var body = await ReadAsync<DefinitionBody>(context).ConfigureAwait(false);

            if (!IfMatchPrecondition.TryRead(context, required: true, out var expected, out var preconditionError))
            {
                return preconditionError!;
            }

            var definition = body.ToModel(name);
            DryRunQuery.MarkAudit(context, dryRun);
            await service.SaveDefinitionAsync(definition, actor, expected, dryRun, context.RequestAborted).ConfigureAwait(false);
            var hash = definition.ComputeDefinitionHash();
            context.Response.Headers.ETag = IfMatchPrecondition.ToETag(hash);
            var report = await BuildSourceConsentReportAsync(context, definition).ConfigureAwait(false);
            return report.ActiveConsents == 0
                ? Results.Ok(new { name, status = ApiStatusValues.Active, hash })
                : Results.Ok(new { name, status = ApiStatusValues.Active, hash, consentsOnSourceTable = report.ActiveConsents, moreConsentsOnSourceTable = report.MoreConsents });
        });

    /// <summary>The consents that exist on the table the saved definition reads; none when they cannot be listed.</summary>
    private static async Task<AttributeSourceConsentReport> BuildSourceConsentReportAsync(HttpContext context, CallerAttributeDefinition definition)
    {
        var consents = context.RequestServices.GetService<Autheris.Application.Common.Interfaces.IConsentRepository>();
        var options = context.RequestServices.GetService<Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>>()?.Value.CallerAttributes;
        if (consents is null || options is null)
        {
            return AttributeSourceConsentReport.None;
        }

        try
        {
            return await AttributeSourceConsentReport.BuildAsync(definition, options, consents, context.RequestAborted).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The report is advisory: a listing failure never turns a committed save into an error.
            return AttributeSourceConsentReport.None;
        }
    }

    internal static Task<IResult> DeleteDefinitionAsync(string name, HttpContext context, CallerAttributeAdministrationService service) =>
        ExecuteAsync(context, ControlPlanePrivileges.MayChangeCallerAttributes, async (security, actor) =>
        {
            await service.DeleteDefinitionAsync(name, actor, context.RequestAborted).ConfigureAwait(false);
            return Results.Ok(new { name, status = ApiStatusValues.Deleted });
        });

    // ---- service sets ----------------------------------------------------------------------------------------------------------------

    internal static async Task<IResult> ListServiceSetsAsync(HttpContext context, CallerAttributeAdministrationService service)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!CanRead(security))
        {
            return Forbidden(context);
        }

        var snapshot = await service.GetSnapshotAsync(context.RequestAborted).ConfigureAwait(false);
        return Results.Ok(new
        {
            service_sets = snapshot.ServiceSets.Select(s => new
            {
                application_id = s.Set.ApplicationId,
                attribute = s.Set.AttributeName,
                status = s.Set.Status.ToWire(),
                hash = s.Set.ComputeValuesHash(),
                value_count = s.Set.Values.Count,
                created_by = s.CreatedBy,
                approved_by = s.ApprovedBy
            })
        });
    }

    internal static Task<IResult> PutServiceSetAsync(HttpContext context, CallerAttributeAdministrationService service) =>
        ExecuteAsync(context, ControlPlanePrivileges.MayChangeCallerAttributes, async (security, actor) =>
        {
            if (!DryRunQuery.TryRead(context, out var dryRun, out var dryRunError))
            {
                return dryRunError!;
            }

            var body = await ReadAsync<ServiceSetBody>(context).ConfigureAwait(false);

            if (!IfMatchPrecondition.TryRead(context, required: true, out var expected, out var preconditionError))
            {
                return preconditionError!;
            }

            DryRunQuery.MarkAudit(context, dryRun);
            await service.SaveServiceSetAsync(body.ApplicationId ?? string.Empty, body.Attribute ?? string.Empty, body.Values ?? [], actor, expected, dryRun, context.RequestAborted).ConfigureAwait(false);
            var applied = new ServiceAttributeSet(Guid.Empty, CallerAttributeNameRules.CanonicalApplicationId(body.ApplicationId ?? string.Empty), body.Attribute ?? string.Empty, body.Values ?? [], FilterApprovalStatus.Active);
            var setHash = applied.ComputeValuesHash();
            context.Response.Headers.ETag = IfMatchPrecondition.ToETag(setHash);
            return Results.Ok(new { status = ApiStatusValues.Active, hash = setHash });
        });

    // ---- simulation ------------------------------------------------------------------------------------------------------------------

    internal static async Task<IResult> SimulateAsync(HttpContext context, CallerAttributeSimulationService simulation)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!ControlPlanePrivileges.MaySimulateCallerAttributes(security))
        {
            return Forbidden(context);
        }

        try
        {
            var body = await ReadAsync<SimulationBody>(context).ConfigureAwait(false);

            SubjectKeyKind? kind = null;
            if (!string.IsNullOrWhiteSpace(body.KeyKind))
            {
                if (!Enum.TryParse<SubjectKeyKind>(body.KeyKind, ignoreCase: true, out var parsed) || !Enum.IsDefined(parsed))
                {
                    throw new ArgumentException("The subject key kind is not valid.");
                }

                kind = parsed;
            }

            var items = await simulation.SimulateAsync(
                new CallerAttributeSimulationRequest(kind, body.KeyValue, body.Issuer, body.ApplicationId, body.Attributes ?? [], body.Reveal, body.Reason),
                security.UserSid.Value,
                ControlPlanePrivileges.MayRevealSimulatedCallerAttributes(security),
                context.RequestAborted).ConfigureAwait(false);
            return Results.Ok(new
            {
                attributes = items.Select(i => new
                {
                    attribute = i.Attribute,
                    outcome = i.Outcome.ToWire(),
                    reason = i.ReasonCode,
                    count = i.Count,
                    value_hashes = i.ValueHashes,
                    values = i.Values
                })
            });
        }
        catch (CallerAttributeSimulationException ex)
        {
            int status = ex.Code switch
            {
                "RateLimited" => StatusCodes.Status429TooManyRequests,
                "RevealRoleRequired" => StatusCodes.Status403Forbidden,
                _ => StatusCodes.Status400BadRequest
            };
            return SafeErrorResults.Problem(status, "CALLER_ATTRIBUTE_SIMULATION_" + ex.Code.ToUpperInvariant(), "The simulation was refused.", context);
        }
        catch (Exception ex) when (ex is ArgumentException or JsonException)
        {
            SafeErrorResults.LogFailure(context, ex, "CALLER_ATTRIBUTE_INVALID_REQUEST");
            return SafeErrorResults.BadRequest("CALLER_ATTRIBUTE_INVALID_REQUEST", "The request is invalid.", context);
        }
    }

    // ---- plumbing --------------------------------------------------------------------------------------------------------------------

    private static bool CanRead(SecurityPrincipalContext security) => ControlPlanePrivileges.MayReadCallerAttributes(security);

    private static async Task<IResult> ExecuteAsync(
        HttpContext context, Func<SecurityPrincipalContext, bool> privilege, Func<SecurityPrincipalContext, CallerAttributeActor, Task<IResult>> action)
    {
        var security = EndpointSecurity.GetSecurityContext(context);
        if (!privilege(security))
        {
            var audit = context.RequestServices.GetRequiredService<Autheris.Application.Audit.IAuditWriter>();
            await audit.RecordRequiredAsync(new AuditLogEntry
            {
                EventType = "CALLER_ATTRIBUTE_ADMIN_DENIED",
                TargetTable = context.Request.Path.Value ?? "caller_attribute",
                ActorSid = security.UserSid,
                Decision = "DENY",
                DetailsJson = JsonSerializer.Serialize(new { error = "Forbidden: missing required role" }),
                OccurredAt = DateTimeOffset.UtcNow
            }, context.RequestAborted).ConfigureAwait(false);
            return Forbidden(context);
        }

        if (string.IsNullOrWhiteSpace(security.UserSid.Value))
        {
            return Forbidden(context);
        }

        // Every identifier form of the caller (subject key, app/client ids, UPN, mail, object id) and the caller's groups feed the self-widening check.
        var identifiers = context.User.GetUserIdentifiers();
        identifiers.Add(security.UserSid.Value);
        AddApplicationIdentifiers(identifiers, context.User, security.UserSid.Value);
        var actor = new CallerAttributeActor(
            security.UserSid.Value,
            ControlPlanePrivileges.IsCallerAttributeApprover(security),
            identifiers,
            security.GroupSids.Select(g => g.Value).ToArray());
        try
        {
            return await action(security, actor).ConfigureAwait(false);
        }
        catch (ResourcePreconditionFailedException)
        {
            return IfMatchPrecondition.Failed(context);
        }
        catch (CallerAttributeAdminException ex)
        {
            int status = ex.Code switch
            {
                nameof(CallerAttributeChangeResult.NotFound) => StatusCodes.Status404NotFound,
                "ApproverRoleRequired" or "SelfWidening" => StatusCodes.Status403Forbidden,
                _ => StatusCodes.Status400BadRequest
            };
            return SafeErrorResults.Problem(status, "CALLER_ATTRIBUTE_" + ex.Code.ToUpperInvariant(), "The caller attribute change was refused.", context);
        }
        catch (SingleApprovalRefusedException ex)
        {
            int status = ex.Code == "AuditFailed" ? StatusCodes.Status503ServiceUnavailable : StatusCodes.Status403Forbidden;
            return SafeErrorResults.Problem(status, "CALLER_ATTRIBUTE_" + ex.Code.ToUpperInvariant(), "The caller attribute change was refused.", context);
        }
        catch (Exception ex) when (ex is ArgumentException or JsonException or FormatException)
        {
            SafeErrorResults.LogFailure(context, ex, "CALLER_ATTRIBUTE_INVALID_REQUEST");
            return SafeErrorResults.BadRequest("CALLER_ATTRIBUTE_INVALID_REQUEST", "The request is invalid.", context);
        }
    }

    private static readonly string[] AppIdClaimTypes = ["appid", "azp", "client_id"];

    private static void AddApplicationIdentifiers(
        HashSet<string> identifiers, System.Security.Claims.ClaimsPrincipal principal, string userSid)
    {
        static void AddId(HashSet<string> set, string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return;
            }

            var trimmed = value.Trim();
            set.Add(trimmed);
            set.Add(CallerAttributeNameRules.CanonicalApplicationId(trimmed));
        }

        static void AddRealmSuffix(HashSet<string> set, string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                return;
            }

            var pipe = raw.IndexOf('|', StringComparison.Ordinal);
            if (pipe >= 0 && pipe + 1 < raw.Length)
            {
                AddId(set, raw[(pipe + 1)..]);
            }
        }

        AddId(identifiers, AppOnlyPrincipal.GetClientId(principal));
        foreach (var type in AppIdClaimTypes)
        {
            foreach (var claim in principal.FindAll(type))
            {
                AddId(identifiers, claim.Value);
            }
        }

        AddRealmSuffix(identifiers, userSid);
        foreach (var claim in principal.FindAll(System.Security.Claims.ClaimTypes.PrimarySid))
        {
            AddRealmSuffix(identifiers, claim.Value);
        }
    }

    private static async Task<T> ReadAsync<T>(HttpContext context) =>
        await JsonSerializer.DeserializeAsync<T>(context.Request.Body, JsonOptions, context.RequestAborted).ConfigureAwait(false)
        ?? throw new ArgumentException("The request body is empty.");

    private static IResult Forbidden(HttpContext context) => ApiProblems.Forbidden(httpContext: context);

    private sealed class DefinitionBody
    {

        [JsonPropertyName("value_type")] public string? ValueType { get; set; }

        [JsonPropertyName("cardinality")] public string? Cardinality { get; set; }

        [JsonPropertyName("max_values")] public int? MaxValues { get; set; }

        [JsonPropertyName("ttl_seconds")] public int? TtlSeconds { get; set; }

        [JsonPropertyName("provider")] public ProviderBody? Provider { get; set; }

        [JsonPropertyName("description")] public string? Description { get; set; }

        public CallerAttributeDefinition ToModel(string name)
        {
            if (!Enum.TryParse<CallerAttributeType>(ValueType, ignoreCase: true, out var type) || !Enum.IsDefined(type))
            {
                throw new ArgumentException("The value type is not valid (Text, Whole, Number, Flag, Uuid).");
            }

            var cardinality = CallerAttributeCardinality.Scalar;
            if (!string.IsNullOrWhiteSpace(Cardinality) && (!Enum.TryParse(Cardinality, ignoreCase: true, out cardinality) || !Enum.IsDefined(cardinality)))
            {
                throw new ArgumentException("The cardinality is not valid (Scalar, List).");
            }

            if (Provider is null || string.IsNullOrWhiteSpace(Provider.Kind))
            {
                throw new ArgumentException("The provider kind is required.");
            }

            return new CallerAttributeDefinition(
                Guid.NewGuid(), name, type, cardinality,
                MaxValues ?? (cardinality == CallerAttributeCardinality.Scalar ? 1 : CallerAttributeDefinition.DefaultMaxValues),
                TtlSeconds ?? CallerAttributeDefinition.DefaultTtlSeconds,
                new CallerAttributeProviderBinding(Provider.Kind, new Dictionary<string, string>(Provider.Config ?? [], StringComparer.Ordinal)),
                Description, FilterApprovalStatus.Active);
        }
    }

    private sealed class ProviderBody
    {
        [JsonPropertyName("kind")] public string? Kind { get; set; }

        [JsonPropertyName("config")] public Dictionary<string, string>? Config { get; set; }
    }

    private sealed class ServiceSetBody
    {

        [JsonPropertyName("application_id")] public string? ApplicationId { get; set; }

        [JsonPropertyName("attribute")] public string? Attribute { get; set; }

        [JsonPropertyName("values")] public List<string>? Values { get; set; }

    }

    private sealed class SimulationBody
    {

        [JsonPropertyName("key_kind")] public string? KeyKind { get; set; }

        [JsonPropertyName("key_value")] public string? KeyValue { get; set; }

        [JsonPropertyName("issuer")] public string? Issuer { get; set; }

        [JsonPropertyName("application_id")] public string? ApplicationId { get; set; }

        [JsonPropertyName("attributes")] public List<string>? Attributes { get; set; }

        [JsonPropertyName("reveal")] public bool Reveal { get; set; }

        [JsonPropertyName("reason")] public string? Reason { get; set; }
    }
}

namespace Autheris.Api.Endpoints;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Audit;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

public static partial class ConsentApiEndpoints
{
    private static void MapSelfGrantEndpoints(RouteGroupBuilder group)
    {
        group.MapPost("/self-grants", CreateSelfGrantAsync)
            .RequireAuthorization(GatewayPolicies.ItAdmin)
            .WithAudit(AuditLevel.Full, AuditEventTypes.SelfGrant);

        group.MapPost("/grants/{id:guid}/renew", RenewGrantAsync)
            .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
            .WithAudit(AuditLevel.Full, AuditEventTypes.GrantRenewed);
    }

    internal static async Task<IResult> RenewGrantAsync(
        Guid id,
        RenewGrantRequestBody? body,
        HttpContext context,
        [FromServices] PermissionRequestEngine engine,
        CancellationToken ct = default)
    {
        if (body is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Request body is required.", context);
        }

        if (context.User.IsReadOnly() || ExternalApiPermissions.IsServicePrincipal(context.User))
        {
            return ApiProblems.Forbidden(
                ConsentDecisionErrorCodes.DecisionNotPermitted,
                "Service principals and read-only tokens cannot renew grants.",
                context);
        }

        var renewer = context.GetSecurityContext();
        if (!renewer.IsAuthenticated || string.IsNullOrWhiteSpace(renewer.UserSid.Value))
        {
            return ApiProblems.Forbidden(ConsentDecisionErrorCodes.DecisionNotPermitted, "Authenticated user SID is required.", context);
        }

        try
        {
            var result = await engine.RenewGrantAsync(new GrantRenewalCommand(id, renewer, body.ValidTo, body.Justification), ct).ConfigureAwait(false);
            return Results.Ok(new
            {
                grantId = result.Renewed.Id,
                previousGrantId = result.PreviousConsentId,
                validTo = result.Renewed.ValidTo,
                renewalCount = result.Renewed.RenewalCount
            });
        }
        catch (ConsentDecisionException ex)
        {
            var detail = ex.StatusCode switch
            {
                StatusCodes.Status403Forbidden => "Grant renewal is not permitted.",
                StatusCodes.Status404NotFound => "Grant was not found.",
                StatusCodes.Status409Conflict => "Grant cannot be renewed in its current state.",
                _ => "Grant renewal request is invalid."
            };
            return ApiProblems.Problem(ex.StatusCode, ex.ErrorCode, detail, context);
        }
    }

    internal static async Task<IResult> CreateSelfGrantAsync(
        SelfGrantRequestBody? body,
        HttpContext context,
        [FromServices] SelfGrantService selfGrantService,
        CancellationToken ct = default)
    {
        if (body is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Request body is required.", context);
        }

        if (context.User.IsReadOnly() || ExternalApiPermissions.IsServicePrincipal(context.User))
        {
            return ApiProblems.Forbidden(
                ConsentDecisionErrorCodes.DecisionNotPermitted,
                "Service principals and read-only tokens cannot create self-grants.",
                context);
        }

        var actor = context.GetSecurityContext();
        if (!actor.IsAuthenticated || string.IsNullOrWhiteSpace(actor.UserSid.Value))
        {
            return ApiProblems.Forbidden(ConsentDecisionErrorCodes.DecisionNotPermitted, "Authenticated user SID is required.", context);
        }

        if (!TryParseSelfGrantKind(body.Kind, out var kind))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported kind; expected 'DATA' or 'UNMASK'.", context);
        }

        if (!TryResolveGrantee(body.GranteeRef, actor.UserSid.Value, out var granteeType, out var granteeId, out _))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Unsupported grantee type.", context);
        }

        if (!body.ValidTo.HasValue)
        {
            return ApiProblems.Problem(StatusCodes.Status422UnprocessableEntity, Autheris.Application.Governance.Grants.GrantErrorCodes.EndDateRequired, "A finite validTo is required.", context);
        }

        var domain = body.Domain;
        var schema = body.Schema;
        var tableName = body.TableName;
        if (string.IsNullOrWhiteSpace(domain) && string.IsNullOrWhiteSpace(schema) && string.IsNullOrWhiteSpace(tableName) && !string.IsNullOrWhiteSpace(body.ObjectId))
        {
            var parts = body.ObjectId.Trim().Split('.', 3, StringSplitOptions.TrimEntries);
            if (parts.Length == 3)
            {
                (domain, schema, tableName) = (parts[0], parts[1], parts[2]);
            }
        }

        if (!TableIdentifier.TryCreate(domain ?? string.Empty, schema ?? string.Empty, tableName ?? string.Empty, out var table))
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "A table target is required.", context);
        }

        var command = new SelfGrantCommand(
            actor,
            kind,
            PermissionTarget.ForTable(table, body.Columns),
            granteeType,
            granteeId,
            body.ValidTo.Value,
            body.Justification ?? string.Empty);

        try
        {
            var result = await selfGrantService.SelfGrantAsync(command, ct).ConfigureAwait(false);
            return Results.Ok(new
            {
                requestId = result.Request.Id,
                status = result.Request.Status,
                grantId = result.PrimaryGrant?.GrantId
            });
        }
        catch (ConsentDecisionException ex)
        {
            var detail = ex.StatusCode switch
            {
                StatusCodes.Status403Forbidden => "Self-grant is not permitted.",
                StatusCodes.Status404NotFound => "Target was not found.",
                StatusCodes.Status409Conflict => "Self-grant could not be completed.",
                _ => "Self-grant request is invalid."
            };
            return ApiProblems.Problem(ex.StatusCode, ex.ErrorCode, detail, context);
        }
    }

    private static bool TryParseSelfGrantKind(string? value, out PermissionKind kind)
    {
        kind = PermissionKind.Data;
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        return EnumWireFormat.TryParse(value, out kind) && kind is (PermissionKind.Data or PermissionKind.Unmask);
    }
}

/// <summary>
/// Self-grant request body. Deliberately has no self-grant flag; the service decides from identity and ownership facts.
/// </summary>
public sealed record SelfGrantRequestBody(
    string? Domain = null,
    string? Schema = null,
    string? TableName = null,
    string? ObjectId = null,
    IReadOnlyList<string>? Columns = null,
    string? Kind = null,
    GranteeRefDto? GranteeRef = null,
    DateTimeOffset? ValidTo = null,
    string? Justification = null);

/// <summary>Grant renewal body: a new end date and a fresh justification.</summary>
public sealed record RenewGrantRequestBody(DateTimeOffset? ValidTo = null, string? Justification = null);

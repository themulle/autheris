namespace Autheris.Api.Endpoints;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Errors;
using Autheris.Api.Security;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Common;
using Autheris.Domain.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public static partial class ConsentWorkflowAdminEndpoints
{
    internal static async Task<IResult> ExportGrantRecordAsync(
        Guid grantId,
        HttpContext context,
        IGrantRecordExportService exportService,
        CancellationToken ct = default)
    {
        if (!TryAuthorizeGrantRecordCaller(context, out var targetTenant, out var errorResult))
        {
            return errorResult!;
        }

        var bundle = await exportService.ExportForGrantAsync(targetTenant, grantId, ct).ConfigureAwait(false);
        return bundle is null
            ? ApiProblems.NotFound(ConsentDecisionErrorCodes.GrantNotFound, "Grant record was not found.", context)
            : Results.Ok(bundle);
    }

    internal static async Task<IResult> VerifyGrantRecordsAsync(
        GrantRecordVerifyRequest? body,
        HttpContext context,
        IGrantRecordExportService exportService,
        CancellationToken ct = default)
    {
        if (!TryAuthorizeGrantRecordCaller(context, out var targetTenant, out var errorResult))
        {
            return errorResult!;
        }

        if (body is null)
        {
            return ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "Verification request body is required.", context);
        }

        var result = await exportService.VerifyAsync(targetTenant, body, ct).ConfigureAwait(false);
        return result is null
            ? ApiProblems.NotFound(ConsentDecisionErrorCodes.GrantNotFound, "Grant record was not found.", context)
            : Results.Ok(result);
    }

    private static bool TryAuthorizeGrantRecordCaller(
        HttpContext context,
        out TenantId targetTenant,
        out IResult? errorResult)
    {
        targetTenant = default;

        if (context.User?.Identity?.IsAuthenticated != true)
        {
            errorResult = ApiProblems.Unauthorized(httpContext: context);
            return false;
        }

        if (!EndpointSecurity.IsCanonicalClusterAdmin(context.User) &&
            !GatewayPolicies.HasAnyRequestRole(context, [Autheris.Domain.Security.GatewayRole.GovernanceAdmin, Autheris.Domain.Security.GatewayRole.SecurityAuditor]))
        {
            errorResult = ApiProblems.Forbidden(
                ApiErrorCodes.AccessDenied,
                "Grant record export and verification require SecurityAuditor, GovernanceAdmin, TenantAdmin, or ClusterAdmin access.",
                context);
            return false;
        }

        targetTenant = EndpointSecurity.GetRequestTenant(context);
        errorResult = null;
        return true;
    }
}

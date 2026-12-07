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
        [FromQuery(Name = "tenantId")] string? tenantId = null,
        CancellationToken ct = default)
    {
        if (!TryAuthorizeGrantRecordCaller(context, tenantId, out var targetTenant, out var errorResult))
        {
            return errorResult!;
        }

        var bundle = await exportService.ExportForGrantAsync(targetTenant, grantId, ct).ConfigureAwait(false);
        return bundle is null
            ? ApiProblems.NotFound(ConsentDecisionErrorCodes.GrantNotFound, "Grant record was not found.", context)
            : Results.Ok(bundle);
    }

    private static bool TryAuthorizeGrantRecordCaller(
        HttpContext context,
        string? requestedTenantId,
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

        return TryResolveGrantRecordTenant(context, EndpointSecurity.GetRequestTenant(context), requestedTenantId, out targetTenant, out errorResult);
    }

    /// <summary>
    /// Tenant rule shared by the grant record routes: no tenant or the caller's own tenant resolves to the caller's tenant, an invalid value is
    /// a 400, a foreign tenant needs the canonical ClusterAdmin. The refusal text is fixed and carries no tenant value.
    /// </summary>
    internal static bool TryResolveGrantRecordTenant(
        HttpContext context,
        TenantId callerTenant,
        string? requestedTenantId,
        out TenantId targetTenant,
        out IResult? errorResult)
    {
        targetTenant = default;
        if (string.IsNullOrWhiteSpace(requestedTenantId))
        {
            targetTenant = callerTenant;
            errorResult = null;
            return true;
        }

        if (!TenantId.TryParse(requestedTenantId.Trim(), out var parsedTenant))
        {
            errorResult = ApiProblems.BadRequest(ApiErrorCodes.InvalidTenantId, "Invalid tenantId.", context);
            return false;
        }

        if (parsedTenant != callerTenant && !EndpointSecurity.IsCanonicalClusterAdmin(context.User))
        {
            errorResult = ApiProblems.Forbidden(
                ApiErrorCodes.CrossTenantAccessForbidden,
                "Cross-tenant grant record access requires ClusterAdmin.",
                context);
            return false;
        }

        targetTenant = parsedTenant;
        errorResult = null;
        return true;
    }
}

namespace Autheris.Api.Security;

using Autheris.Api.Errors;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Production authorization result handler: a policy denial of an authenticated caller becomes a governed
/// <c>application/problem+json</c> 403 that names only the endpoint policy; challenge and success keep the framework behavior.
/// </summary>
public sealed class GatewayAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
{
    private const string ForbiddenDetail = "Access to this resource is denied by gateway security policy.";

    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!authorizeResult.Forbidden || context.User.Identity?.IsAuthenticated != true)
        {
            return _default.HandleAsync(next, context, policy, authorizeResult);
        }

        if (context.Response.HasStarted)
        {
            return Task.CompletedTask;
        }

        IReadOnlyDictionary<string, object?>? ext = null;
        var names = RequiredPolicyNames(context);
        if (names.Length > 0)
        {
            ext = new Dictionary<string, object?> { ["requiredPolicy"] = string.Join(", ", names) };
        }

        return ApiProblems.WriteAsync(
            context,
            StatusCodes.Status403Forbidden,
            ApiErrorCodes.AccessDenied,
            ForbiddenDetail,
            context.RequestAborted,
            ext);
    }

    private static string[] RequiredPolicyNames(HttpContext context) =>
        context.GetEndpoint()?.Metadata
            .OfType<IAuthorizeData>()
            .Select(a => a.Policy)
            .Where(p => !string.IsNullOrEmpty(p))
            .Select(p => p!)
            .Distinct(StringComparer.Ordinal)
            .ToArray() ?? [];
}

namespace Autheris.Api.Endpoints;

using Autheris.Api.Errors;
using Autheris.Api.Security;
using Autheris.Application.ConsentRequests;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;

/// <summary>Caller rules the consent endpoints share: who may act on requests and grants, and the fixed text of a refused renewal.</summary>
internal static class ConsentCallerGuards
{
    /// <summary>Refuses read-only tokens and application principals: only a person acts on consent requests and grants.</summary>
    internal static IResult? RefuseApplicationCaller(HttpContext context, string action) =>
        context.User.IsReadOnly() || ExternalApiPermissions.IsServicePrincipal(context.User)
            ? ApiProblems.Forbidden(
                ConsentDecisionErrorCodes.DecisionNotPermitted,
                $"Service principals and read-only tokens cannot {action}.",
                context)
            : null;

    internal static string RenewalDetail(int statusCode) => statusCode switch
    {
        StatusCodes.Status403Forbidden => "Grant renewal is not permitted.",
        StatusCodes.Status404NotFound => "Grant was not found.",
        StatusCodes.Status409Conflict => "Grant cannot be renewed in its current state.",
        _ => "Grant renewal request is invalid."
    };
}

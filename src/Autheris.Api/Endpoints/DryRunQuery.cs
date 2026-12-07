namespace Autheris.Api.Endpoints;

using System;
using Autheris.Api.Errors;
using Autheris.Domain.Audit;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Strict reader for the <c>dryRun</c> query parameter. Only a single <c>true</c> or <c>false</c> (case-insensitive) is valid;
/// anything else is rejected so that a typo never turns a plan into an apply.
/// </summary>
internal static class DryRunQuery
{
    internal const string Name = "dryRun";

    internal static bool TryRead(HttpContext context, out bool dryRun, out IResult? error)
        => TryReadFlag(context, Name, out dryRun, out error);

    internal static bool TryReadFlag(HttpContext context, string name, out bool value, out IResult? error)
    {
        value = false;
        error = null;
        var values = context.Request.Query[name];
        if (values.Count == 0)
        {
            return true;
        }

        if (values.Count == 1)
        {
            var raw = values[0];
            if (string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase))
            {
                value = true;
                return true;
            }

            if (string.Equals(raw, "false", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        error = ApiProblems.BadRequest(ApiErrorCodes.BadRequest, $"{name} must be 'true' or 'false'.", context);
        return false;
    }

    internal static void MarkAudit(HttpContext context, bool dryRun)
    {
        if (dryRun)
        {
            context.Features.Get<AuditContext>()?.AdditionalDetails["dry_run"] = true;
        }
    }
}

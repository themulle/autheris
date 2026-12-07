namespace Autheris.Api.Endpoints.Approvals;

using System.Text.Json;
using Autheris.Api.Errors;
using Autheris.Domain.Audit;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;

/// <summary>Shared request handling of the decision sub-resources: bounded body, strict members, fixed client errors.</summary>
internal static class ApprovalDecisionRequest
{
    /// <summary>Upper bound of a decision body.</summary>
    public const int MaxBodyBytes = 16 * 1024;

    /// <summary>Longest accepted TOTP code (digits only).</summary>
    public const int MaxTotpLength = 10;

    private static readonly JsonSerializerOptions StrictOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
    };

    /// <summary>
    /// Reads the body after the caller has been authorized. A missing or malformed body, a body above the limit and any unknown
    /// member give one fixed client error; no part of the body is echoed.
    /// </summary>
    public static async Task<(T? Body, IResult? Error)> ReadAsync<T>(HttpContext context, CancellationToken ct)
        where T : class
    {
        var (json, tooLarge) = await Autheris.Api.Endpoints.EndpointSecurity.TryReadBodyAsync(
            context.Request, MaxBodyBytes, "The decision body exceeds the maximum allowed size (16 KB).", ct).ConfigureAwait(false);
        if (json == null)
        {
            return (null, tooLarge);
        }

        if (string.IsNullOrWhiteSpace(json))
        {
            return (null, BadRequest(context));
        }

        try
        {
            var body = JsonSerializer.Deserialize<T>(json, StrictOptions);
            return body is null ? (null, BadRequest(context)) : (body, null);
        }
        catch (JsonException)
        {
            return (null, BadRequest(context));
        }
    }

    /// <summary>Fixed 400 for an unusable decision body or action; never echoes the input.</summary>
    public static IResult BadRequest(HttpContext context) =>
        ApiProblems.BadRequest(ApiErrorCodes.BadRequest, "The decision request is invalid; the action must be APPROVE or REJECT.", context);

    /// <summary>Parses the action; returns the fixed 400 on failure.</summary>
    public static bool TryReadAction(HttpContext context, string? raw, out ApprovalAction action, out IResult? error)
    {
        if (ApprovalActions.TryRead(raw, out action))
        {
            error = null;
            return true;
        }

        error = BadRequest(context);
        return false;
    }

    /// <summary>A TOTP code is digits only and length capped; null/empty means "not supplied".</summary>
    public static bool IsAcceptableTotp(string? totp)
    {
        if (string.IsNullOrEmpty(totp))
        {
            return true;
        }

        if (totp.Length > MaxTotpLength)
        {
            return false;
        }

        foreach (var c in totp)
        {
            if (c is < '0' or > '9')
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Normalizes free text; false when it is too long or carries forbidden characters.</summary>
    public static bool TryNormalizeText(string? raw, int maxLength, out string? normalized)
    {
        var check = UntrustedText.Normalize(raw, maxLength, allowLineFeed: true);
        normalized = check.Value;
        return check.IsValid;
    }

    /// <summary>Sets the audit event type of this request (after authorization and a successful action parse).</summary>
    public static void SetAuditType(HttpContext context, string eventType) =>
        context.Features.Get<AuditContext>()?.Allow(eventType);
}

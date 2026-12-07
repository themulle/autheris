namespace Autheris.Api.Endpoints;

using System.Globalization;
using Autheris.Api.Endpoints.Approvals;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Api.Extensions;
using Autheris.Api.Security;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Audit;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

/// <summary>
/// The one approver inbox (<c>GET /api/v1/me/inbox</c>): every pending item the caller may decide, across consent requests, manifest proposals,
/// classification proposals, dbt proposals and HitL tickets. Each source applies the authorization of its own decision route.
/// </summary>
public static class ApprovalInboxEndpoints
{
    internal const string RouteId = "me.inbox";

    /// <summary>Items merged from all sources; five sources of at most <see cref="InboxSourceLimits.PerSourceCap"/> each.</summary>
    internal const int MergeCap = 5 * InboxSourceLimits.PerSourceCap;

    private const int MaxPositionLength = 200;
    private const string KindName = "kind";
    private const string CursorName = "cursor";
    private const string LimitName = "limit";

    public static IEndpointRouteBuilder MapApprovalInboxEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/me/inbox", GetInboxAsync)
            .WithName("GetMyApprovalInbox")
            .WithSummary("The items the caller may decide: consent requests, manifest, classification and dbt proposals and HitL tickets")
            .RequireAuthorization(GatewayPolicies.AuthenticatedCaller)
            .WithIngressTransport(DataSourceTransportFlags.Rest)
            .WithAudit(AuditLevel.Summarized, AuditEventTypes.CatalogRead);
        return app;
    }

    internal static async Task<IResult> GetInboxAsync(
        HttpContext context,
        [Microsoft.AspNetCore.Mvc.FromServices] IEnumerable<IApprovalInboxSource> sources,
        [Microsoft.AspNetCore.Mvc.FromServices] IRateLimiterService? rateLimiter = null,
        [Microsoft.AspNetCore.Mvc.FromServices] IOptions<GovernanceOptions>? governanceOptions = null,
        CancellationToken ct = default)
    {
        if (await ConsentApiEndpoints.EnforceRateLimitAsync(context, rateLimiter, governanceOptions, ConsentApiRateLimitBucket.Reads, ct).ConfigureAwait(false) is { } limited)
        {
            return limited;
        }

        if (!TryReadKind(context, out var kind, out var queryError))
        {
            return queryError!;
        }

        if (!PageRequestBinder.TryBind(context.Request, PagingLimits.Standard, out var page, out var pageError))
        {
            return pageError!;
        }

        if (!context.TryCreateBinding(RouteId, out var binding, out var bindingError))
        {
            return bindingError!;
        }

        if (!context.TryUnwrapCursor(page.Cursor, binding, out var position, out var cursorError))
        {
            return cursorError!;
        }

        InboxPosition? after = null;
        if (position is not null)
        {
            if (!InboxPosition.TryParse(position, out var parsed))
            {
                return ApiProblems.BadRequest(ApiErrorCodes.InvalidCursor, "The cursor is invalid.", context);
            }

            after = parsed;
        }

        if (ExternalApiPermissions.IsServicePrincipal(context.User))
        {
            // Decisions are made by people; an application identity has no inbox.
            return Results.Ok(new InboxPage([], null));
        }

        // A consent-only token is limited to the consent API, so the one inbox shows it the consent kind only.
        var consentOnly = context.User.IsConsentOnly();
        var merged = new List<InboxItemDto>();
        var truncated = new List<string>();
        try
        {
            foreach (var source in sources)
            {
                if ((kind is { } only && source.Kind != only) || (consentOnly && source.Kind != ApprovalKind.ConsentRequest))
                {
                    continue;
                }

                var result = await source.ListAsync(context, InboxSourceLimits.PerSourceCap, ct).ConfigureAwait(false);
                if (merged.Count + result.Items.Count > MergeCap)
                {
                    throw new InvalidOperationException("The inbox merge cap was exceeded.");
                }

                merged.AddRange(result.Items);
                if (result.Truncated)
                {
                    truncated.Add(ApprovalKinds.ToWire(source.Kind));
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Fail closed: a source that cannot answer never yields a silently partial inbox.
            context.RequestServices.GetService<ILoggerFactory>()?.CreateLogger(typeof(ApprovalInboxEndpoints))
                .LogWarning("An approval inbox source failed ({ExceptionType}).", ex.GetType().Name);
            return ApiProblems.ServiceUnavailable(detail: "The inbox is temporarily unavailable.", httpContext: context);
        }

        merged.Sort(static (a, b) => InboxPosition.Compare(a, b));
        var window = new List<InboxItemDto>(page.Limit);
        var hasMore = false;
        foreach (var item in merged)
        {
            if (after is { } cut && InboxPosition.Compare(item, cut) <= 0)
            {
                continue;
            }

            if (window.Count == page.Limit)
            {
                hasMore = true;
                break;
            }

            window.Add(item);
        }

        var next = hasMore ? context.WrapNextCursor(InboxPosition.Encode(window[^1]), binding) : null;
        truncated.Sort(StringComparer.Ordinal);
        return Results.Ok(new InboxPage(window, next, truncated.Count == 0 ? null : truncated));
    }

    /// <summary>Only <c>kind</c>, <c>cursor</c> and <c>limit</c> exist; any other key (including a tenant) and a repeated or unknown kind is a fixed 400.</summary>
    private static bool TryReadKind(HttpContext context, out ApprovalKind? kind, out IResult? problem)
    {
        kind = null;
        problem = null;
        var kindSeen = false;
        foreach (var key in context.Request.Query.Keys)
        {
            if (string.Equals(key, CursorName, StringComparison.OrdinalIgnoreCase) || string.Equals(key, LimitName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (PageRequestBinder.LegacyNames.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                continue; // refused by the paging binder with its own fixed message
            }

            if (!string.Equals(key, KindName, StringComparison.Ordinal))
            {
                problem = ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "A query parameter is not supported.", context);
                return false;
            }

            var values = context.Request.Query[key];
            if (kindSeen || values.Count != 1 || !ApprovalKinds.TryRead(values[0], out var parsed))
            {
                problem = ApiProblems.BadRequest(ApiErrorCodes.InvalidQuery, "The query parameter 'kind' is invalid.", context);
                return false;
            }

            kindSeen = true;
            kind = parsed;
        }

        return true;
    }

    /// <summary>Total order and continuation key of the inbox: <c>createdAt</c> descending, then kind and id ordinal ascending.</summary>
    private readonly record struct InboxPosition(long Ticks, string Kind, string Id)
    {
        public static int Compare(InboxItemDto a, InboxItemDto b) => Compare(Key(a), Key(b));

        public static int Compare(InboxItemDto item, InboxPosition cut) => Compare(Key(item), cut);

        public static int Compare(InboxPosition a, InboxPosition b)
        {
            var byTime = b.Ticks.CompareTo(a.Ticks);
            if (byTime != 0)
            {
                return byTime;
            }

            var byKind = string.CompareOrdinal(a.Kind, b.Kind);
            return byKind != 0 ? byKind : string.CompareOrdinal(a.Id, b.Id);
        }

        private static InboxPosition Key(InboxItemDto item) => new(item.CreatedAt.UtcTicks, item.Kind, item.Id);

        public static string Encode(InboxItemDto item) => string.Create(CultureInfo.InvariantCulture, $"{item.CreatedAt.UtcTicks}|{item.Kind}|{item.Id}");

        /// <summary>Strict parse of <c>ticks|kind|id</c>; an unknown kind or a malformed tick or id fails.</summary>
        public static bool TryParse(string position, out InboxPosition parsed)
        {
            parsed = default;
            if (position.Length is 0 or > MaxPositionLength)
            {
                return false;
            }

            var first = position.IndexOf('|', StringComparison.Ordinal);
            if (first <= 0)
            {
                return false;
            }

            var second = position.IndexOf('|', first + 1, StringComparison.Ordinal);
            if (second <= first + 1 || second == position.Length - 1)
            {
                return false;
            }

            var kind = position[(first + 1)..second];
            var id = position[(second + 1)..];
            if (!long.TryParse(position.AsSpan(0, first), NumberStyles.None, CultureInfo.InvariantCulture, out var ticks) ||
                ticks > DateTime.MaxValue.Ticks ||
                !ApprovalKinds.TryRead(kind, out _))
            {
                return false;
            }

            foreach (var c in id)
            {
                // Ids are GUIDs or HitL ticket ids: letters, digits and a few separators only.
                if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':'))
                {
                    return false;
                }
            }

            parsed = new InboxPosition(ticks, kind, id);
            return true;
        }
    }
}

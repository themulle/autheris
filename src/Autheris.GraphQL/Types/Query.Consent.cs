using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Paging;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using HotChocolate;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Autheris.GraphQL.Types;

public sealed partial class Query
{
    [GraphQLName("myAccess")]
    public async Task<EffectiveTableAccessDto> MyAccessAsync(
        string table,
        [Service] Autheris.Application.Governance.Interfaces.IEffectiveAccessExplanationService explanationService,
        [Service] IHttpContextAccessor httpContextAccessor,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal?.Identity?.IsAuthenticated != true)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required to query effective access.")
                .Build());
        }

        if (!DatasetId.TryParse(table, out var tableId))
        {
            throw InvalidTableArgument();
        }

        try
        {
            return await explanationService.ExplainMyAccessAsync(principal, tableId, ct).ConfigureAwait(false);
        }
        catch (Autheris.Application.Policy.Explain.DecisionTraceUnavailableException)
        {
            // Fixed answer: no partial data, no mechanism and no exception message.
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode(Autheris.Application.Mcp.Services.McpErrorCodes.ExplainTraceUnavailable)
                .SetMessage(Autheris.Application.Mcp.Services.McpErrorCodes.FixedMessage(Autheris.Application.Mcp.Services.McpErrorCodes.ExplainTraceUnavailable))
                .Build());
        }
    }

    /// <summary>Route ids of the cursor bindings; never equal to a REST route id, so cursors do not cross channels.</summary>
    private const string MyAccessRequestsRouteId = "graphql.myAccessRequests";

    private const string PendingApprovalsRouteId = "graphql.pendingApprovalsForMe";

    [GraphQLName("myAccessRequests")]
    public async Task<ConsentRequestsPage> MyAccessRequestsAsync(
        string? status = null,
        int? first = null,
        string? after = null,
        [Service] IConsentApprovalRepository approvalRepository = default!,
        [Service] IListCursorCodec cursorCodec = default!,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        [Service] IOptions<GatewayOptions>? gatewayOptions = null,
        CancellationToken ct = default)
    {
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal?.Identity?.IsAuthenticated != true)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required to view access requests.")
                .Build());
        }

        var (caller, callerId) = BuildGrantListCaller(principal, httpContextAccessor, resolverContext);
        var limit = ResolveFirst(first, gatewayOptions?.Value?.GraphQL);
        var binding = new ListCursorBinding(
            caller.Tenant.Value,
            callerId,
            MyAccessRequestsRouteId,
            ListCursorBinding.ComputeFilterHash([new KeyValuePair<string, string?>("status", status)]));
        var position = DecodePageCursor(cursorCodec, after, binding);
        if (limit == 0)
        {
            return new ConsentRequestsPage([], null);
        }

        // Store-side bounded page: the requester filter is the verified caller, never an argument.
        var page = await approvalRepository.QueryTenantConsentRequestsAsync(
            new ConsentRequestPageQuery(caller.Tenant, status, Cursor: position, Limit: limit, RequesterSid: callerId),
            ct).ConfigureAwait(false);

        return new ConsentRequestsPage(
            page.Items.Select(r => ToConsentRequestDto(r, null)).ToList(),
            page.NextCursor is { } next ? cursorCodec.Encode(next, binding) : null);
    }

    [GraphQLName("pendingApprovalsForMe")]
    public async Task<ConsentRequestsPage> PendingApprovalsForMeAsync(
        int? first = null,
        string? after = null,
        [Service] Autheris.Application.Governance.Requests.PermissionInboxService inbox = default!,
        [Service] IListCursorCodec cursorCodec = default!,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        [Service] Autheris.Application.Policy.Pdp.IGrantEffectPreview? effectPreview = null,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        [Service] IOptions<GatewayOptions>? gatewayOptions = null,
        CancellationToken ct = default)
    {
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal?.Identity?.IsAuthenticated != true)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required to view pending approvals.")
                .Build());
        }

        // Decisions are made by people: an application identity has no inbox (same as the REST inbox).
        if (Autheris.Application.Catalog.External.AppOnlyPrincipal.Is(principal))
        {
            return new ConsentRequestsPage([], null);
        }

        var (caller, callerId) = BuildGrantListCaller(principal, httpContextAccessor, resolverContext);
        var limit = ResolveFirst(first, gatewayOptions?.Value?.GraphQL);
        var binding = new ListCursorBinding(caller.Tenant.Value, callerId, PendingApprovalsRouteId, ListCursorBinding.ComputeFilterHash([]));
        var position = DecodePageCursor(cursorCodec, after, binding);
        if (limit == 0)
        {
            return new ConsentRequestsPage([], null);
        }

        // The same bounded, caller-scoped inbox read as GET /api/v1/me/inbox (its eligibility check is the authorization).
        Autheris.Application.Governance.Requests.PermissionInboxPage inboxPage;
        try
        {
            inboxPage = await inbox.GetInboxAsync(caller.Context, caller.Tenant, position, limit, ct).ConfigureAwait(false);
        }
        catch (ArgumentException)
        {
            throw InvalidCursor();
        }

        var requests = inboxPage.Items.Select(static i => i.Request).ToList();
        var previews = await Autheris.Application.ConsentRequests.ProfileAssignments.ApprovalEffectPreviewHelper
            .TryBuildBatchAsync(effectPreview, requests, caller.Context.UserSid, ct)
            .ConfigureAwait(false);

        var dtos = new List<ConsentRequestDto>(requests.Count);
        foreach (var r in requests)
        {
            previews.TryGetValue(r.Id, out var preview);
            dtos.Add(ToConsentRequestDto(r, preview));
        }

        return new ConsentRequestsPage(dtos, inboxPage.NextCursor is { } next ? cursorCodec.Encode(next, binding) : null);
    }

    private static string? DecodePageCursor(IListCursorCodec cursorCodec, string? after, ListCursorBinding binding)
    {
        if (after is null)
        {
            return null;
        }

        return cursorCodec.TryDecode(after, binding, out var position) ? position : throw InvalidCursor();
    }

    private static GraphQLException InvalidCursor() => new(ErrorBuilder.New()
        .SetCode("INVALID_CURSOR")
        .SetMessage("The cursor is invalid.")
        .Build());

    private static ConsentRequestDto ToConsentRequestDto(ConsentRequest r, ApprovalEffectPreviewDto? preview) => new()
    {
        Id = r.Id,
        TableIdentifier = r.TableIdentifier.ToString(),
        RequesterSid = r.RequesterSid.Value,
        RequestedGranteeType = r.RequestedGranteeType.ToString(),
        RequestedGranteeRef = r.RequestedGranteeRef,
        BusinessJustification = r.BusinessJustification,
        Status = r.Status,
        RequestedAt = r.RequestedAt,
        RequestedValidTo = r.RequestedValidTo,
        ContextJson = r.ContextJson,
        EffectPreview = preview
    };

    private static (int First, int Offset) ResolveBoundedPageArgs(int? first, int? offset, int defaultSize, int hardMaxSize, GraphQLOptions? gqlOptions)
    {
        int maxOffset = gqlOptions?.MaxAllowedOffset >= 0 ? gqlOptions.MaxAllowedOffset : 10_000;
        int effectiveOffset = offset ?? 0;
        if (effectiveOffset < 0 || effectiveOffset > maxOffset)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("BAD_REQUEST")
                .SetMessage($"Argument 'offset' must be between 0 and {maxOffset}.")
                .Build());
        }

        if (first < 0)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("BAD_REQUEST")
                .SetMessage("Argument 'first' must not be negative.")
                .Build());
        }

        int maxPageSize = Math.Min(
            hardMaxSize,
            gqlOptions?.MaxResponseRows is > 0 and var configured ? configured : hardMaxSize);
        int limit = first.HasValue
            ? Math.Min(first.Value, maxPageSize)
            : Math.Min(defaultSize, maxPageSize);
        return (limit, effectiveOffset);
    }

    public async Task<ConsentRevocationImpactReport> CalculateConsentRevocationImpactAsync(
        Guid consentId,
        [Service] ILineageImpactAnalyzerService lineageService,
        [Service] IHttpContextAccessor httpContextAccessor,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        var callerContext = GetCallerSecurityContext(httpContextAccessor, "Authentication is required for lineage and impact analyses.", resolverContext);

        try
        {
            return await lineageService.CalculateConsentRevocationImpactAsync(
                callerContext.Tenant,
                consentId,
                callerContext,
                ct);
        }
        catch (Exception ex) when (ex is System.Collections.Generic.KeyNotFoundException or Autheris.Domain.Exceptions.GatewayForbiddenException)
        {
            // #341: an unknown consent, a foreign tenant's consent and a missing owner/admin role answer the same fixed NOT_FOUND
            // (the contract of the consent mutations); the service message names the consent id and stays in the server log.
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("NOT_FOUND")
                .SetMessage("The consent was not found.")
                .Build());
        }
    }

    private static TenantId RequireCallerTenant(ClaimsPrincipal principal, string message)
    {
        try
        {
            return principal.GetTenantId();
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or Autheris.Domain.Exceptions.GatewaySecurityException)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage(message)
                .Build());
        }
    }
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using HotChocolate;
using HotChocolate.Resolvers;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace Autheris.GraphQL.Types;

public sealed partial class Query
{
    /// <summary>Route id of the cursor binding; never equal to a REST grant list route id, so cursors do not cross channels.</summary>
    private const string MyActiveConsentsRouteId = "graphql.myActiveConsents";

    [GraphQLName("myActiveConsents")]
    public async Task<MyActiveConsentsPage> MyActiveConsentsAsync(
        string? table = null,
        int? first = null,
        string? after = null,
        [Service] IGrantListService grantList = default!,
        [Service] IListCursorCodec cursorCodec = default!,
        [Service] IConsentRepository consentRepository = default!,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        [Service] IOptions<GovernanceTextOptions>? textOptions = null,
        IResolverContext? resolverContext = null,
        [Service] IOptions<GatewayOptions>? gatewayOptions = null,
        [Service] TimeProvider? timeProvider = null,
        [Service] IIndividualGrantLimits? grantLimits = null,
        CancellationToken ct = default)
    {
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal?.Identity?.IsAuthenticated != true)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required to view active consents.")
                .Build());
        }

        var (caller, callerId) = BuildGrantListCaller(principal, httpContextAccessor, resolverContext);

        TableIdentifier? tableId = null;
        if (table is not null)
        {
            if (!TableIdentifier.TryParse(table, out var parsed))
            {
                throw InvalidTableArgument();
            }

            tableId = parsed;
        }

        var limit = ResolveFirst(first, gatewayOptions?.Value?.GraphQL);

        var scope = await grantList.AuthorizeAsync(
            caller,
            new GrantListFilter(ObjectId: tableId, State: GrantStateFilter.Active, Mine: true),
            ct).ConfigureAwait(false);
        if (scope.Outcome == GrantListOutcome.Forbidden)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("FORBIDDEN")
                .SetMessage("Access to the requested resource is forbidden.")
                .Build());
        }

        if (scope.Outcome != GrantListOutcome.Ok)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("NOT_FOUND")
                .SetMessage("The requested resource was not found.")
                .Build());
        }

        var binding = new ListCursorBinding(
            caller.Tenant.Value,
            callerId,
            MyActiveConsentsRouteId,
            ListCursorBinding.ComputeFilterHash(tableId is null ? [] : [new KeyValuePair<string, string?>("table", tableId.ToString())]));

        Guid? afterId = null;
        if (after is not null)
        {
            if (!cursorCodec.TryDecode(after, binding, out var position) || !Guid.TryParseExact(position, "D", out var decoded))
            {
                throw new GraphQLException(ErrorBuilder.New()
                    .SetCode("INVALID_CURSOR")
                    .SetMessage("The cursor is invalid.")
                    .Build());
            }

            afterId = decoded;
        }

        if (limit == 0)
        {
            return new MyActiveConsentsPage([], null, scope.GroupsTruncated);
        }

        var page = await grantList.ReadAsync(scope, afterId, limit, ct).ConfigureAwait(false);
        await Autheris.Application.Governance.ConsentDescriptionLoader.LoadAsync(consentRepository, page.Items, ct).ConfigureAwait(false);

        var descriptionMax = (textOptions?.Value ?? new GovernanceTextOptions()).ConsentDescriptionMaxLength;
        var now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        var items = new List<ConsentDto>(page.Items.Count);
        foreach (var consent in page.Items)
        {
            items.Add(ToMyConsentDto(consent, now, descriptionMax, grantLimits ?? IndividualGrantLimits.Unbounded));
        }

        return new MyActiveConsentsPage(
            items,
            page.NextAfterId is { } next ? cursorCodec.Encode(next.ToString("D"), binding) : null,
            scope.GroupsTruncated);
    }

    /// <summary>
    /// The caller facts of the grant list, the cursor caller id and the tenant all come from one security context: the HTTP request
    /// context, or the one built from the session principal when a session override applies. Never from an argument.
    /// </summary>
    private static (GrantListCaller Caller, string CallerId) BuildGrantListCaller(
        System.Security.Claims.ClaimsPrincipal principal,
        IHttpContextAccessor? httpContextAccessor,
        IResolverContext? resolverContext)
    {
        SecurityPrincipalContext? context = null;
        if (!Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasSessionPrincipalOverride(resolverContext)
            && httpContextAccessor?.HttpContext?.Items.TryGetValue(SecurityPrincipalContext.ItemKey, out var item) == true
            && item is SecurityPrincipalContext fromRequest)
        {
            context = fromRequest;
        }

        context ??= SecurityPrincipalContext.FromPrincipal(
            principal,
            RequireCallerTenant(principal, "No valid tenant in the authentication token."));

        if (context.TenantClaimInvalid
            || context.ResolvedTenant is not { } tenant
            || string.IsNullOrWhiteSpace(tenant.Value)
            || string.IsNullOrWhiteSpace(context.UserSid.Value))
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("No valid tenant in the authentication token.")
                .Build());
        }

        var caller = new GrantListCaller(
            context,
            tenant,
            IsServicePrincipal: false,
            HasConsentReadAppRole: false,
            IsConsentReviewer: false,
            IsCanonicalClusterAdmin: ClusterAdminPolicy.IsCanonicalClusterAdmin(principal));
        return (caller, context.UserSid.Value);
    }

    private static int ResolveFirst(int? first, GraphQLOptions? gqlOptions)
    {
        if (first < 0)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("INVALID_QUERY")
                .SetMessage("Argument 'first' must not be negative.")
                .Build());
        }

        var cap = Math.Min(
            ConsentPageQuery.MaxPageSize,
            gqlOptions?.MaxResponseRows is > 0 and var configured ? configured : ConsentPageQuery.MaxPageSize);
        return Math.Min(first ?? ConsentPageQuery.DefaultPageSize, cap);
    }

    private static ConsentDto ToMyConsentDto(Consent c, DateTimeOffset now, int descriptionMax, IIndividualGrantLimits limits) => new()
    {
        Id = c.Id,
        TableIdentifier = c.TableIdentifier.ToString(),
        Effect = c.Effect.ToString(),
        GranteeType = c.GranteeType.ToString(),
        GranteeSid = c.GranteeSid?.Value,
        ValidFrom = c.ValidFrom,
        ValidTo = c.ValidTo,
        Columns = c.ColumnRules.Select(cr => cr.ColumnName).ToList(),
        Description = ConsentDescriptionText.ForOutput(c.Description, descriptionMax),
        GrantKind = c.GrantKind.ToWire(),
        EffectiveValidTo = c.EffectiveValidTo(limits),
        IsActive = c.IsActive(now, limits),
        TargetColumns = c.TargetColumns
    };
}

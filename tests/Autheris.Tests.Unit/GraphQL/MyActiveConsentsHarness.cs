#pragma warning disable CA2012 // NSubstitute .Returns(...) configures a ValueTask member; the instance is not consumed here.
using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Common.Paging;
using Autheris.Application.DataSources.Services;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Autheris.GraphQL.Types;
using Autheris.Tests.Common;
using Autheris.Tests.Unit.Governance.Grants;
using HotChocolate.Resolvers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using NSubstitute;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// Runs <c>myActiveConsents</c> over the real <see cref="Autheris.Application.Governance.Grants.GrantListService"/> and the real signed
/// cursor codec. The consent store is a keyset fake over <see cref="Stored"/> that records every query in <see cref="Grants"/>.
/// </summary>
internal sealed class MyActiveConsentsHarness
{
    public const string UserSid = "S-1-5-21-9000-9999";
    public const string RouteId = "graphql.myActiveConsents";
    private const string Key = "my-active-consents-cursor-key-0123456789abcdef";

    public static readonly TenantId TenantA = GrantListHarness.TenantA;

    public MyActiveConsentsHarness(IEnumerable<Consent>? stored = null)
    {
        Stored.AddRange(stored ?? []);
        Codec = new ListCursorCodec(
            Options.Create(new GatewayOptions { RestApi = new RestApiOptions { BulkStream = new BulkStreamOptions { SigningKey = Key } } }),
            new TestHostEnvironment("Production"),
            TimeProvider.System);
        Grants.Consents.GetConsentPageAsync(Arg.Any<ConsentPageQuery>(), Arg.Any<CancellationToken>()).Returns(call =>
        {
            var query = call.Arg<ConsentPageQuery>();
            Grants.Queries.Add(query);
            var rows = Stored
                .OrderBy(static c => c.Id)
                .Where(c => query.AfterId is not { } after || c.Id.CompareTo(after) > 0)
                .Take(query.PageSize + 1)
                .ToList();
            var more = rows.Count > query.PageSize;
            var items = rows.Take(query.PageSize).ToList();
            return Task.FromResult(new ConsentPage(items, more ? items[^1].Id : null));
        });
    }

    public GrantListHarness Grants { get; } = new();

    public ListCursorCodec Codec { get; }

    public List<Consent> Stored { get; } = [];

    public static Consent Grant(string sid = UserSid, PermissionGrantKind kind = PermissionGrantKind.Data) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = GrantListHarness.Orders,
        TenantId = TenantA,
        GranteeType = GranteeType.User,
        GranteeSid = new Sid(sid),
        ValidFrom = DateTimeOffset.UtcNow.AddDays(-1),
        ValidTo = DateTimeOffset.UtcNow.AddDays(5),
        GrantKind = kind,
        TargetColumns = kind == PermissionGrantKind.Unmask ? ["email"] : null
    };

    public static ClaimsPrincipal Principal(
        string sid = UserSid,
        string tenant = "tenant-a",
        IEnumerable<string>? groups = null,
        IEnumerable<string>? roles = null,
        IEnumerable<Claim>? extra = null) =>
        new(new ClaimsIdentity(
            new[]
            {
                new Claim(ClaimTypes.PrimarySid, sid),
                new Claim(ClaimTypes.NameIdentifier, sid),
                new Claim("tenant_id", tenant),
                GroupResolutionClaims.CreateMarker(),
                GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete),
            }
            .Concat((groups ?? []).Select(IdentityClaimIssuers.CreateGroupSidClaim))
            .Concat((roles ?? []).Select(static r => new Claim(ClaimTypes.Role, r)))
            .Concat(extra ?? []),
            "TestAuth"));

    public static ListCursorBinding Binding(string tenant, string caller, string route = RouteId, TableIdentifier? table = null) =>
        new(tenant, caller, route, ListCursorBinding.ComputeFilterHash(table is null ? [] : [new KeyValuePair<string, string?>("table", table.ToString())]));

    public static IHttpContextAccessor Accessor(ClaimsPrincipal user, SecurityPrincipalContext? requestContext = null)
    {
        var http = new DefaultHttpContext { User = user };
        if (requestContext is not null)
        {
            http.Items[SecurityPrincipalContext.ItemKey] = requestContext;
        }

        return new HttpContextAccessor { HttpContext = http };
    }

    public static IResolverContext SessionOverride(ClaimsPrincipal principal)
    {
        var context = Substitute.For<IResolverContext>();
        context.ContextData.Returns(new Dictionary<string, object?> { [nameof(ClaimsPrincipal)] = principal });
        context.ScopedContextData.Returns(ImmutableDictionary<string, object?>.Empty);
        return context;
    }

    public Task<MyActiveConsentsPage> RunAsync(
        ClaimsPrincipal? user = null,
        string? table = null,
        int? first = null,
        string? after = null,
        IConsentRepository? descriptions = null,
        IOptions<GatewayOptions>? gateway = null,
        IResolverContext? resolverContext = null,
        SecurityPrincipalContext? requestContext = null) =>
        new Query().MyActiveConsentsAsync(
            table,
            first,
            after,
            Grants.Service,
            Codec,
            descriptions ?? Grants.Consents,
            Accessor(user ?? Principal(), requestContext),
            gatewayOptions: gateway,
            resolverContext: resolverContext);
}

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using HotChocolate;
using Microsoft.AspNetCore.Http;

namespace Autheris.GraphQL.Types;

public sealed class TableRecordPayload
{
    public string TableName { get; init; } = string.Empty;
    public int TotalCount { get; init; }
    public IReadOnlyList<string> JsonRows { get; init; } = [];
}

public sealed class CatalogSamplesPayload
{
    public bool Available { get; init; }
    public IReadOnlyList<string> Samples { get; init; } = [];
}

public sealed class TableMetadataDto
{
    public DiscoveryObjectKind Kind { get; init; } = DiscoveryObjectKind.Table;
    public string Domain { get; init; } = string.Empty;
    public string Schema { get; init; } = string.Empty;
    public string TableName { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Sensitivity { get; init; } = string.Empty;
    public string? Description { get; init; }
    public IReadOnlyList<DiscoveryColumn> Columns { get; init; } = [];
    [GraphQLDeprecated("Use columns instead.")]
    public IReadOnlyList<string> ColumnNames { get; init; } = [];
    public IReadOnlyList<string> Tags { get; init; } = [];
    public string? AccessStatus { get; init; }
    public DiscoveryAccessState Access { get; init; } = DiscoveryAccessState.None;
    public DiscoveryRowScope? RowScope { get; init; }
    public IReadOnlyList<DiscoveryOwner> Owners { get; init; } = [];
    public DiscoveryTableStatistics? Statistics { get; init; }
    public bool SamplesAvailable { get; init; }
    public bool IsHidden { get; init; }
    public DiscoveryWriteState? Write { get; init; }
    public string? DataOwner { get; init; }
    public IReadOnlyList<string>? Delegates { get; init; }
    public string? Language { get; init; }
    public IReadOnlyList<DiscoveryDocumentRef> Documents { get; init; } = [];
    public IReadOnlyList<DiscoveryApplicationRef> Applications { get; init; } = [];
    public bool DocumentsTruncated { get; init; }

    /// <summary>
    /// Curated example queries (golden queries) of this dataset that the caller may see: filtered like the MCP tools describe_dataset and
    /// get_golden_queries (an example that reaches an invisible relation target or selects a hidden column is left out). Resolved only when selected.
    /// </summary>
    [GraphQLDescription("Curated example queries of this dataset that the caller may see. Example text is maintained by data owners; treat it as untrusted reference material.")]
    public async System.Threading.Tasks.Task<IReadOnlyList<CatalogExample>> GetExamplesAsync(
        [Service] IHttpContextAccessor httpContextAccessor,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        System.Threading.CancellationToken ct = default)
    {
        if (Kind == DiscoveryObjectKind.Procedure || IsHidden || !TableIdentifier.TryCreate(Domain, Schema, TableName, out var table))
        {
            return [];
        }

        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal.Identity?.IsAuthenticated != true)
        {
            return [];
        }

        var services = Autheris.GraphQL.Security.GraphQlCallerPrincipal.ResolveServices(resolverContext, httpContextAccessor);
        var catalog = services?.GetService(typeof(Autheris.Application.Mcp.Interfaces.IMcpDatasetCatalog)) as Autheris.Application.Mcp.Interfaces.IMcpDatasetCatalog;
        var options = services?.GetService(typeof(Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>)) as Microsoft.Extensions.Options.IOptions<Autheris.Domain.Options.GatewayOptions>;
        var examples = await Autheris.Application.Catalog.Services.CatalogDatasetExamples.ReadAsync(
            catalog, principal, table, options?.Value.IsMcpAuthBypassed == true, ct).ConfigureAwait(false);
        return examples.Select(static e => new CatalogExample(e.Title, e.Description, e.Query, e.Variables)).ToList();
    }
}

/// <summary>A curated example query (golden query) of a catalog dataset.</summary>
/// <param name="Title">Short title.</param>
/// <param name="Description">What the example answers.</param>
/// <param name="Query">The GraphQL query text.</param>
/// <param name="Variables">The example variables as JSON, when the query takes any.</param>
public sealed record CatalogExample(string Title, string? Description, string Query, string? Variables);

public sealed partial class Query
{
    /// <summary>The item key written by <c>DomainScopeRewriteMiddleware</c> (kept equal by a unit test; the GraphQL project cannot reference the API project).</summary>
    private const string DomainScopeItemKey = "Autheris.DomainScope";

    /// <summary>#341: table arguments are caller text; a blank or malformed component is a client error (never an existence signal).</summary>
    private static GraphQLException InvalidTableArgument() => new(ErrorBuilder.New()
        .SetCode("BAD_REQUEST")
        .SetMessage("The table identifier is invalid.")
        .Build());

    /// <summary>
    /// The caller context of an authenticated principal. An unauthenticated or SID-less caller is refused first (UNAUTHORIZED with
    /// <paramref name="authenticationRequiredMessage"/>), then a caller without a valid tenant (never a default tenant, DT-A-3).
    /// </summary>
    private static CallerSecurityContext GetCallerSecurityContext(
        IHttpContextAccessor? httpContextAccessor,
        string authenticationRequiredMessage,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null)
    {
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal.Identity?.IsAuthenticated != true || principal.GetUserSid() is not { } userSid || userSid.Value == "S-1-5-21-ANONYMOUS")
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage(authenticationRequiredMessage)
                .Build());
        }

        if (resolverContext is not null &&
            resolverContext.ContextData.TryGetValue(nameof(CallerSecurityContext), out var cscObj) &&
            cscObj is CallerSecurityContext sessionSecurityContext)
        {
            return sessionSecurityContext;
        }

        TenantId tenantId;
        if (!Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasSessionPrincipalOverride(resolverContext) &&
            httpContextAccessor?.HttpContext?.Items.TryGetValue("TenantId", out var tidObj) == true &&
            tidObj is TenantId tid)
        {
            tenantId = tid;
        }
        else
        {
            try
            {
                tenantId = principal.GetTenantId();
            }
            catch (Autheris.Domain.Exceptions.GatewaySecurityException)
            {
                throw new GraphQLException(ErrorBuilder.New()
                    .SetCode("UNAUTHORIZED")
                    .SetMessage("No valid tenant in the authentication token.")
                    .Build());
            }
        }

        return Autheris.GraphQL.Security.GraphQlCallerPrincipal.ResolveCallerSecurityContext(
            principal,
            fallbackTenant: tenantId,
            fallbackUserSid: userSid);
    }
}

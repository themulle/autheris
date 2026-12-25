using Autheris.Application.Governance.Ownership;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Discovery;
using Autheris.Application.Catalog.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Lineage;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using HotChocolate;
using HotChocolate.Types;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace Autheris.GraphQL.Types;

public sealed partial class Query
{
    public sealed record TableQueryArgumentInput(string Name, string? Value);

    public async Task<TableRecordPayload> GetTableAsync(
        string domain,
        string name,
        string schema = "dbo",
        int first = 50,
        int offset = 0,
        [Service] IGatewayExecutionService executionService = default!,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        [Service] IOptions<GatewayOptions>? gatewayOptions = null,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        IReadOnlyList<TableQueryArgumentInput>? arguments = null,
        CancellationToken ct = default)
    {
        // SR-M-17: bound the offset like the tree path does (GraphQL.MaxAllowedOffset).
        var maxOffset = gatewayOptions?.Value?.GraphQL?.MaxAllowedOffset >= 0
            ? gatewayOptions.Value.GraphQL.MaxAllowedOffset
            : 10_000;
        if (offset < 0 || offset > maxOffset)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("BAD_REQUEST")
                .SetMessage($"Argument 'offset' must be between 0 and {maxOffset}.")
                .Build());
        }

        var httpContext = Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasSessionPrincipalOverride(resolverContext)
            ? null
            : httpContextAccessor?.HttpContext;
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        IReadOnlyDictionary<string, string[]>? headers = null;
        if (httpContext?.Request?.Headers is { Count: > 0 } reqHeaders)
        {
            headers = reqHeaders.ToDictionary(h => h.Key, h => h.Value.Where(v => v != null).Select(v => v!).ToArray(), StringComparer.OrdinalIgnoreCase);
        }

        if (!TableIdentifier.TryCreate(domain, schema, name, out var tableId))
        {
            throw InvalidTableArgument();
        }

        IReadOnlyDictionary<string, object?>? queryArguments = null;
        if (arguments is { Count: > 0 })
        {
            var dict = new Dictionary<string, object?>(arguments.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var arg in arguments)
            {
                if (string.IsNullOrWhiteSpace(arg.Name) || !dict.TryAdd(arg.Name.Trim(), arg.Value))
                {
                    throw new GraphQLException(ErrorBuilder.New()
                        .SetCode("INVALID_QUERY")
                        .SetMessage("Invalid or duplicate operation argument.")
                        .Build());
                }
            }

            queryArguments = dict;
        }

        IReadOnlyList<IReadOnlyDictionary<string, object?>> rows;
        TableAccessDecision decision;
        long? totalCount = null;
        try
        {
            var page = await executionService.ExecuteTablePageAsync(
                principal,
                tableId,
                new TablePageRequest(
                    First: first,
                    After: offset,
                    IncludeTotalCount: true,
                    RequestHeaders: headers,
                    RequireTotalCount: false,
                    QueryArguments: queryArguments),
                ct).ConfigureAwait(false);
            if (page is not null)
            {
                (rows, decision, totalCount) = (page.Rows, page.Decision, page.TotalCount);
            }
            else
            {
                (rows, decision) = await executionService.ExecuteTableQueryAsync(
                    principal, tableId, first, offset, queryArguments: queryArguments, requestedFields: null, requestHeaders: headers, ct: ct)
                    .ConfigureAwait(false);
            }
        }
        catch (NotSupportedException)
        {
            (rows, decision) = await executionService.ExecuteTableQueryAsync(
                principal, tableId, first, offset, queryArguments: queryArguments, requestedFields: null, requestHeaders: headers, ct: ct)
                .ConfigureAwait(false);
        }

        PropagateCdnCacheFlags(httpContext, decision);

        var jsonList = rows.Select(r => JsonSerializer.Serialize(r)).ToList();
        return new TableRecordPayload
        {
            TableName = tableId.ToString(),
            TotalCount = totalCount.HasValue
                ? (int)Math.Clamp(totalCount.Value, 0L, int.MaxValue)
                : jsonList.Count,
            JsonRows = jsonList
        };
    }

    internal static void PropagateCdnCacheFlags(HttpContext? httpContext, TableAccessDecision decision)
    {
        if (httpContext == null) return;
        if (!string.IsNullOrWhiteSpace(decision.CombinedRowFilterSql))
        {
            httpContext.Items["RlsApplied"] = true;
        }
        if (decision.ColumnAccess.Values.Any(v => v == ColumnAccessLevel.Mask))
        {
            httpContext.Items["MaskingApplied"] = true;
        }
    }

    [GraphQLIgnore]
    public Task<IReadOnlyList<TableMetadataDto>> GetCatalogAsync(
        [Service] IGovernanceRepository repository,
        IHttpContextAccessor httpContextAccessor,
        IOptions<GatewayOptions>? options = null,
        Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? visibilityService = null,
        IContainerOwnership? containerOwnership = null,
        CancellationToken ct = default)
        => GetCatalogAsync(domain: null, first: null, offset: null, search: null, tag: null, metadataRepository: repository, consentRepository: repository, approvalRepository: repository, dataOwnershipRepository: containerOwnership, httpContextAccessor: httpContextAccessor, options: options, visibilityService: visibilityService, language: null, languageNegotiator: null, localizationOptions: null, ct: ct);

    [GraphQLIgnore]
    public Task<IReadOnlyList<TableMetadataDto>> GetCatalogAsync(
        string? domain,
        int? first,
        int? offset,
        string? search,
        ITableMetadataRepository metadataRepository,
        IConsentRepository consentRepository,
        IHttpContextAccessor httpContextAccessor,
        IOptions<GatewayOptions>? options = null,
        Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? visibilityService = null,
        CancellationToken ct = default)
        => GetCatalogAsync(domain, first, offset, search, tag: null, metadataRepository, consentRepository, approvalRepository: null, dataOwnershipRepository: null, httpContextAccessor, options, visibilityService, language: null, languageNegotiator: null, localizationOptions: null, ct: ct);

    public async Task<IReadOnlyList<TableMetadataDto>> GetCatalogAsync(
        string? domain = null,
        int? first = null,
        int? offset = null,
        string? search = null,
        string? tag = null,
        [Service] ITableMetadataRepository metadataRepository = default!,
        [Service] IConsentRepository consentRepository = default!,
        [Service] IConsentApprovalRepository? approvalRepository = null,
        [Service] IContainerOwnership? dataOwnershipRepository = null,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        [Service] IOptions<GatewayOptions>? options = null,
        [Service] Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? visibilityService = null,
        string? language = null,
        [Service] Autheris.Application.Catalog.Localization.ILanguageNegotiator? languageNegotiator = null,
        [Service] IOptions<Autheris.Domain.Options.CatalogLocalizationOptions>? localizationOptions = null,
        [Service] IDiscoveryService? discoveryService = null,
        [Service] IClassificationRepository? classificationRepository = null,
        [Service] IConsentResolutionService? consentResolution = null,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        var httpContext = Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasSessionPrincipalOverride(resolverContext)
            ? null
            : httpContextAccessor?.HttpContext;
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);

        var acceptLanguage = httpContext?.Request?.Headers.AcceptLanguage.ToString();
        var requestedLang = !string.IsNullOrWhiteSpace(language) ? language : (!string.IsNullOrWhiteSpace(acceptLanguage) ? acceptLanguage : null);
        var targetLang = languageNegotiator?.NegotiateLanguage(requestedLang, localizationOptions?.Value.GetEffectiveSupportedLanguages(), localizationOptions?.Value.DefaultLanguage);

        if (string.IsNullOrWhiteSpace(domain))
        {
            if (httpContext?.Items.TryGetValue(DomainScopeItemKey, out var ds) == true && ds is string scopeStr && !string.IsNullOrWhiteSpace(scopeStr))
            {
                domain = scopeStr;
            }
            else if (httpContext?.Request?.Headers.TryGetValue("X-Domain-Scope", out var headerScope) == true && !string.IsNullOrWhiteSpace(headerScope))
            {
                domain = headerScope.ToString();
            }
        }

        Autheris.Application.Governance.Contracts.SchemaContractDefinition? contractDef = null;
        if (httpContext?.Items.TryGetValue(Autheris.Application.Governance.Contracts.SchemaContractConstants.ContractItemKey, out var contractItem) == true &&
            contractItem is string contractName &&
            httpContext.RequestServices?.GetService(typeof(Autheris.Application.Governance.Contracts.ISchemaContractManager)) is Autheris.Application.Governance.Contracts.ISchemaContractManager contractMgr)
        {
            contractDef = contractMgr.GetContract(contractName);
        }

        if (httpContext != null)
        {
            httpContext.Response.Headers.Append("Vary", "Accept-Language");
            if (httpContext.Request?.Headers.ContainsKey("X-Gateway-Contract") == true || contractDef != null)
            {
                httpContext.Response.Headers.Append("Vary", "X-Gateway-Contract");
            }
        }

        if (principal?.Identity?.IsAuthenticated != true)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required for catalog queries.")
                .Build());
        }

        var userSidNullable = principal.GetUserSid();
        if (userSidNullable == null)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("No valid user SID in the authentication token.")
                .Build());
        }

        var userSid = userSidNullable.Value;

        var (effectiveFirst, effectiveOffset) = ResolveBoundedCatalogPaging(first, offset, options?.Value?.GraphQL);
        if (effectiveFirst == 0)
        {
            return [];
        }

        if (discoveryService != null)
        {
            var caller = new Autheris.Application.Catalog.Interfaces.CatalogCaller(
                principal,
                Autheris.Application.Catalog.Interfaces.CatalogChannel.GraphQl);
            try
            {
                var page = await discoveryService.ListAsync(
                    new DiscoveryQuery(domain, null, search, tag, targetLang, effectiveFirst, effectiveOffset, DiscoverySurface.GraphQl),
                    caller,
                    ct).ConfigureAwait(false);
                return page.Items.Select(o => ToTableMetadataDto(o, targetLang)).ToList();
            }
            catch (DiscoveryStatusException ex)
            {
                throw MapDiscoveryGraphQlError(ex);
            }
        }

        // #138 INC-1: the one visibility service decides the row set (caller scope, consent, tier, shape); a missing service is empty.
        // Scope, admin view and shape come from the returned set; this channel never recomputes them.
        if (visibilityService == null)
        {
            return [];
        }

        var visible = await visibilityService
            .GetVisibleAsync(new Autheris.Application.Catalog.Interfaces.CatalogCaller(principal, Autheris.Application.Catalog.Interfaces.CatalogChannel.GraphQl), contractDef, ct)
            .ConfigureAwait(false);
        var isAdmin = visible.Scope is CallerScope.Global or CallerScope.CatalogOwner;

        var scopedTables = FilterCatalogMetadataByScope(visible.Tables, visible.IsAdminView, domain, tag);
        if (scopedTables.Count == 0)
        {
            return [];
        }

        bool hasSearch = !string.IsNullOrWhiteSpace(search);
        List<TableMetadata> pagedTables = hasSearch ? [] : scopedTables.Skip(effectiveOffset).Take(effectiveFirst).ToList();
        if (!hasSearch && pagedTables.Count == 0)
        {
            return [];
        }

        // consents and pending requests are loaded only to compute AccessStatus (and visible-column search); they never add a row.
        IReadOnlyList<Consent> activeConsents = Array.Empty<Consent>();
        IReadOnlyList<ConsentRequest> pendingRequests = Array.Empty<ConsentRequest>();
        if (!isAdmin)
        {
            var allSubjects = principal.GetGroupSids().Append(userSid).ToList();
            activeConsents = await consentRepository.GetAllActiveConsentsForSubjectsAsync(
                allSubjects, principal.GetUserRoles(), DateTimeOffset.UtcNow, ct);
            if (approvalRepository != null)
            {
                try
                {
                    pendingRequests = await approvalRepository.GetRequestsByRequesterSidAsync(userSid, "PENDING", ct).ConfigureAwait(false);
                }
                catch
                {
                    // Fail-safe
                }
            }
        }

        if (hasSearch)
        {
            pagedTables = scopedTables
                .Where(t => MatchesSearchForCaller(t, search!, targetLang, isAdmin, activeConsents, pendingRequests, principal, consentResolution))
                .Skip(effectiveOffset)
                .Take(effectiveFirst)
                .ToList();
            if (pagedTables.Count == 0)
            {
                return [];
            }
        }

        // Second line of defence: ToCatalogDtos re-applies the shaping rule with the set's admin view.
        var hiddenText = new Dictionary<TableIdentifier, IReadOnlySet<string>>();
        var hiddenResolver = new Autheris.Application.Policy.Classification.ClassificationAccessResolver.IndexingHiddenTextResolver(classificationRepository);
        foreach (var t in pagedTables)
        {
            var hidden = await hiddenResolver.ResolveAsync(t, ct).ConfigureAwait(false);
            if (hidden.Count > 0)
            {
                hiddenText[t.Identifier] = hidden;
            }
        }

        return ToCatalogDtos(pagedTables, visible.IsAdminView, activeConsents, pendingRequests, isAdmin, targetLang, hiddenText, principal, consentResolution);
    }

    public async Task<TableMetadataDto?> GetCatalogObjectAsync(
        string domain,
        string schema,
        string name,
        string? language = null,
        [Service] IDiscoveryService? discoveryService = null,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        [Service] Autheris.Application.Catalog.Localization.ILanguageNegotiator? languageNegotiator = null,
        [Service] IOptions<Autheris.Domain.Options.CatalogLocalizationOptions>? localizationOptions = null,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        if (!TableIdentifier.TryCreate(domain, schema, name, out var tableId))
        {
            throw InvalidTableArgument();
        }

        var httpContext = Autheris.GraphQL.Security.GraphQlCallerPrincipal.HasSessionPrincipalOverride(resolverContext)
            ? null
            : httpContextAccessor?.HttpContext;
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal?.Identity?.IsAuthenticated != true || principal.GetUserSid() == null)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required for catalog queries.")
                .Build());
        }

        if (discoveryService == null)
        {
            return null;
        }

        var acceptLanguage = httpContext?.Request?.Headers.AcceptLanguage.ToString();
        var requestedLang = !string.IsNullOrWhiteSpace(language) ? language : (!string.IsNullOrWhiteSpace(acceptLanguage) ? acceptLanguage : null);
        var targetLang = languageNegotiator?.NegotiateLanguage(requestedLang, localizationOptions?.Value.GetEffectiveSupportedLanguages(), localizationOptions?.Value.DefaultLanguage);
        var caller = new Autheris.Application.Catalog.Interfaces.CatalogCaller(principal, Autheris.Application.Catalog.Interfaces.CatalogChannel.GraphQl);

        try
        {
            var found = await discoveryService.GetAsync(tableId, caller, ct).ConfigureAwait(false);
            return found == null ? null : ToTableMetadataDto(found, targetLang);
        }
        catch (DiscoveryStatusException ex)
        {
            throw MapDiscoveryGraphQlError(ex);
        }
    }

    public async Task<CatalogSamplesPayload> GetCatalogSamplesAsync(
        string domain,
        string schema,
        string name,
        int? limit = null,
        [Service] IDiscoveryArtifactService? artifactService = null,
        [Service] IHttpContextAccessor httpContextAccessor = default!,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        CancellationToken ct = default)
    {
        if (!TableIdentifier.TryCreate(domain, schema, name, out var tableId))
        {
            throw InvalidTableArgument();
        }

        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        if (principal?.Identity?.IsAuthenticated != true || principal.GetUserSid() == null)
        {
            throw new GraphQLException(ErrorBuilder.New()
                .SetCode("UNAUTHORIZED")
                .SetMessage("Authentication is required for catalog queries.")
                .Build());
        }

        if (artifactService == null)
        {
            return new CatalogSamplesPayload { Available = false, Samples = [] };
        }

        var read = await artifactService.GetSamplesAsync(
            principal,
            tableId.ToString(),
            limit,
            DiscoverySurface.GraphQl,
            ct).ConfigureAwait(false);

        switch (read.Outcome)
        {
            case DiscoveryArtifactOutcome.Unauthenticated:
                throw new GraphQLException(ErrorBuilder.New()
                    .SetCode(read.ErrorCode ?? "UNAUTHORIZED")
                    .SetMessage(read.Message ?? "Authentication is required.")
                    .Build());
            case DiscoveryArtifactOutcome.Forbidden:
                throw new GraphQLException(ErrorBuilder.New()
                    .SetCode(read.ErrorCode ?? "DISCOVERY_NOT_PERMITTED")
                    .SetMessage(read.Message ?? "Catalog discovery is not permitted.")
                    .Build());
            case DiscoveryArtifactOutcome.RateLimited:
                throw new GraphQLException(ErrorBuilder.New()
                    .SetCode(read.ErrorCode ?? "TOO_MANY_REQUESTS")
                    .SetMessage(read.Message ?? "Rate limit exceeded.")
                    .Build());
            case DiscoveryArtifactOutcome.Unavailable:
                throw new GraphQLException(ErrorBuilder.New()
                    .SetCode(read.ErrorCode ?? "SERVICE_UNAVAILABLE")
                    .SetMessage(read.Message ?? "Catalog discovery is temporarily unavailable.")
                    .Build());
            default:
                var payload = read.Payload ?? new DiscoverySamplesResponse(Available: false, Samples: []);
                return new CatalogSamplesPayload
                {
                    Available = payload.Available,
                    Samples = payload.Samples.Select(r => System.Text.Json.JsonSerializer.Serialize(r)).ToList()
                };
        }
    }

    internal static GraphQLException MapDiscoveryGraphQlError(DiscoveryStatusException ex)
    {
        var code = ex.Kind switch
        {
            DiscoveryFailureKind.Unauthenticated => "UNAUTHORIZED",
            DiscoveryFailureKind.Forbidden => "FORBIDDEN",
            DiscoveryFailureKind.RateLimited => ex.Code,
            _ => "BAD_REQUEST"
        };
        var error = ErrorBuilder.New().SetCode(code).SetMessage(ex.Message);
        if (ex.RetryAfterSeconds is { } retryAfter)
        {
            error.SetExtension("retryAfterSeconds", retryAfter);
        }

        return new GraphQLException(error.Build());
    }

    internal static TableMetadataDto ToTableMetadataDto(DiscoveryObject obj, string? language = null)
    {
        // Columns and names come from the shared visible set only: a column the caller has no access to is neither listed nor named.
        var visibleColumns = Autheris.Application.Catalog.Discovery.DiscoveryColumnVisibility.VisibleColumns(obj);
        return new()
        {
            Kind = obj.Kind,
            Domain = obj.Domain,
            Schema = obj.Schema,
            TableName = obj.Name,
            DisplayName = obj.DisplayName ?? obj.Name,
            Sensitivity = obj.Sensitivity,
            Description = obj.Description,
            Columns = visibleColumns,
            ColumnNames = visibleColumns.Select(static c => c.Name).ToList(),
            Tags = obj.Tags,
            AccessStatus = obj.Access switch
            {
                DiscoveryAccessState.Granted => "GRANTED",
                DiscoveryAccessState.Requested => "PENDING",
                DiscoveryAccessState.Expired => "EXPIRED",
                _ => "REQUEST_ACCESS"
            },
            Access = obj.Access,
            RowScope = obj.RowScope,
            Owners = obj.Owners,
            Statistics = obj.Statistics,
            SamplesAvailable = obj.SamplesAvailable,
            IsHidden = obj.IsHidden,
            Write = obj.Write,
            DataOwner = obj.Owners.FirstOrDefault()?.DisplayName,
            Language = language,
            Documents = obj.Documents,
            Applications = obj.Applications,
            DocumentsTruncated = obj.DocumentsTruncated
        };
    }

    /// <summary>The shaping loop of the catalog query: rows that do not exist for the caller are dropped before filtering and paging (F-C11).</summary>
    internal static List<TableMetadataDto> ToCatalogDtos(
        IEnumerable<TableMetadata> visibleTables, bool isAdminView, IReadOnlyList<Consent> activeConsents, IReadOnlyList<ConsentRequest> pendingRequests, bool isAdmin, string? language = null,
        IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>? hiddenText = null,
        ClaimsPrincipal? principal = null,
        IConsentResolutionService? consentResolution = null)
    {
        var catalogList = new List<TableMetadataDto>();
        foreach (var t in visibleTables)
        {
            var status = Autheris.Application.Services.CatalogVisibility.ComputeAccessStatus(t.Identifier, activeConsents, pendingRequests, isAdmin);
            var dto = ToCatalogDto(t, isAdminView, status, language, hiddenText, principal, consentResolution, activeConsents, isAdmin);
            if (dto != null)
            {
                catalogList.Add(dto);
            }
        }

        return catalogList;
    }

    /// <summary>
    /// Shaping of one consent-filtered row (<see cref="Autheris.Application.Services.CatalogViewShaping"/>): null when the row
    /// does not exist for the caller (a non-administrator row without a recognised view).
    /// </summary>
    internal static TableMetadataDto? ToCatalogDto(TableMetadata t, bool isAdminView, string status, string? language = null,
        IReadOnlyDictionary<TableIdentifier, IReadOnlySet<string>>? hiddenText = null,
        ClaimsPrincipal? principal = null,
        IConsentResolutionService? consentResolution = null,
        IReadOnlyList<Consent>? activeConsents = null,
        bool? callerIsAdmin = null)
    {
        var shape = Autheris.Application.Services.CatalogViewShaping.Resolve(isAdminView, t.CatalogView);
        if (shape == Autheris.Application.Services.CatalogOutputShape.NotFound)
        {
            return null;
        }

        var resolved = !string.IsNullOrWhiteSpace(language) ? t.Table.Texts.Resolve(language) : null;

        // The caller's own column levels: a table that is not granted lists no column, an administrator view is Clear, any other caller is
        // resolved like MCP describe_dataset. A level that cannot be resolved is no access.
        var levels = ResolveCallerLevels(t, status, callerIsAdmin ?? isAdminView, principal, consentResolution, activeConsents);
        var mayListHiddenColumns = callerIsAdmin ?? isAdminView;
        IReadOnlyList<DiscoveryColumn> allColumns = t.Columns.Where(c => mayListHiddenColumns || !c.DiscoveryHidden).Select(c =>
            {
                var colResolved = !string.IsNullOrWhiteSpace(language) ? c.Texts.Resolve(language) : null;
                var isSens = ClassificationMetadata.IsColumnSensitive(t, c);
                // Hidden by an override or by a rule-level setting; a column that is not sensitive is Clear for the row and keeps its text.
                bool hideText = isSens &&
                                ((t.ColumnMaskOverrides.TryGetValue(c.ColumnName, out var ovs) && ovs.Any(static o => o.CatalogText == CatalogTextVisibility.Hidden)) ||
                                 (hiddenText is not null && hiddenText.TryGetValue(t.Identifier, out var hiddenCols) && hiddenCols.Contains(c.ColumnName)));
                var (pii, clearSep, classifications, clearRequestable) = Autheris.Application.Catalog.Discovery.DiscoveryAccessMapper
                    .ResolveColumnClassifications(t, c, t.Table.DiscoveryHidden);
                return new DiscoveryColumn(
                    c.ColumnName,
                    hideText ? null : (colResolved?.Title ?? c.DisplayName),
                    c.DataType,
                    hideText ? null : (colResolved?.Description ?? c.Description),
                    pii,
                    clearSep,
                    levels is null || !levels.TryGetValue(c.ColumnName, out var level)
                        ? DiscoveryColumnState.NoAccess
                        : level switch
                        {
                            ColumnAccessLevel.Clear => isSens ? DiscoveryColumnState.Masked : DiscoveryColumnState.Clear,
                            ColumnAccessLevel.Mask => DiscoveryColumnState.Masked,
                            _ => DiscoveryColumnState.NoAccess
                        },
                    null,
                    WriteProtected: c.WriteProtected,
                    Classifications: classifications,
                    ClearRequestable: clearRequestable);
            }).ToList();
        var columns = Autheris.Application.Catalog.Discovery.DiscoveryColumnVisibility.VisibleColumns(allColumns);
        var columnNames = columns.Select(static c => c.Name).ToList();

        return new TableMetadataDto
        {
            Domain = t.Identifier.Domain,
            Schema = t.Table.SchemaName,
            TableName = t.Table.TableName,
            DisplayName = resolved?.Title ?? t.Table.DisplayName,
            Sensitivity = ClassificationMetadata.IsTableSensitive(t) ? "CONFIDENTIAL" : "INTERNAL",
            Description = resolved?.Description ?? t.Table.Description,
            Columns = columns,
            ColumnNames = columnNames,
            Tags = t.CatalogTags,
            AccessStatus = status,
            Language = language
        };
    }

    private static IReadOnlyDictionary<string, ColumnAccessLevel>? ResolveCallerLevels(
        TableMetadata t, string status, bool isAdminView, ClaimsPrincipal? principal, IConsentResolutionService? consentResolution, IReadOnlyList<Consent>? activeConsents)
    {
        if (!string.Equals(status, "GRANTED", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!isAdminView && (principal is null || consentResolution is null))
        {
            return null;
        }

        return Autheris.Application.Services.CatalogCallerColumnLevels.Resolve(
            consentResolution!, principal!, t, activeConsents ?? [], isAdmin: isAdminView, isGranted: true, bypass: false, logger: null);
    }

    private static (int First, int Offset) ResolveBoundedCatalogPaging(int? first, int? offset, GraphQLOptions? gqlOptions) =>
        ResolveBoundedPageArgs(first, offset, DiscoveryService.MaxPageSize, DiscoveryService.MaxPageSize, gqlOptions);

    private static IEnumerable<TableMetadata> FilterCatalogMetadataByScopeEnumerable(
        IReadOnlyList<TableMetadata> tables, bool isAdminView, string? domain, string? tag)
    {
        IEnumerable<TableMetadata> query = tables.Where(t =>
            Autheris.Application.Services.CatalogViewShaping.Resolve(isAdminView, t.CatalogView) != Autheris.Application.Services.CatalogOutputShape.NotFound);
        if (!string.IsNullOrWhiteSpace(domain))
            query = query.Where(t => string.Equals(t.Identifier.Domain, domain, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(tag))
        {
            var trimmedTag = tag.Trim();
            query = query.Where(t => t.CatalogTags.Any(tg => string.Equals(tg, trimmedTag, StringComparison.OrdinalIgnoreCase)));
        }
        return query;
    }

    private static List<TableMetadata> FilterCatalogMetadataByScope(
        IReadOnlyList<TableMetadata> tables, bool isAdminView, string? domain, string? tag) =>
        FilterCatalogMetadataByScopeEnumerable(tables, isAdminView, domain, tag).ToList();

    private static bool MatchesSearchForCaller(
        TableMetadata t, string search, string? language, bool isAdmin,
        IReadOnlyList<Consent> activeConsents, IReadOnlyList<ConsentRequest> pendingRequests,
        ClaimsPrincipal principal, IConsentResolutionService? consentResolution)
    {
        var resolved = !string.IsNullOrWhiteSpace(language) ? t.Table.Texts.Resolve(language) : null;
        var displayName = resolved?.Title ?? t.Table.DisplayName;
        var description = resolved?.Description ?? t.Table.Description;
        if (t.Table.TableName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
            (displayName != null && displayName.Contains(search, StringComparison.OrdinalIgnoreCase)) ||
            (description != null && description.Contains(search, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        var status = Autheris.Application.Services.CatalogVisibility.ComputeAccessStatus(t.Identifier, activeConsents, pendingRequests, isAdmin);
        var levels = ResolveCallerLevels(t, status, isAdmin, principal, consentResolution, activeConsents);
        return levels is not null && t.Columns.Any(c =>
            !c.DiscoveryHidden &&
            levels.TryGetValue(c.ColumnName, out var lvl) &&
            lvl is ColumnAccessLevel.Clear or ColumnAccessLevel.Mask &&
            c.ColumnName.Contains(search, StringComparison.OrdinalIgnoreCase));
    }

    public async Task<TableConsumersReport> GetTableConsumersAsync(
        string domain,
        string schema,
        string tableName,
        int timeWindowDays = 30,
        [Service] ILineageImpactAnalyzerService lineageService = null!,
        [Service] IHttpContextAccessor httpContextAccessor = null!,
        [Service] IConsentRepository? consentRepository = null,
        [Service] IContainerOwnership? ownershipRepository = null,
        HotChocolate.Resolvers.IResolverContext? resolverContext = null,
        [Service] Autheris.Application.Catalog.Interfaces.ICatalogVisibilityService? visibilityService = null,
        CancellationToken ct = default)
    {
        var callerContext = GetCallerSecurityContext(httpContextAccessor, "Authentication is required for consumer analyses.", resolverContext);

        if (!TableIdentifier.TryCreate(domain, schema, tableName, out var tableId))
        {
            throw InvalidTableArgument();
        }

        // GQL-6: Consent Authorization Filter
        var principal = Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(resolverContext, httpContextAccessor);
        bool isPrivilegedAdmin = Autheris.Domain.Security.GatewayAdminPolicy.IsGatewayAdmin(principal) || callerContext.IsGovernanceAdmin;
        if (!isPrivilegedAdmin)
        {
            bool isTableApprover = ownershipRepository != null &&
                await ownershipRepository.IsAuthorizedApproverForTableAsync(tableId, callerContext.UserSid, ct).ConfigureAwait(false);

            if (!isTableApprover)
            {
                if (consentRepository == null)
                {
                    throw new GraphQLException(ErrorBuilder.New()
                        .SetCode("FORBIDDEN")
                        .SetMessage($"Access denied to consumer analyses for table '{domain}.{schema}.{tableName}'.")
                        .Build());
                }

                var allSubjects = callerContext.GroupSids.Append(callerContext.UserSid).ToList();
                var activeConsents = await consentRepository.GetActiveConsentsForSubjectsAsync(
                    allSubjects, tableId, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);

                bool hasActiveAllow = activeConsents.Any(c => c.Effect == ConsentEffect.Allow);
                bool hasUnconditionalDeny = activeConsents.Any(c => c.Effect == ConsentEffect.Deny && c.RowFilters.Count == 0 && c.ColumnRules.Count == 0);

                if (!hasActiveAllow || hasUnconditionalDeny)
                {
                    throw new GraphQLException(ErrorBuilder.New()
                        .SetCode("FORBIDDEN")
                        .SetMessage($"Access denied to consumer analyses for table '{domain}.{schema}.{tableName}'.")
                        .Build());
                }
            }
        }

        Func<TableIdentifier, CancellationToken, Task<bool>>? isDatasetVisible = visibilityService is null
            ? null
            : async (id, token) => await visibilityService.FindVisibleAsync(
                new Autheris.Application.Catalog.Interfaces.CatalogCaller(principal, Autheris.Application.Catalog.Interfaces.CatalogChannel.GraphQl), id, token).ConfigureAwait(false) is not null;
        return await lineageService.GetTableConsumersAsync(tableId, timeWindowDays, callerContext with { IsDatasetVisible = isDatasetVisible }, ct);
    }
}

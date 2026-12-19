namespace Autheris.GraphQL.Federation;

using System;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Federation.Interfaces;
using Autheris.Application.Federation.Services;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Options;
using HotChocolate;
using HotChocolate.Configuration;
using HotChocolate.Resolvers;
using HotChocolate.Types;
using HotChocolate.Types.Descriptors.Configurations;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

/// <summary>
/// GQL-15: Intercepts object types and attaches leaf field middleware when federation is enabled. Leaves of governed subgraph types
/// (<c>Federation:TypeMappings</c>) are authorized by the access decision point through <see cref="ISubgraphResultAuthorizer"/>; leaves
/// of other types are masked by <see cref="ISubgraphResultMasker"/>. No role is exempt from either.
/// </summary>
public sealed class SubgraphFieldMaskingTypeInterceptor : TypeInterceptor
{
    private const string MaskContextKey = "Autheris.GraphQL.Federation.MaskContext";

    /// <summary>Error code of a field of a governed subgraph type that the caller may not read.</summary>
    public const string FederatedAccessDeniedCode = "FEDERATED_ACCESS_DENIED";

    private bool _skipWhenFederationDisabled;
    private bool _checkedOptions;

    public override void OnBeforeDiscoverTypes() => _checkedOptions = false;

    public override void OnBeforeInitialize(ITypeDiscoveryContext discoveryContext)
    {
        if (!_checkedOptions)
        {
            ResolveOptions(discoveryContext.Services);
        }
    }

    public override void OnBeforeCompleteType(ITypeCompletionContext completionContext, TypeSystemConfiguration configuration)
    {
        if (!_checkedOptions)
        {
            ResolveOptions(completionContext.Services);
        }

        if (_skipWhenFederationDisabled)
        {
            return;
        }

        if (configuration is ObjectTypeConfiguration objType)
        {
            if (!string.IsNullOrEmpty(objType.Name) && objType.Name.StartsWith("__", StringComparison.Ordinal))
            {
                return;
            }

            var middleware = CreateMiddleware();
            foreach (var field in objType.Fields)
            {
                if (field.IsIntrospectionField)
                {
                    continue;
                }

                field.MiddlewareConfigurations.Add(new FieldMiddlewareConfiguration(
                    middleware,
                    isRepeatable: false,
                    key: "SubgraphFieldMasking"));
            }
        }
    }

    private static FieldMiddleware CreateMiddleware()
    {
        return next => async context =>
        {
            await next(context).ConfigureAwait(false);

            var namedType = context.Selection.Field.Type.NamedType();
            if (!namedType.IsLeafType())
            {
                return;
            }

            var options = context.Services.GetService<IOptions<GatewayOptions>>();
            if (options?.Value?.Federation?.Enabled != true)
            {
                return;
            }

            var parentType = context.ObjectType.Name;
            if (options.Value.Federation.TypeMappings.ContainsKey(parentType))
            {
                // A governed subgraph type: every leaf is decided by the access decision point, whatever the masking switches say.
                await AuthorizeMappedLeafAsync(context, parentType).ConfigureAwait(false);
                return;
            }

            if (context.Result == null || !FederatedMaskingPolicy.IsUnmappedResultMaskingEnabled(options.Value))
            {
                return;
            }

            var masker = context.Services.GetService<ISubgraphResultMasker>()
                ?? throw new InvalidOperationException("Security violation: Federation result masking is enabled (Federation:EnableResultMasking = true), but no ISubgraphResultMasker is registered in the service provider.");

            if (!context.ContextData.TryGetValue(MaskContextKey, out var maskCtxObj) || maskCtxObj is not SubgraphResultMasker.MaskContext maskCtx)
            {
                var principal = ResolvePrincipal(context);
                maskCtx = await masker.CreateMaskContextAsync(principal, context.RequestAborted).ConfigureAwait(false);
                context.ContextData[MaskContextKey] = maskCtx;
            }

            var responseName = context.Selection.ResponseName;
            var fieldName = context.Selection.Field.Name;

            var maskedValue = masker.MaskLeaf(responseName, fieldName, parentType, context.Result, maskCtx, out var wasMasked);
            if (wasMasked)
            {
                context.Result = maskedValue;
                MarkMaskingApplied(context);
            }
        };
    }

    private static async Task AuthorizeMappedLeafAsync(IMiddlewareContext context, string parentType)
    {
        var authorizer = context.Services.GetService<ISubgraphResultAuthorizer>();
        if (authorizer is null)
        {
            // Fail closed: a governed type is never returned without a decision.
            DenyField(context);
            return;
        }

        var result = await authorizer.AuthorizeLeafAsync(
            ResolvePrincipal(context),
            parentType,
            context.Selection.Field.Name,
            context.Selection.ResponseName,
            context.Result,
            context.RequestAborted).ConfigureAwait(false);

        switch (result.Outcome)
        {
            case SubgraphLeafOutcome.Clear:
                return;
            case SubgraphLeafOutcome.Masked:
                context.Result = result.Value;
                MarkMaskingApplied(context);
                return;
            case SubgraphLeafOutcome.ColumnDenied:
                context.Result = null;
                MarkMaskingApplied(context);
                return;
            default:
                DenyField(context);
                return;
        }
    }

    private static void DenyField(IMiddlewareContext context)
    {
        context.Result = null;
        context.ReportError(ErrorBuilder.New()
            .SetMessage("Access to this field is denied.")
            .SetCode(FederatedAccessDeniedCode)
            .SetPath(context.Path)
            .Build());
    }

    private static void MarkMaskingApplied(IMiddlewareContext context)
    {
        context.SetGlobalState("MaskingApplied", true);
        if (context.Services.GetService<IHttpContextAccessor>()?.HttpContext is { } httpContext)
        {
            httpContext.Items["MaskingApplied"] = true;
        }
    }

    private void ResolveOptions(IServiceProvider schemaServices)
    {
        var options = schemaServices.GetService<IOptions<GatewayOptions>>();
        if (options is null)
        {
            try
            {
                options = schemaServices.GetRootServiceProvider().GetService<IOptions<GatewayOptions>>();
            }
            catch (InvalidOperationException)
            {
                options = null;
            }
        }

        _skipWhenFederationDisabled = options?.Value is { } gw && !gw.Federation.Enabled;
        _checkedOptions = true;
    }

    private static ClaimsPrincipal? ResolvePrincipal(IResolverContext context) =>
        Autheris.GraphQL.Security.GraphQlCallerPrincipal.Resolve(context);
}

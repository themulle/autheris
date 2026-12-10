namespace Autheris.GraphQL.Interceptors;

using System;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using Autheris.GraphQL.Catalog;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Language;
using RequestDelegate = HotChocolate.Execution.RequestDelegate;

/// <summary>
/// Data product root fields and types are addressed by tenant-neutral names (<c>products_&lt;schema&gt;_&lt;name&gt;</c>), resolved per request for
/// the server-resolved tenant against the one shared schema. Runs after parsing and before validation on every request (document cache hits
/// included): it rewrites the document with <see cref="ProductGraphQlDocumentTranslator"/>, gives a rewritten document a tenant-scoped id so
/// that neither the document cache nor the operation cache can hand it to another tenant, and renders error texts with client names.
/// A neutral name of another tenant is not rewritten, so it fails like any unknown name.
/// </summary>
public sealed class ProductNameTranslationMiddleware(RequestDelegate next)
{
    private static readonly ConditionalWeakTable<ISchemaDefinition, ModelBox> Models = new();

    public async ValueTask InvokeAsync(RequestContext context)
    {
        var info = context.OperationDocumentInfo;
        if (info?.Document is not { } document || ModelOf(context.Schema) is not { } model)
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        var names = ProductGraphQlNames.For(model);
        if (!names.HasProducts)
        {
            await next(context).ConfigureAwait(false);
            return;
        }

        var tenantNames = names.ForTenant(ProductGraphQlNameScope.ResolveTenant(context));
        var translated = ProductGraphQlDocumentTranslator.Translate(document, names, tenantNames, context.Schema);
        var scope = new ProductGraphQlNameScope(names, tenantNames, translated.Placeholders);
        context.ContextData[ProductGraphQlNameScope.ContextKey] = scope;

        if (translated.Changed)
        {
            // The rewritten document depends on the tenant: it is cached (and its operation compiled) only under a tenant-scoped id, never
            // under the hash of the client text. A document with placeholders never validates and is therefore never cached.
            var scopeKey = translated.Placeholders.Count > 0 ? Guid.NewGuid().ToString("N") : TenantScopeKey(tenantNames);
            info.Document = translated.Document;
            var scopedId = string.Concat(info.Id.Value ?? string.Empty, "_", scopeKey);
            info.Id = new OperationDocumentId(scopedId);
            // Same value as the id, so the document cache adds no second entry under the hash of the client text.
            info.Hash = new OperationDocumentHash(scopedId, info.Hash.AlgorithmName ?? "sha256", info.Hash.Format);
            info.IsValidated = false;
            info.IsCached = false;
        }

        await next(context).ConfigureAwait(false);

        if (context.Result is OperationResult result)
        {
            context.Result = scope.MapErrors(result);
        }
    }

    private static string TenantScopeKey(ProductGraphQlTenantNames tenant) => tenant.ScopeKey;

    /// <summary>The catalog model the executing schema was built from (any catalog root field carries it), or null.</summary>
    internal static CatalogSchemaModel? ModelOf(ISchemaDefinition? schema)
    {
        if (schema is null)
        {
            return null;
        }

        return Models.GetValue(schema, static s =>
        {
            foreach (var field in s.QueryType.Fields)
            {
                if (field.Features.Get<CatalogRootFieldFeature>() is { } feature)
                {
                    return new ModelBox(feature.SchemaModel);
                }
            }

            return new ModelBox(null);
        }).Model;
    }

    private sealed record ModelBox(CatalogSchemaModel? Model);
}

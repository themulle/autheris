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
/// Data product root fields and types are addressed by neutral names (<c>products_&lt;schema&gt;_&lt;name&gt;</c>), resolved per request for
/// the governance domain's products against the one shared schema. Runs after parsing and before validation on every request (document cache
/// hits included): it rewrites the document with <see cref="ProductGraphQlDocumentTranslator"/>, gives a rewritten document a scoped id so
/// that the document cache and the operation cache never mix it up with the client text, and renders error texts with client names.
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

        var domainNames = names.ForDomain();
        var translated = ProductGraphQlDocumentTranslator.Translate(document, names, domainNames, context.Schema);
        var scope = new ProductGraphQlNameScope(names, domainNames, translated.Placeholders);
        context.ContextData[ProductGraphQlNameScope.ContextKey] = scope;

        if (translated.Changed)
        {
            // The rewritten document is cached (and its operation compiled) only under a scoped id, never under the hash of the client
            // text. A document with placeholders never validates and is therefore never cached.
            var scopeKey = translated.Placeholders.Count > 0 ? Guid.NewGuid().ToString("N") : domainNames.ScopeKey;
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

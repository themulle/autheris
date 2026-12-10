namespace Autheris.GraphQL.Catalog;

using System.Collections.Generic;
using System.Linq;
using Autheris.GraphQL.Interceptors;
using HotChocolate.Configuration;
using HotChocolate.Resolvers;
using HotChocolate.Types;
using HotChocolate.Types.Descriptors.Configurations;

/// <summary>
/// Introspection (only enabled in Development) shows the schema the caller can address: the data product types and root fields of other
/// tenants are left out, and the caller's own products appear under their tenant-neutral names; <c>__typename</c> of a data product object
/// answers its neutral name as well. The tenant comes from the request's
/// <see cref="ProductGraphQlNameScope"/>; without one every data product is left out (fail closed).
/// </summary>
public sealed class ProductIntrospectionTypeInterceptor : TypeInterceptor
{
    public override void OnBeforeCompleteType(ITypeCompletionContext completionContext, TypeSystemConfiguration configuration)
    {
        if (configuration is not ObjectTypeConfiguration type)
        {
            return;
        }

        switch (type.Name)
        {
            case "__Schema":
                Wrap(type, "types", static (ctx, result) => result is IEnumerable<ITypeDefinition> types ? FilterTypes(ctx, types) : result);
                break;
            case "__Type":
                Wrap(type, "name", static (ctx, result) => result is string name ? ClientName(ctx, name) : result);
                Wrap(type, "fields", static (ctx, result) => result is IEnumerable<IOutputFieldDefinition> fields ? FilterFields(ctx, fields) : result);
                break;
            case "__Field":
                Wrap(type, "name", static (ctx, result) => result is string name ? ClientName(ctx, name) : result);
                break;
            case { } typeName when typeName.StartsWith("products_t_", System.StringComparison.OrdinalIgnoreCase):
                // The object types of data products (their catalog-identity names): __typename answers the neutral name.
                Wrap(type, "__typename", static (ctx, result) => result is string name ? ClientName(ctx, name) : result);
                break;
        }
    }

    private static void Wrap(ObjectTypeConfiguration type, string fieldName, System.Func<IResolverContext, object?, object?> map)
    {
        foreach (var field in type.Fields)
        {
            if (field.Name == fieldName && field.PureResolver is { } inner)
            {
                field.PureResolver = ctx => map(ctx, inner(ctx));
            }
        }
    }

    private static (ProductGraphQlNames? Names, ProductGraphQlTenantNames Tenant) NamesOf(IResolverContext ctx)
    {
        if (ProductGraphQlNameScope.Of(ctx) is { } scope)
        {
            return (scope.Names, scope.Tenant);
        }

        var model = ProductNameTranslationMiddleware.ModelOf(ctx.Schema);
        return (model is null ? null : ProductGraphQlNames.For(model), ProductGraphQlTenantNames.Empty);
    }

    private static bool IsHidden(ProductGraphQlNames? names, ProductGraphQlTenantNames tenant, string name) =>
        names is not null && names.IsProductName(name) && !tenant.TryToClient(name, out _);

    private static object FilterTypes(IResolverContext ctx, IEnumerable<ITypeDefinition> types)
    {
        var (names, tenant) = NamesOf(ctx);
        return names is null || !names.HasProducts ? types : types.Where(t => !IsHidden(names, tenant, t.Name)).ToList();
    }

    private static object FilterFields(IResolverContext ctx, IEnumerable<IOutputFieldDefinition> fields)
    {
        var (names, tenant) = NamesOf(ctx);
        return names is null || !names.HasProducts ? fields : fields.Where(f => !IsHidden(names, tenant, f.Name)).ToList();
    }

    private static string ClientName(IResolverContext ctx, string name)
    {
        var (_, tenant) = NamesOf(ctx);
        return tenant.TryToClient(name, out var client) ? client : name;
    }
}

namespace Autheris.GraphQL.Catalog;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security.Claims;
using System.Text.RegularExpressions;
using Autheris.Domain.Security;
using Autheris.Domain.Tenancy;
using HotChocolate;
using HotChocolate.Execution;
using HotChocolate.Resolvers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

/// <summary>
/// The data product names of one GraphQL request: the names of the caller's tenant (server-resolved) and the placeholders the document
/// translation used. Stored in the request context data, so introspection and error rendering speak the same names as the document.
/// </summary>
public sealed partial class ProductGraphQlNameScope
{
    /// <summary>The request context data key of the scope.</summary>
    public const string ContextKey = "Autheris.GraphQL.ProductNameScope";

    public ProductGraphQlNameScope(ProductGraphQlNames names, ProductGraphQlTenantNames tenant, IReadOnlyDictionary<string, string> placeholders)
    {
        Names = names ?? throw new ArgumentNullException(nameof(names));
        Tenant = tenant ?? throw new ArgumentNullException(nameof(tenant));
        Placeholders = placeholders ?? throw new ArgumentNullException(nameof(placeholders));
    }

    public ProductGraphQlNames Names { get; }

    public ProductGraphQlTenantNames Tenant { get; }

    public IReadOnlyDictionary<string, string> Placeholders { get; }

    /// <summary>The scope of the request, or null when the request had no translation (no catalog schema, no products).</summary>
    public static ProductGraphQlNameScope? Of(IDictionary<string, object?>? contextData) =>
        contextData is not null && contextData.TryGetValue(ContextKey, out var value) ? value as ProductGraphQlNameScope : null;

    /// <summary>
    /// The name the client knows for a schema or document name: a placeholder becomes the client's original text, a product name of the
    /// caller's tenant its neutral name. Any other name is returned unchanged.
    /// </summary>
    public string ToClientName(string name)
    {
        if (Placeholders.TryGetValue(name, out var original))
        {
            return original;
        }

        return Tenant.TryToClient(name, out var client) ? client : name;
    }

    /// <summary>Replaces every placeholder and every product name of the caller's tenant in <paramref name="text"/> with the client name.</summary>
    public string? ToClientText(string? text)
    {
        if (string.IsNullOrEmpty(text) ||
            (Placeholders.Count == 0 && Tenant.IsEmpty) ||
            (!text.Contains("autheris_unknown_", StringComparison.Ordinal) && !text.Contains("_t_", StringComparison.Ordinal)))
        {
            return text;
        }

        return NamePattern().Replace(text, m => ToClientName(m.Value));
    }

    /// <summary>The errors of <paramref name="result"/> with client names, for a result without data; any other result is returned as is.</summary>
    public OperationResult MapErrors(OperationResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.Errors is not { Count: > 0 } errors || result.Data is not null)
        {
            return result;
        }

        ImmutableList<IError>.Builder? mapped = null;
        for (var i = 0; i < errors.Count; i++)
        {
            var error = errors[i];
            var rewritten = MapError(error);
            if (!ReferenceEquals(rewritten, error) && mapped is null)
            {
                mapped = ImmutableList.CreateBuilder<IError>();
                for (var j = 0; j < i; j++)
                {
                    mapped.Add(errors[j]);
                }
            }

            mapped?.Add(rewritten);
        }

        return mapped is null ? result : new OperationResult(mapped.ToImmutable()) { ContextData = result.ContextData };
    }

    private IError MapError(IError error)
    {
        var message = ToClientText(error.Message);
        var changed = !string.Equals(message, error.Message, StringComparison.Ordinal);
        Dictionary<string, object?>? extensions = null;
        if (error.Extensions is { Count: > 0 } source)
        {
            foreach (var (key, value) in source)
            {
                if (value is string text && ToClientText(text) is { } mappedText && !string.Equals(mappedText, text, StringComparison.Ordinal))
                {
                    extensions ??= new Dictionary<string, object?>(source, StringComparer.Ordinal);
                    extensions[key] = mappedText;
                }
            }
        }

        if (!changed && extensions is null)
        {
            return error;
        }

        var builder = ErrorBuilder.FromError(error).SetMessage(message!);
        if (extensions is not null)
        {
            foreach (var (key, value) in extensions)
            {
                builder.SetExtension(key, value);
            }
        }

        return builder.Build();
    }

    /// <summary>
    /// The tenant of the request, decided by the server only: an in-process session principal (MCP) contributes its tenant claim alone; an
    /// HTTP request uses the resolved request tenant (claim tenant, or the <c>X-Tenant-ID</c> tenant that a canonical ClusterAdmin selected,
    /// which takes precedence over its home tenant claim). Any other mismatch, an invalid claim or no tenant resolves no tenant, so no neutral
    /// name resolves (fail closed).
    /// </summary>
    public static TenantId ResolveTenant(RequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        try
        {
            if (context.ContextData.TryGetValue(nameof(ClaimsPrincipal), out var overrideObj) && overrideObj is ClaimsPrincipal sessionPrincipal)
            {
                var session = TenantClaimReader.Read(sessionPrincipal);
                return session.Kind == ClaimTenantKind.Valid ? session.Tenant : default;
            }

            var httpContext = context.RequestServices.GetService<IHttpContextAccessor>()?.HttpContext;
            return ResolveHttpTenant(httpContext?.User, httpContext);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return default;
        }
    }

    internal static TenantId ResolveHttpTenant(ClaimsPrincipal? principal, HttpContext? httpContext)
    {
        var claim = TenantClaimReader.Read(principal);
        if (claim.Kind == ClaimTenantKind.Invalid)
        {
            return default;
        }

        TenantId? claimTenant = claim.Kind == ClaimTenantKind.Valid ? claim.Tenant : (TenantId?)null;
        TenantId? requestTenant = null;
        if (httpContext?.Items.TryGetValue(SecurityPrincipalContext.ItemKey, out var secObj) == true && secObj is SecurityPrincipalContext secCtx)
        {
            // A canonical ClusterAdmin that selected a tenant with the validated header acts on that tenant, not on its home tenant claim.
            if (secCtx.TenantSelectedByHeader &&
                secCtx.ResolvedTenant is { } selected && !string.IsNullOrWhiteSpace(selected.Value) &&
                ClusterAdminPolicy.IsCanonicalClusterAdmin(principal))
            {
                return selected;
            }

            if (secCtx.ResolvedTenant is { } resolved && !string.IsNullOrWhiteSpace(resolved.Value))
            {
                requestTenant = resolved;
            }
            else if (!string.IsNullOrWhiteSpace(secCtx.TenantId.Value))
            {
                requestTenant = secCtx.TenantId;
            }
        }
        else if (httpContext?.Items.TryGetValue(SecurityPrincipalContext.TenantIdItemKey, out var tidObj) == true &&
                 tidObj is TenantId itemTenant && !string.IsNullOrWhiteSpace(itemTenant.Value))
        {
            requestTenant = itemTenant;
        }

        if (claimTenant is { } c && requestTenant is { } r && c != r)
        {
            return default;
        }

        return requestTenant ?? claimTenant ?? default;
    }

    /// <summary>The scope of the resolver's request (introspection resolvers), or null.</summary>
    internal static ProductGraphQlNameScope? Of(IResolverContext context) => Of(context.ContextData);

    [GeneratedRegex("autheris_unknown_[0-9a-f]{16}_[0-9]+|(?i:products)_t_[0-9a-f]{16}_[_0-9A-Za-z]*", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();
}

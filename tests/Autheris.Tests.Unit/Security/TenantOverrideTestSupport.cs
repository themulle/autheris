namespace Autheris.Tests.Unit.Security;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Security.Claims;
using Autheris.Api.Security;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

/// <summary>Shared helpers for the single tenant override tests: route inspection and request contexts that carry the factory result.</summary>
internal static class TenantOverrideTestSupport
{
    public sealed class RecordingRouteBuilder(IServiceProvider sp) : IEndpointRouteBuilder
    {
        public IServiceProvider ServiceProvider => sp;
        public ICollection<EndpointDataSource> DataSources { get; } = [];
        public IApplicationBuilder CreateApplicationBuilder() => throw new NotSupportedException();
    }

    /// <summary>Treats every non-primitive handler parameter as a service, so endpoints can be built without a body inference failure.</summary>
    private sealed class AnyServiceProvider(IServiceProvider inner) : IServiceProvider, Microsoft.Extensions.DependencyInjection.IServiceProviderIsService
    {
        public object? GetService(Type serviceType) =>
            serviceType == typeof(Microsoft.Extensions.DependencyInjection.IServiceProviderIsService) ? this : inner.GetService(serviceType);

        public bool IsService(Type serviceType) => true;

        public bool IsKeyedService(Type serviceType, object? serviceKey) => true;
    }

    public static List<RouteEndpoint> MapRoutes(Func<IEndpointRouteBuilder, IEndpointRouteBuilder> map, IServiceProvider? sp = null)
    {
        var builder = new RecordingRouteBuilder(new AnyServiceProvider(sp ?? new ServiceCollection().AddLogging().BuildServiceProvider()));
        map(builder);
        return builder.DataSources.SelectMany(d => d.Endpoints).OfType<RouteEndpoint>().ToList();
    }

    public static RouteEndpoint Find(IEnumerable<RouteEndpoint> endpoints, string method, string pattern) =>
        endpoints.Single(e => string.Equals(e.RoutePattern.RawText, pattern, StringComparison.Ordinal)
            && (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods.Contains(method) ?? false));

    public static IReadOnlyList<string> ParameterNames(RouteEndpoint endpoint) =>
        endpoint.Metadata.OfType<MethodInfo>().First().GetParameters().Select(p => p.Name!).ToList();

    public static DefaultHttpContext Context(IServiceProvider sp, string role, string homeTenant, string? header = null, string sid = "S-1-5-21-TEST")
    {
        var ctx = new DefaultHttpContext { RequestServices = sp };
        if (header is not null)
        {
            ctx.Request.Headers["X-Tenant-ID"] = header;
        }

        ctx.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", sid), new Claim("tenant_id", homeTenant), new Claim(ClaimTypes.Role, role)], "Bearer"));
        ctx.Response.Body = new System.IO.MemoryStream();
        return ctx;
    }

    public static void Resolve(DefaultHttpContext ctx) =>
        ctx.Items[SecurityPrincipalContext.ItemKey] = SecurityContextFactory.CreateFromHttpContext(ctx);

    /// <summary>A recording stand-in for an interface: every call is recorded; the handler may supply a result, otherwise a completed default is returned.</summary>
#pragma warning disable CA1852 // DispatchProxy needs an unsealed proxy type
    public class RecordingProxy : DispatchProxy
    {
        public List<(string Name, object?[] Args)> Calls { get; } = [];

        public Func<MethodInfo, object?[], object?>? Handler { get; set; }

        public static T Create<T>(out RecordingProxy proxy, Func<MethodInfo, object?[], object?>? handler = null)
            where T : class
        {
            var created = Create<T, RecordingProxy>();
            proxy = (RecordingProxy)(object)created;
            proxy.Handler = handler;
            return created;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var a = args ?? [];
            Calls.Add((targetMethod!.Name, a));
            var supplied = Handler?.Invoke(targetMethod, a);
            var returnType = targetMethod.ReturnType;
            if (supplied is not null)
            {
                return supplied;
            }

            if (returnType == typeof(Task))
            {
                return Task.CompletedTask;
            }

            if (returnType.IsGenericType && returnType.GetGenericTypeDefinition() == typeof(Task<>))
            {
                var inner = returnType.GetGenericArguments()[0];
                var value = inner.IsValueType ? Activator.CreateInstance(inner) : null;
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(inner).Invoke(null, [value]);
            }

            return returnType.IsValueType && returnType != typeof(void) ? Activator.CreateInstance(returnType) : null;
        }
    }
#pragma warning restore CA1852
}

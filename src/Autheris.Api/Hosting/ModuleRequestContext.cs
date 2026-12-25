namespace Autheris.Api.Hosting;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Api.Endpoints.Paging;
using Autheris.Api.Errors;
using Autheris.Application.Common.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;

/// <summary>
/// Host implementation of <see cref="IModuleRequestContext"/>: a stateless forwarder to <c>EndpointSecurity</c> and
/// <c>ApiProblems</c> with no logic of its own.
/// </summary>
public sealed class ModuleRequestContext : IModuleRequestContext
{
    public SecurityPrincipalContext GetSecurityContext(HttpContext context) => EndpointSecurity.GetSecurityContext(context);

    public string? GetCallerIdentity(HttpContext context) => EndpointSecurity.GetCallerIdentity(context);

    public bool IsGatewayAdmin(ClaimsPrincipal? principal) => Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(principal);

    public bool IsGlobalGovernanceAdmin(ClaimsPrincipal? principal) => Autheris.Application.Security.ControlPlanePrivileges.IsGatewayAdministrator(principal);

    public IResult? TryApplyBodyLimit(HttpRequest request, long maxBytes, string tooLargeMessage) =>
        EndpointSecurity.TryApplyBodyLimit(request, maxBytes, tooLargeMessage);

    public Task<(string? Body, IResult? Error)> TryReadBodyAsync(HttpRequest request, long maxBytes, string tooLargeMessage, CancellationToken ct) =>
        EndpointSecurity.TryReadBodyAsync(request, maxBytes, tooLargeMessage, ct);

    public Task<IResult> WithBodyLimitAsync(Func<Task<IResult>> action, string tooLargeMessage) =>
        EndpointSecurity.WithBodyLimitAsync(action, tooLargeMessage);

    public IResult NotFound(string detail, HttpContext? ctx = null) => ApiProblems.NotFound(ApiErrorCodes.ResourceNotFound, detail, ctx);

    public IResult BadRequest(string code, string detail, HttpContext? ctx = null) => ApiProblems.BadRequest(code, detail, ctx);

    public IResult Forbidden(HttpContext? ctx = null) => ApiProblems.Forbidden(httpContext: ctx);

    public IResult ServiceUnavailable(string detail, HttpContext? ctx = null) =>
        ApiProblems.ServiceUnavailable(ApiErrorCodes.ServiceUnavailable, detail, ctx);

    public IResult Problem(int status, string code, string detail, HttpContext? ctx = null, IDictionary<string, object?>? extraExtensions = null) =>
        ApiProblems.Problem(status, code, detail, ctx, extraExtensions: extraExtensions);

    public bool TryReadListPage(HttpContext context, string routeId, out ModuleListPage? page, out IResult? problem)
    {
        page = null;
        if (!InMemoryListPaging.TryRead(context, routeId, out var query, out problem))
        {
            return false;
        }

        page = new HostListPage(query);
        return true;
    }

    public IResult OkListPage<T>(HttpContext context, ModuleListPage page, IReadOnlyList<T> authorizedRows, Func<T, string> key)
    {
        ArgumentNullException.ThrowIfNull(authorizedRows);
        var query = page is HostListPage host ? host.Query : throw new ArgumentException("The list page was not issued by the host.", nameof(page));
        return InMemoryListPaging.CheckCeiling(context, authorizedRows.Count)
            ?? Results.Ok(query.Slice(authorizedRows, key, static row => row, withTotal: true));
    }

    public IResult OkStorePage<T>(HttpContext context, ModuleListPage page, IReadOnlyList<T> rows, string? nextPosition) =>
        page is HostListPage host
            ? Results.Ok(new Page<T>(rows, host.Query.NextCursor(nextPosition), null))
            : throw new ArgumentException("The list page was not issued by the host.", nameof(page));

    private sealed class HostListPage(InMemoryListPaging query) : ModuleListPage
    {
        public InMemoryListPaging Query { get; } = query;

        public override int Limit => Query.Page.Limit;

        public override string? Position => Query.Position;
    }
}

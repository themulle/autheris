namespace Autheris.Modules.DataProducts.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Domain.Security;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;
using HttpResults = Microsoft.AspNetCore.Http.Results;

/// <summary>A host request context for endpoint tests: problems are plain status results, nothing else is used by the data products routes.</summary>
internal sealed class FakeRequestContext : IModuleRequestContext
{
    /// <summary>The security context the route sees; unset means a test that does not need one.</summary>
    public SecurityPrincipalContext? Context { get; init; }

    /// <summary>The code of the last problem.</summary>
    public string? LastCode { get; private set; }

    public SecurityPrincipalContext GetSecurityContext(HttpContext context) => Context ?? throw new NotSupportedException();

    public string? GetCallerIdentity(HttpContext context) => null;

    public bool IsGatewayAdmin(ClaimsPrincipal? principal) => false;

    public bool IsGlobalGovernanceAdmin(ClaimsPrincipal? principal) => false;

    public IResult? TryApplyBodyLimit(HttpRequest request, long maxBytes, string tooLargeMessage) => null;

    public async Task<(string? Body, IResult? Error)> TryReadBodyAsync(HttpRequest request, long maxBytes, string tooLargeMessage, CancellationToken ct)
    {
        using var reader = new StreamReader(request.Body);
        return (await reader.ReadToEndAsync(ct), null);
    }

    public Task<IResult> WithBodyLimitAsync(Func<Task<IResult>> action, string tooLargeMessage) => action();

    public IResult NotFound(string detail, HttpContext? ctx = null) => HttpResults.StatusCode(StatusCodes.Status404NotFound);

    public IResult BadRequest(string code, string detail, HttpContext? ctx = null) => HttpResults.StatusCode(StatusCodes.Status400BadRequest);

    public IResult Forbidden(HttpContext? ctx = null) => HttpResults.StatusCode(StatusCodes.Status403Forbidden);

    public IResult ServiceUnavailable(string detail, HttpContext? ctx = null) => HttpResults.StatusCode(StatusCodes.Status503ServiceUnavailable);

    public IResult Problem(int status, string code, string detail, HttpContext? ctx = null, IDictionary<string, object?>? extraExtensions = null)
    {
        LastCode = code;
        return HttpResults.StatusCode(status);
    }

    public ModuleListPage? Page { get; init; }

    public bool TryReadListPage(HttpContext context, string routeId, out ModuleListPage? page, out IResult? problem)
    {
        (page, problem) = (Page, null);
        return Page is not null;
    }

    public IResult OkStorePage<T>(HttpContext context, ModuleListPage page, IReadOnlyList<T> rows, string? nextPosition) => HttpResults.Ok(new { items = rows, next = nextPosition });

    public IResult OkListPage<T>(HttpContext context, ModuleListPage page, IReadOnlyList<T> authorizedRows, Func<T, string> key) => throw new NotSupportedException();
}

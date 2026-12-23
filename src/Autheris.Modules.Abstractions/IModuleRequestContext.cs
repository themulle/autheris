using System;
using System.Collections.Generic;
using System.Security.Claims;
using Autheris.Domain.Common;
using Autheris.Domain.Security;
using Microsoft.AspNetCore.Http;

namespace Autheris.Modules.Abstractions;

/// <summary>
/// Host-provided request helpers for module endpoints. The host implementation forwards every member 1:1 to the
/// helper the core endpoints use, so a module can never drift from the host's admin and problem handling.
/// Modules receive it by minimal-API parameter injection; it is a protected host service and cannot be replaced.
/// </summary>
public interface IModuleRequestContext
{

    SecurityPrincipalContext GetSecurityContext(HttpContext context);

    string? GetCallerIdentity(HttpContext context);

    bool IsGatewayAdmin(ClaimsPrincipal? principal);

    bool IsGlobalGovernanceAdmin(ClaimsPrincipal? principal);

    /// <summary>Tightens the server-side body limit; returns a 413 problem when the declared length is already too large.</summary>
    IResult? TryApplyBodyLimit(HttpRequest request, long maxBytes, string tooLargeMessage);

    Task<(string? Body, IResult? Error)> TryReadBodyAsync(HttpRequest request, long maxBytes, string tooLargeMessage, CancellationToken ct);

    Task<IResult> WithBodyLimitAsync(Func<Task<IResult>> action, string tooLargeMessage);

    IResult NotFound(string detail, HttpContext? ctx = null);

    IResult BadRequest(string code, string detail, HttpContext? ctx = null);

    IResult Forbidden(HttpContext? ctx = null);

    IResult ServiceUnavailable(string detail, HttpContext? ctx = null);

    IResult Problem(int status, string code, string detail, HttpContext? ctx = null, IDictionary<string, object?>? extraExtensions = null);

    /// <summary>
    /// Binds <c>cursor</c> and <c>limit</c> of a list route (default 50, at most 200), refuses the retired paging names and a repeated or
    /// malformed value, and verifies the cursor against the caller, route and query. Call it after the route's own gate.
    /// </summary>
    bool TryReadListPage(HttpContext context, string routeId, out ModuleListPage? page, out IResult? problem);

    /// <summary>
    /// Answers one page of the <paramref name="authorizedRows"/> as the common list envelope: ordered by the ordinal <paramref name="key"/>
    /// (unique per row), strictly after the cursor position, with a signed <c>nextCursor</c>. The rows must already be authorized and
    /// filtered; <c>totalCount</c> is their count. A set above the host's row ceiling is refused with 400.
    /// </summary>
    IResult OkListPage<T>(HttpContext context, ModuleListPage page, IReadOnlyList<T> authorizedRows, Func<T, string> key);

    /// <summary>
    /// Answers one page a store has already read (at most <see cref="ModuleListPage.Limit"/> rows after <see cref="ModuleListPage.Position"/>) as the
    /// common list envelope. <paramref name="nextPosition"/> goes into the signed cursor; null ends the list. For lists above
    /// <see cref="ModuleListPage.RowCeiling"/> rows. The rows must already be authorized.
    /// </summary>
    IResult OkStorePage<T>(HttpContext context, ModuleListPage page, IReadOnlyList<T> rows, string? nextPosition) => throw new NotSupportedException();
}

/// <summary>The host's handle for one bound list request; obtained from <see cref="IModuleRequestContext.TryReadListPage"/>.</summary>
public abstract class ModuleListPage
{
    /// <summary>
    /// Most authorized rows one list request may slice. A module that loads its rows may stop at <c>RowCeiling + 1</c> rows: the host
    /// refuses a set above the ceiling, so the extra row is enough to detect the overflow.
    /// </summary>
    public const int RowCeiling = 10_000;

    /// <summary>The bound page size.</summary>
    public virtual int Limit => 0;

    /// <summary>The verified position of the cursor, or null for the first page.</summary>
    public virtual string? Position => null;
}

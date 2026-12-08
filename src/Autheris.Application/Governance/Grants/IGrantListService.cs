namespace Autheris.Application.Governance.Grants;

using System;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Paging;

/// <summary>
/// The one grant list: resolves what the caller may see, validates the filters against that view and reads one page. Every channel
/// that lists grants goes through it.
/// </summary>
public interface IGrantListService
{
    /// <summary>
    /// Resolves the view and decides every 403 and 404 before any consent is read. The returned scope is the only input of
    /// <see cref="ReadAsync"/>.
    /// </summary>
    Task<GrantListScope> AuthorizeAsync(GrantListCaller caller, GrantListFilter filter, CancellationToken ct = default);

    /// <summary>Reads one page for an authorized scope; throws <see cref="InvalidOperationException"/> when the scope was not authorized.</summary>
    Task<ConsentPage> ReadAsync(GrantListScope scope, Guid? afterId, int limit, CancellationToken ct = default);
}

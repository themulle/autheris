namespace Autheris.Application.Sql.Paging;

using System;
using Autheris.Domain.Options;

/// <summary>The paging limits the WebSQL engine enforces, in one place for the request validation, the OpenAPI document and the query guide.</summary>
public static class WebSqlPagingLimits
{
    /// <summary>
    /// The largest <c>page.size</c>: <c>WebSql:MaxAllowedRows</c> (0 = no bound), never above the largest size a page token carries
    /// (<see cref="WebSqlPageTokenCodec.MaxPageSize"/>), so every accepted page size can be continued.
    /// </summary>
    public static long MaxPageSize(WebSqlOptions webSql)
    {
        ArgumentNullException.ThrowIfNull(webSql);
        return webSql.MaxAllowedRows > 0 ? Math.Min(webSql.MaxAllowedRows, WebSqlPageTokenCodec.MaxPageSize) : WebSqlPageTokenCodec.MaxPageSize;
    }
}

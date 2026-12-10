namespace Autheris.Tests.Unit.DataApi;

using System;
using System.IO;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>A dataset hidden from the caller and one that does not exist answer with the same bytes on the REST data route.</summary>
public sealed class IndistinguishableDenialTests
{
    private sealed class ThrowingQueryService(Exception error) : IGovernedDataQueryService
    {
        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default) =>
            Task.FromException<DatasetQueryEnvelope>(error);
    }

    private static async Task<(int Status, string ContentType, byte[] Body)> RunAsync(string table, Exception error)
    {
        var ctx = new DefaultHttpContext();
        ctx.Response.Body = new MemoryStream();
        ctx.TraceIdentifier = Guid.NewGuid().ToString("N");
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u"), new Claim("tenant", "default")], "Bearer"));

        await DatasetDataEndpoints.HandleQueryThreePartAsync("sales", "dbo", table, ctx, new ThrowingQueryService(error), NullLoggerFactory.Instance, CancellationToken.None);

        return (ctx.Response.StatusCode, ctx.Response.ContentType ?? string.Empty, ((MemoryStream)ctx.Response.Body).ToArray());
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task HiddenAndMissingDataset_AreByteIdentical_AfterConversion()
    {
        var missing = await RunAsync("does_not_exist", new TableNotFoundException(new TableIdentifier("sales", "dbo", "does_not_exist")));
        var hidden = await RunAsync("salaries", new UnauthorizedAccessException("Table 'sales.dbo.salaries' is not active."));
        var denied = await RunAsync("payroll", new GatewaySecurityException("policy denied payroll", "ACCESS_DENIED"));

        missing.Status.ShouldBe(StatusCodes.Status403Forbidden);
        missing.ContentType.ShouldBe("application/problem+json");
        hidden.Status.ShouldBe(missing.Status);
        denied.Status.ShouldBe(missing.Status);
        hidden.Body.ShouldBe(missing.Body);
        denied.Body.ShouldBe(missing.Body);

        var text = System.Text.Encoding.UTF8.GetString(missing.Body);
        text.ShouldContain("\"code\":\"ACCESS_DENIED\"");
        text.ShouldNotContain("does_not_exist");
        text.ShouldNotContain("traceId");
    }
}

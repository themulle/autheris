namespace Autheris.Tests.Unit.DataApi;

using System;
using System.IO;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.DataSources.Interfaces;
using Autheris.Application.Mcp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

/// <summary>
/// Issue #1817 (CH2-4): the transport gate's refusal of a source that is unknown or not enabled (reached when the source is disabled between
/// the rewrite and the gate) answers on REST data and MCP <c>query_dataset</c> exactly like a missing (hidden) dataset, as OData already
/// does, so it is no existence oracle. A transport refusal of an enabled source keeps its stable code.
/// </summary>
[Trait("Category", "Security")]
public sealed class SourceNotUsableChannelParityTests
{
    private sealed class ThrowingDataQueryService(Exception failure) : IGovernedDataQueryService
    {
        public Task<DatasetQueryEnvelope> ExecuteQueryAsync(DatasetQueryRequest request, RequestContext context, CancellationToken ct = default) =>
            Task.FromException<DatasetQueryEnvelope>(failure);
    }

    private static Exception Missing() => new TableNotFoundException(new TableIdentifier("sales", "dbo", "customers"));

    private static Exception DisabledAtTheGate() => new TransportNotAllowedException("sales", DataSourceTransportFlags.Rest) { SourceNotUsable = true };

    private static Exception DisabledAtTheRewrite() => Autheris.Application.Sql.Services.SqlDataSourceResolver.TableDenied(
        new TrinoSqlEngine.Analysis.TableAccessTarget("sales", "dbo", "customers", null, "sales.dbo.customers"),
        Autheris.Application.Sql.DmlDenyCodes.DataSourceNotAllowed);

    private static async Task<(int Status, string Code, string Detail, string Raw)> RestAsync(Exception failure)
    {
        var ctx = new DefaultHttpContext();
        ctx.Response.Body = new MemoryStream();
        ctx.User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "u"), new Claim("tenant", "default")], "Bearer"));

        await DatasetDataEndpoints.HandleQueryThreePartAsync(
            "sales", "dbo", "customers", ctx, new ThrowingDataQueryService(failure), NullLoggerFactory.Instance, CancellationToken.None);

        ctx.Response.Body.Position = 0;
        var raw = await new StreamReader(ctx.Response.Body).ReadToEndAsync();
        var body = JsonDocument.Parse(raw).RootElement;
        return (ctx.Response.StatusCode, body.GetProperty("code").GetString()!, body.TryGetProperty("detail", out var d) ? d.GetString() ?? "" : "", raw);
    }

    [Fact]
    public async Task RestData_DisabledSourceAtTheTransportGate_AnswersLikeAMissingDataset()
    {
        var missing = await RestAsync(Missing());
        var gate = await RestAsync(DisabledAtTheGate());
        var rewrite = await RestAsync(DisabledAtTheRewrite());

        foreach (var answer in new[] { gate, rewrite })
        {
            answer.Status.ShouldBe(missing.Status);
            answer.Code.ShouldBe(missing.Code);
            answer.Detail.ShouldBe(missing.Detail);
            answer.Raw.ShouldNotContain(TransportNotAllowedException.Code);
        }

        missing.Status.ShouldBe(StatusCodes.Status403Forbidden);
    }

    [Fact]
    public async Task RestData_TransportRefusalOfAnEnabledSource_KeepsItsCode()
    {
        var refused = await RestAsync(new TransportNotAllowedException("sales", DataSourceTransportFlags.Rest));

        refused.Status.ShouldBe(StatusCodes.Status403Forbidden);
        refused.Code.ShouldBe(TransportNotAllowedException.Code);
    }

    [Fact]
    public void McpQueryDataset_DisabledSourceAtTheTransportGate_AnswersLikeAMissingDataset()
    {
        McpToolError.TryMapQueryDatasetFailure(Missing(), out var missing).ShouldBeTrue();
        McpToolError.TryMapQueryDatasetFailure(DisabledAtTheGate(), out var gate).ShouldBeTrue();
        McpToolError.TryMapQueryDatasetFailure(DisabledAtTheRewrite(), out var rewrite).ShouldBeTrue();

        gate.ShouldBe(missing);
        rewrite.ShouldBe(missing);
        gate.ShouldContain(McpErrorCodes.DatasetNotFound);
        gate.ShouldNotContain(TransportNotAllowedException.Code);
        McpToolError.TryMapQueryDatasetFailure(new TransportNotAllowedException("sales", DataSourceTransportFlags.Mcp), out _)
            .ShouldBeFalse("a transport refusal of an enabled source keeps its own result at the tool boundary");
    }

    [Fact]
    public void SourceNotUsableDenial_CoversTheTransportGateForm()
    {
        Autheris.Application.Sql.Services.SqlDataSourceResolver.IsSourceNotUsableDenial(DisabledAtTheGate()).ShouldBeTrue();
        Autheris.Application.Sql.Services.SqlDataSourceResolver.IsSourceNotUsableDenial(DisabledAtTheRewrite()).ShouldBeTrue();
        Autheris.Application.Sql.Services.SqlDataSourceResolver.IsSourceNotUsableDenial(
            new TransportNotAllowedException("sales", DataSourceTransportFlags.Rest)).ShouldBeFalse();
    }
}

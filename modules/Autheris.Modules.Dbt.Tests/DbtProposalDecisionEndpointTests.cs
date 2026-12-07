namespace Autheris.Modules.Dbt.Tests;

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Catalog.Semantic;
using Autheris.Domain.Audit;
using Autheris.Modules.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Shouldly;
using Xunit;

/// <summary>Decision sub-resource of a dbt proposal: ClusterAdmin gate first, strict action, REJECT audited as a denial.</summary>
[Trait("Category", "Security")]
public sealed class DbtProposalDecisionEndpointTests
{
    private readonly IModuleRequestContext _requestContext = Substitute.For<IModuleRequestContext>();
    private readonly IDbtMetadataIngestionService _service = Substitute.For<IDbtMetadataIngestionService>();

    public DbtProposalDecisionEndpointTests()
    {
        _requestContext.GetCallerIdentity(Arg.Any<HttpContext>()).Returns("S-1-5-21-ADMIN");
        _requestContext.TryReadBodyAsync(Arg.Any<HttpRequest>(), Arg.Any<long>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(async ci => ((string?)await new StreamReader(ci.Arg<HttpRequest>().Body).ReadToEndAsync(), (IResult?)null));
        _requestContext.BadRequest(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<HttpContext?>()).Returns(Results.StatusCode(StatusCodes.Status400BadRequest));
        _requestContext.NotFound(Arg.Any<string>(), Arg.Any<HttpContext?>()).Returns(Results.StatusCode(StatusCodes.Status404NotFound));
        _requestContext.Problem(Arg.Any<int>(), Arg.Any<string>(), Arg.Any<string>(), Arg.Any<HttpContext?>(), Arg.Any<IDictionary<string, object?>?>())
            .Returns(ci => Results.StatusCode(ci.Arg<int>()));
    }

    private static DefaultHttpContext Context(string body)
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        context.Features.Set(new AuditContext());
        return context;
    }

    private async Task<int> DecideAsync(HttpContext context, bool clusterAdmin = true)
    {
        _requestContext.IsGlobalGovernanceAdmin(Arg.Any<System.Security.Claims.ClaimsPrincipal?>()).Returns(clusterAdmin);
        var result = await DbtEndpoints.HandleProposalDecisionAsync(_requestContext, Guid.NewGuid(), _service, context);
        context.Response.Body = new MemoryStream();
        await result.ExecuteAsync(context);
        return context.Response.StatusCode;
    }

    [Theory]
    [InlineData("""{"action":"APPROVE"}""")]
    [InlineData("""{"action":"REJECT"}""")]
    [InlineData("""{"action":"bogus"}""")]
    public async Task NonClusterAdmin_Approve_And_Reject_Forbidden(string body)
    {
        var context = Context(body);

        (await DecideAsync(context, clusterAdmin: false)).ShouldBe(StatusCodes.Status403Forbidden);

        await _service.DidNotReceiveWithAnyArgs().ApproveProposalAsync(default, default!, default);
        await _service.DidNotReceiveWithAnyArgs().RejectProposalAsync(default, default!, default);
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task Reject_AuditConsentDenied()
    {
        var context = Context("""{"action":"REJECT"}""");

        (await DecideAsync(context)).ShouldBe(StatusCodes.Status200OK);

        context.Features.Get<AuditContext>()!.EventType.ShouldBe(AuditEventTypes.ConsentDenied);
        await _service.ReceivedWithAnyArgs(1).RejectProposalAsync(default, default!, default);
    }

    [Fact]
    public async Task Approve_KeepsDefaultAuditType()
    {
        var context = Context("""{"action":"APPROVE"}""");

        (await DecideAsync(context)).ShouldBe(StatusCodes.Status200OK);

        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
        await _service.ReceivedWithAnyArgs(1).ApproveProposalAsync(default, default!, default);
    }

    [Theory]
    [InlineData("""{"action":"approve"}""")]
    [InlineData("""{"action":"Reject"}""")]
    [InlineData("""{"reason":"x"}""")]
    [InlineData("""{"action":"APPROVE","extra":1}""")]
    [InlineData("""{"action":"REJECT","reason":"x"}""")]
    [InlineData("not json")]
    [InlineData("")]
    public async Task InvalidAction_Returns400_NothingDecided(string body)
    {
        var context = Context(body);

        (await DecideAsync(context)).ShouldBe(StatusCodes.Status400BadRequest);

        await _service.DidNotReceiveWithAnyArgs().ApproveProposalAsync(default, default!, default);
        await _service.DidNotReceiveWithAnyArgs().RejectProposalAsync(default, default!, default);
        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task Reject_AfterApprove_Returns409_AndIsNotAuditedAsDenied()
    {
        // SEC-1621-6: a REJECT that did not happen is never recorded as a denial.
        _service.RejectProposalAsync(default, default!, default).ThrowsAsyncForAnyArgs(new InvalidOperationException("not pending"));
        var context = Context("""{"action":"REJECT"}""");

        (await DecideAsync(context)).ShouldBe(StatusCodes.Status409Conflict);

        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }

    [Fact]
    public async Task Reject_UnknownProposal_Returns404_AndIsNotAuditedAsDenied()
    {
        // SEC-1621-6
        _service.RejectProposalAsync(default, default!, default).ThrowsAsyncForAnyArgs(new KeyNotFoundException());
        var context = Context("""{"action":"REJECT"}""");

        (await DecideAsync(context)).ShouldBe(StatusCodes.Status404NotFound);

        context.Features.Get<AuditContext>()!.EventType.ShouldBeNull();
    }
}

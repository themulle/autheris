namespace Autheris.Tests.Unit.Governance;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Audit;
using Autheris.Application.Catalog.Interfaces;
using Autheris.Application.Governance;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>WP-ARC-B-07: role and domain authorization and the success audit of the OpenAPI ingestion live in the use case.</summary>
public sealed class OpenApiIngestionUseCaseTests
{
    private static ClaimsPrincipal User(string role) =>
        new(new ClaimsIdentity([new Claim("user_sid", "S-1-5-21-PUB"), new Claim(ClaimTypes.Role, role)], "Test", ClaimTypes.Name, ClaimTypes.Role));

    private static OpenApiIngestionResult Ok() => new(true, "Svc", 2, 5, ["a", "b"], []);

    private static (OpenApiIngestionUseCase Sut, IOpenApiIngestionService Ingestion, IAuditWriter Audit) Create(OpenApiIngestionResult? result = null)
    {
        var ingestion = Substitute.For<IOpenApiIngestionService>();
        ingestion.IngestOpenApiJsonAsync(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(result ?? Ok());
        var audit = Substitute.For<IAuditWriter>();
        return (new OpenApiIngestionUseCase(ingestion, audit), ingestion, audit);
    }

    [Fact]
    public async Task NonAdminCaller_IsDenied_AndDenialIsAudited()
    {
        var (sut, ingestion, audit) = Create();

        var outcome = await sut.IngestAsync(User("StandardUser"), null, null, "{}", "t", CancellationToken.None);

        outcome.Kind.ShouldBe(OpenApiIngestionOutcomeKind.Forbidden);
        await ingestion.DidNotReceiveWithAnyArgs().IngestOpenApiJsonAsync(default!, default!, default, default);
        await audit.DidNotReceiveWithAnyArgs().RecordRequiredAsync(default!, default);
    }

    [Fact]
    public async Task Without_domain_both_admin_and_publisher_default_to_the_external_domain()
    {
        var (sut, ingestion, _) = Create();

        await sut.IngestAsync(User("GovernanceAdmin"), null, null, "{}", "t", CancellationToken.None);
        await sut.IngestAsync(User("SchemaPublisher"), null, null, "{}", "t", CancellationToken.None);

        await ingestion.Received(2).IngestOpenApiJsonAsync("{}", "external", null, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task Success_AuditsAfterCommit_WithoutTheRequestToken()
    {
        var (sut, _, audit) = Create();
        using var cts = new CancellationTokenSource();

        var outcome = await sut.IngestAsync(User("SchemaPublisher"), "external", "https://x", "{}", "trace-1", cts.Token);

        outcome.Kind.ShouldBe(OpenApiIngestionOutcomeKind.Ingested);
        await audit.Received(1).RecordRequiredAsync(
            Arg.Is<AuditLogEntry>(e => e.EventType == "OPENAPI_CATALOG_INGESTED" && e.TraceId == "trace-1" && e.TargetTable == "external" && e.Decision == "ALLOW"),
            Arg.Is<CancellationToken>(t => !t.CanBeCanceled));
    }

    [Fact]
    public async Task FailedIngestion_IsRejected_WithoutAudit()
    {
        var (sut, _, audit) = Create(new OpenApiIngestionResult(false, "", 0, 0, [], [], "bad"));

        var outcome = await sut.IngestAsync(User("SchemaPublisher"), null, null, "{}", "t", CancellationToken.None);

        outcome.Kind.ShouldBe(OpenApiIngestionOutcomeKind.Rejected);
        outcome.Result!.ErrorMessage.ShouldBe("bad");
        await audit.DidNotReceiveWithAnyArgs().RecordRequiredAsync(default!, default);
    }

    [Fact]
    public void IsAuthorized_AcceptsAnyDomainForAPublisher_AndRefusesOtherRoles()
    {
        var (sut, _, _) = Create();
        var publisher = User("SchemaPublisher");

        sut.IsAuthorized(publisher, "  EXTERNAL ").ShouldBeTrue();
        sut.IsAuthorized(publisher, "sales").ShouldBeTrue();
        sut.IsAuthorized(User("StandardUser"), null).ShouldBeFalse();
        sut.HasPublishRole(User("StandardUser")).ShouldBeFalse();
        sut.HasPublishRole(publisher).ShouldBeTrue();
    }
}

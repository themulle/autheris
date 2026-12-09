namespace Autheris.Tests.Unit.Governance.Classification;

using Autheris.Application.Governance.Classification;
using Autheris.Application.Governance.Domains;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class IngestionColumnWriterTests
{
    private static readonly ColumnClassificationEdit Edit = new(["PII"], null, null, null);

    [Theory]
    [InlineData("S-1-5-21-1000")]
    [InlineData("alice")]
    [InlineData("system:")]
    [InlineData("")]
    [InlineData("  ")]
    public async Task ApplyAsync_RejectsActorThatIsNotASystemIdentity_AndNeverReachesService(string actor)
    {
        var service = new CapturingService();
        var writer = new IngestionColumnWriter(NullLogger<IngestionColumnWriter>.Instance, service);

        await Should.ThrowAsync<ArgumentException>(() => writer.ApplyAsync(actor, null, Guid.NewGuid(), Edit, false, "dbt table", "t.c", [], CancellationToken.None));

        service.Callers.ShouldBeEmpty();
    }

    [Fact]
    public async Task ApplyAsync_AlwaysWritesWithTheIngestionCallerKind()
    {
        var service = new CapturingService();
        var writer = new IngestionColumnWriter(NullLogger<IngestionColumnWriter>.Instance, service);

        var result = await writer.ApplyAsync("system:dbt-sync", null, Guid.NewGuid(), Edit, false, "dbt table", "t.c", [], CancellationToken.None);

        result.Applied.ShouldBeTrue();
        var caller = service.Callers.ShouldHaveSingleItem();
        caller.Kind.ShouldBe(ColumnWriterKind.Ingestion);
        caller.Source.ShouldBe(ClassificationSource.Ingestion);
        caller.RequiresAuthorization.ShouldBeFalse();
        caller.OwnSourceRemovalsOnly.ShouldBeTrue();
        caller.Actor.Value.ShouldBe("system:dbt-sync");
    }

    private sealed class CapturingService : IColumnClassificationService
    {
        public List<ColumnClassificationCaller> Callers { get; } = [];

        public Task<DomainServiceResult<ColumnClassificationOutcome>> ApplyAsync(
            ColumnClassificationCaller caller, ColumnRef column, ColumnClassificationEdit edit, bool dryRun, CancellationToken ct = default)
        {
            Callers.Add(caller);
            return Task.FromResult(new DomainServiceResult<ColumnClassificationOutcome>(
                DomainServiceStatus.Ok,
                new ColumnClassificationOutcome("c", "d", "c", ColumnWriteOutcome.Applied, dryRun, ColumnClassificationState.Empty)));
        }
    }
}

namespace Autheris.Tests.Unit.Catalog;

using System.Threading.Tasks;
using Autheris.Application.Catalog.Sync;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed partial class HttpApiSyncTests
{
    [Fact]
    [Trait("Category", "Security")]
    public async Task SEC_SourceOfAnotherRepository_CannotBeDeclaredForNewTables()
    {
        var (service, repo, _) = CreateHarness();
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/repo-a"));
        var tablesBefore = repo.Tables.Count;

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/x.api.yaml", ValidApiYaml + "\nschema: other_tools\n"),
                new HttpApiSyncFile("apis/x.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/repo-b");

        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.PlanAsync(request))).Reason.ShouldBe(HttpApiSyncReasons.RepositoryMismatch);
        (await Should.ThrowAsync<HttpApiSyncRejectedException>(() => service.ApplyAsync(request))).Reason.ShouldBe(HttpApiSyncReasons.RepositoryMismatch);
        repo.Tables.Count.ShouldBe(tablesBefore);
        repo.Tables.ShouldNotContainKey(new TableIdentifier("default", "other_tools", "customer"));
    }

    [Fact]
    public async Task SourceOfTheSameRepository_CanDeclareAnotherSchema()
    {
        var (service, repo, _) = CreateHarness();
        await service.ApplyAsync(new HttpApiSyncRequest(
            DefaultCaller(),
            ValidCommit,
            [
                new HttpApiSyncFile("apis/crm.api.yaml", ValidApiYaml),
                new HttpApiSyncFile("apis/crm.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/repo-a"));

        var request = new HttpApiSyncRequest(
            DefaultCaller(),
            NextCommit,
            [
                new HttpApiSyncFile("apis/x.api.yaml", ValidApiYaml + "\nschema: other_tools\n"),
                new HttpApiSyncFile("apis/x.openapi.json", SampleOpenApiJson)
            ],
            Repository: "org/repo-a");
        var plan = await service.PlanAsync(request);

        await service.ApplyAsync(request with { PlanHash = plan.PlanHash });

        repo.Tables.ShouldContainKey(new TableIdentifier("default", "other_tools", "customer"));
    }
}

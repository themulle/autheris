namespace Autheris.Tests.Unit.Governance.Classification;

using System;
using System.IO;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Application.Common;
using Autheris.Application.Policy.Classification;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Tests.Common.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

/// <summary>
/// Optional <c>If-Match</c> (the row version) and dry run on the classification vocabulary and mask rule writes: the precondition is judged
/// only after the scope authorization, a stale value writes nothing, and a dry run validates like the write without storing.
/// </summary>
[Trait("Category", "Security")]
public sealed class ClassificationWriteConditionTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private static readonly DateTimeOffset Now = new(2026, 12, 9, 9, 0, 0, TimeSpan.Zero);

    private static ClassificationAdminCaller GovernanceAdmin() => new(TenantA, "S-1-GOV", IsClusterAdmin: false, IsGovernanceAdmin: true);
    private static ClassificationAdminCaller Stranger() => new(TenantA, "S-1-STRANGER", IsClusterAdmin: false, IsGovernanceAdmin: false);

    private static (ClassificationAdminService Service, TestInMemoryClassificationStore Store) Build()
    {
        var store = new TestInMemoryClassificationStore(TenantA.Value);
        return (new ClassificationAdminService(store, new InMemoryTableMetadataRepository(), null, new FakeTimeProvider(Now)), store);
    }

    private static ClassificationDefinitionInput Definition(string name) => new(name, null, null, 50);

    private static MaskRuleInput Rule() => new(MaskFunction.Redact, null, null);

    [Fact]
    public async Task Classification_stale_if_match_returns_412_without_write()
    {
        var (service, store) = Build();
        var created = await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant);
        created.IsOk.ShouldBeTrue();

        var stale = await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v2"), ClassificationAdminScope.Tenant, ifMatch: ["99"]);
        var staleRule = await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant, ifMatch: ["99"]);

        stale.Status.ShouldBe(ClassificationAdminStatus.PreconditionFailed);
        staleRule.Status.ShouldBe(ClassificationAdminStatus.PreconditionFailed);
        store.Definitions["CUSTOM"].DisplayName.ShouldBe("v1");
        store.MaskRules.ContainsKey("CUSTOM").ShouldBeFalse();
    }

    [Fact]
    public async Task Matching_if_match_writes_the_next_version()
    {
        var (service, store) = Build();
        var created = (await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant)).Value!;

        var updated = await service.UpsertClassificationAsync(
            GovernanceAdmin(), "CUSTOM", Definition("v2"), ClassificationAdminScope.Tenant, ifMatch: [ClassificationAdminService.EntityTag(created.Version)]);

        updated.IsOk.ShouldBeTrue();
        store.Definitions["CUSTOM"].Version.ShouldBe(created.Version + 1);
    }

    [Fact]
    public async Task Star_on_missing_classification_returns_412_and_creates_nothing()
    {
        var (service, store) = Build();

        var result = await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant, ifMatch: [EntityTagMatch.Any]);

        result.Status.ShouldBe(ClassificationAdminStatus.PreconditionFailed);
        store.Definitions.ContainsKey("CUSTOM").ShouldBeFalse();
    }

    [Fact]
    public async Task Unauthorized_caller_gets_403_not_412()
    {
        var (service, _) = Build();

        var result = await service.UpsertClassificationAsync(Stranger(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant, ifMatch: ["99"]);

        result.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
    }

    [Fact]
    public async Task DryRun_writes_nothing_and_needs_same_authorization()
    {
        var (service, store) = Build();

        var preview = await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant, dryRun: true);
        var rulePreview = await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant, dryRun: true);
        var denied = await service.UpsertClassificationAsync(Stranger(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant, dryRun: true);
        var invalid = await service.UpsertClassificationAsync(
            GovernanceAdmin(), "CUSTOM", new ClassificationDefinitionInput("v1", null, "NO_SUCH_PARENT", 50), ClassificationAdminScope.Tenant, dryRun: true);

        preview.IsOk.ShouldBeTrue();
        preview.Value!.Version.ShouldBe(1);
        rulePreview.IsOk.ShouldBeTrue();
        denied.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
        invalid.Status.ShouldBe(ClassificationAdminStatus.Invalid);
        store.Definitions.ContainsKey("CUSTOM").ShouldBeFalse();
        store.MaskRules.ContainsKey("CUSTOM").ShouldBeFalse();
    }

    [Fact]
    public async Task Precondition_failed_maps_to_the_one_412_code_without_state()
    {
        var context = new DefaultHttpContext { RequestServices = new ServiceCollection().AddLogging().BuildServiceProvider() };
        context.Response.Body = new MemoryStream();

        var result = ClassificationAdminEndpoints.ToResult(
            ClassificationAdminResults.Fail<DataClassification>(ClassificationAdminStatus.PreconditionFailed, "PRECONDITION_FAILED", "internal"), context, c => c);
        await result.ExecuteAsync(context);
        context.Response.Body.Position = 0;
        var body = await new StreamReader(context.Response.Body).ReadToEndAsync();

        context.Response.StatusCode.ShouldBe(StatusCodes.Status412PreconditionFailed);
        body.ShouldContain("PRECONDITION_FAILED");
        body.ShouldNotContain("internal");
    }
}

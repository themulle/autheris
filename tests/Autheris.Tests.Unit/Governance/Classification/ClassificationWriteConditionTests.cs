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
    public async Task Concurrent_writer_after_read_returns_412_without_write()
    {
        var (service, store) = Build();
        var created = (await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant)).Value!;
        var tag = ClassificationAdminService.EntityTag(created.Version);

        // Another writer commits between the service's read (where the tag still matches) and the store's compare-and-set.
        store.BeforeConditionalWrite = () => store.Definitions["CUSTOM"] = store.Definitions["CUSTOM"] with { DisplayName = "other", Version = created.Version + 1 };
        var result = await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("mine"), ClassificationAdminScope.Tenant, ifMatch: [tag]);

        result.Status.ShouldBe(ClassificationAdminStatus.PreconditionFailed);
        store.Definitions["CUSTOM"].DisplayName.ShouldBe("other");
    }

    [Fact]
    public async Task Create_only_precondition_creates_once_and_refuses_an_existing_rule()
    {
        var (service, store) = Build();

        var first = await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant, ifMatch: EntityTagMatch.CreateOnly);
        var second = await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant, ifMatch: EntityTagMatch.CreateOnly);

        first.IsOk.ShouldBeTrue();
        second.Status.ShouldBe(ClassificationAdminStatus.PreconditionFailed);
        store.MaskRules["CUSTOM"].Version.ShouldBe(1);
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
        preview.Value!.Version.ShouldBe(0, "a dry run of a row that does not exist yet names no version");
        rulePreview.Value!.Version.ShouldBe(0);
        rulePreview.IsOk.ShouldBeTrue();
        denied.Status.ShouldBe(ClassificationAdminStatus.Forbidden);
        invalid.Status.ShouldBe(ClassificationAdminStatus.Invalid);
        store.Definitions.ContainsKey("CUSTOM").ShouldBeFalse();
        store.MaskRules.ContainsKey("CUSTOM").ShouldBeFalse();
    }

    [Fact]
    public async Task DryRun_etag_is_the_stored_row_etag_and_still_writes_when_nothing_changed()
    {
        var (service, store) = Build();
        var created = (await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v1"), ClassificationAdminScope.Tenant)).Value!;
        var rule = (await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant)).Value!;

        // GOV-3: the dry run carries the stored row's version, never the prospective version + 1.
        var preview = (await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v2"), ClassificationAdminScope.Tenant, dryRun: true)).Value!;
        var rulePreview = (await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant, dryRun: true)).Value!;
        preview.Version.ShouldBe(store.Definitions["CUSTOM"].Version);
        rulePreview.Version.ShouldBe(store.MaskRules["CUSTOM"].Version);

        // The endpoint answers that tag; with no stored row (version 0) it answers none.
        var context = new DefaultHttpContext();
        ClassificationAdminEndpoints.WithETag(context, preview.Version, preview);
        context.Response.Headers.ETag.ToString().ShouldBe("\"" + created.Version + "\"");
        var none = new DefaultHttpContext();
        ClassificationAdminEndpoints.WithETag(none, 0, preview);
        none.Response.Headers.ETag.ToString().ShouldBeEmpty();

        // The dry-run tag is a valid precondition while nothing changed, and stale after the write.
        var tag = ClassificationAdminService.EntityTag(preview.Version);
        (await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v2"), ClassificationAdminScope.Tenant, ifMatch: [tag])).IsOk.ShouldBeTrue();
        (await service.UpsertClassificationAsync(GovernanceAdmin(), "CUSTOM", Definition("v3"), ClassificationAdminScope.Tenant, ifMatch: [tag]))
            .Status.ShouldBe(ClassificationAdminStatus.PreconditionFailed);
        store.Definitions["CUSTOM"].DisplayName.ShouldBe("v2");
        (await service.UpsertMaskRuleAsync(GovernanceAdmin(), "CUSTOM", Rule(), ClassificationAdminScope.Tenant, ifMatch: [ClassificationAdminService.EntityTag(rulePreview.Version)]))
            .IsOk.ShouldBeTrue();
        store.MaskRules["CUSTOM"].Version.ShouldBe(rule.Version + 1);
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

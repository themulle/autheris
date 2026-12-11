using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.Persistence.Vocabulary;

/// <summary>
/// Issue #1791 follow-up: the persisted vocabularies that are parsed outside <c>StoredVocabulary</c> read the stored text exactly. Another
/// case, padding or a legacy spelling never maps to a member; only API input parsers stay lenient.
/// </summary>
[Trait("Category", "Security")]
public sealed class StoredVocabularyExactReadTests
{
    [Theory]
    [InlineData("CONSENT_REQUEST", true)]
    [InlineData("OPENMETADATA_SYNC", true)]
    [InlineData("openmetadata_sync", false)]
    [InlineData("Owner", false)]
    [InlineData(" OWNER", false)]
    [InlineData("OWNER ", false)]
    [InlineData(null, false)]
    public void GrantSource_IsReadExactly(string? stored, bool known) =>
        ConsentWorkflowSqlMapping.TryParseGrantSource(stored, out _).ShouldBe(known);

    [Fact]
    public void EveryGrantSource_RoundTripsThroughItsStoredSpelling()
    {
        foreach (var source in Enum.GetValues<ConsentGrantSource>())
        {
            ConsentWorkflowSqlMapping.TryParseGrantSource(source.ToSqlString(), out var parsed).ShouldBeTrue();
            parsed.ShouldBe(source);
        }

        ConsentGrantSource.OpenMetadataSync.ToSqlString().ShouldBe("OPENMETADATA_SYNC");
    }

    [Fact]
    public void ConsentWorkflowVocabularies_AreReadExactly()
    {
        ConsentWorkflowSqlMapping.TryParseWorkflowMode("EXTERNAL", out _).ShouldBeTrue();
        ConsentWorkflowSqlMapping.TryParseWorkflowMode("external", out _).ShouldBeFalse();
        ConsentWorkflowSqlMapping.TryParseRequestKind("DATA", out _).ShouldBeTrue();
        ConsentWorkflowSqlMapping.TryParseRequestKind("data", out _).ShouldBeFalse();
        ConsentWorkflowSqlMapping.TryParseRequestKind("CONSENT", out _).ShouldBeFalse("step 0002 rewrote the legacy kind; the CHECK refuses it");
        ConsentWorkflowSqlMapping.TryParseGrantKind("UNMASK", out _).ShouldBeTrue();
        ConsentWorkflowSqlMapping.ParseGrantKindOrUnknown("Unmask").ShouldBe(PermissionGrantKind.Unknown);
        ConsentWorkflowSqlMapping.TryParseApproverCapacity("IT_ADMIN", out _).ShouldBeTrue();
        ConsentWorkflowSqlMapping.TryParseApproverCapacity("it_admin", out _).ShouldBeFalse();
        ConsentWorkflowSqlMapping.TryParseRouteScopeKind("DOMAIN", out _).ShouldBeTrue();
        ConsentWorkflowSqlMapping.TryParseRouteScopeKind(" DOMAIN", out var scope).ShouldBeFalse();
        scope.ShouldBe(WorkflowRouteScopeKind.Unknown);
    }

    [Fact]
    public void ContainerKind_StoredReadIsExact_ApiInputStaysLenient()
    {
        ConsentWorkflowSqlMapping.TryParseStoredContainerKind("DATA_PRODUCT", out var stored).ShouldBeTrue();
        stored.ShouldBe(ContainerKind.DataProduct);
        ConsentWorkflowSqlMapping.TryParseStoredContainerKind("data_product", out _).ShouldBeFalse();
        ConsentWorkflowSqlMapping.TryParseStoredContainerKind("Domain", out _).ShouldBeFalse();

        ConsentWorkflowSqlMapping.TryParseContainerKind("data_product", out var api).ShouldBeTrue();
        api.ShouldBe(ContainerKind.DataProduct);
    }

    [Theory]
    [InlineData("PUBLIC", ProtectionClass.Public)]
    [InlineData("SECRET", ProtectionClass.Secret)]
    [InlineData("public", ProtectionClass.Confidential)]
    [InlineData(" INTERNAL", ProtectionClass.Confidential)]
    [InlineData(null, ProtectionClass.Confidential)]
    public void StoredProtectionClass_IsReadExactly_AndFailsClosedToConfidential(string? stored, ProtectionClass expected) =>
        ProtectionClassExtensions.ParseStoredOrConfidential(stored).ShouldBe(expected);

    [Theory]
    [InlineData("OPEN", CatalogVisibilityMode.Open)]
    [InlineData("ON_REQUEST", CatalogVisibilityMode.OnRequest)]
    [InlineData("open", CatalogVisibilityMode.OnRequest)]
    [InlineData(" OPEN", CatalogVisibilityMode.OnRequest)]
    [InlineData(null, CatalogVisibilityMode.OnRequest)]
    public void StoredVisibility_IsReadExactly_AndFailsClosedToOnRequest(string? stored, CatalogVisibilityMode expected) =>
        CatalogVisibilityModeExtensions.ParseStoredOrOnRequest(stored).ShouldBe(expected);
}

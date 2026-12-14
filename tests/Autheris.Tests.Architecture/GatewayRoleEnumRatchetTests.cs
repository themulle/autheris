namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using Autheris.Domain.Security;
using Shouldly;
using Xunit;

[Trait("Category", "Security")]
public sealed class GatewayRoleEnumRatchetTests
{
    private static readonly HashSet<string> AllowedCanonicalRoleNames = new(StringComparer.Ordinal)
    {
        "GatewayAdmin", // replaces ClusterAdmin and TenantAdmin (single governance domain, #1851)
        "GovernanceAdmin",
        "SecurityAuditor",
        "SchemaPublisher",
        "Consumer",
        "FilterAdmin",
        "FilterSync",
        "CallerAttributeApprover",
        "CallerAttributeInspector",
        "DataProductAdmin",
        "DataProductSync",
        "CatalogArtifactUploader",
        "DeputySync",
        "ConsentReviewer",
        // Formerly free-string role names; typed so that the realm role allowlist applies to them.
        "MetricsScraper",
        "CdcIngestionService",
        "DbtAdmin",
    };

    [Fact]
    public void Enum_values_are_a_subset_of_the_pre_1009_set()
    {
        var actualNames = Enum.GetNames<GatewayRole>();

        actualNames.ShouldNotContain("DataOwner");
        actualNames.ShouldNotContain("DataSteward");
        actualNames.ShouldNotContain("ClusterAdmin");
        actualNames.ShouldNotContain("TenantAdmin");

        foreach (var name in actualNames)
        {
            AllowedCanonicalRoleNames.ShouldContain(name, $"Unexpected GatewayRole enum value '{name}'.");
        }
    }
}

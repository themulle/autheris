namespace Autheris.Tests.Unit.Audit;

using System;
using System.Text.Json;
using Autheris.Api.Serialization;
using Autheris.Application.Audit;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

public sealed class PermissionAuditDetailsFormatTests
{
    // SEC-1627-6
    [Trait("Category", "Security")]
    [Fact]
    public void Serialize_AuditDetails_UnchangedByGlobalConverter()
    {
        var details = new PermissionAuditDetails(
            "actor", "subject", "sales.orders", null, null, null, ApproverCapacity.ItAdmin, false, null,
            PermissionAuditActorKind.ServicePrincipal);

        var before = JsonSerializer.Serialize(details);

        // Registering the HTTP converter on its own options object must not leak into default serialization.
        _ = ApiJson.Apply(new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var after = JsonSerializer.Serialize(details);

        after.ShouldBe(before);
        after.ShouldContain("\"ActorKind\":\"ServicePrincipal\"");
        after.ShouldContain("\"Capacity\":2");
    }
}

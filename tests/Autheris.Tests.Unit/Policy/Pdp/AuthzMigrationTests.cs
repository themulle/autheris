namespace Autheris.Tests.Unit.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Api.Endpoints;
using Autheris.Infrastructure.Persistence.Migrations;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Security.Totp.Interfaces;
using Autheris.Application.Security.Totp.Services;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

/// <summary>Grants are records: no relationship tuples are written anywhere, and nothing is converted into a grant automatically.</summary>
public sealed class AuthzMigrationTests
{
    private const string AdminSid = "S-1-5-21-ADMIN-500";
    private const string Grantee = "S-1-5-21-ALICE-1001";

    [Fact]
    [Trait("Category", "Security")]
    public async Task PlanApply_CreatesGrantRecords_NotTuples()
    {
        var tableId = Guid.NewGuid();
        var table = new TableMetadata
        {
            Identifier = new TableIdentifier("sales", "public", "orders"),
            Table = new Table { Id = tableId, SchemaName = "public", TableName = "orders", IsActive = true },
            Columns = [new TableColumn { TableId = tableId, ColumnName = "id", DataType = "int" }],
            PrimaryKeyColumns = ["id"]
        };
        var tables = Substitute.For<ITableMetadataRepository>();
        tables.GetTableMetadataAsync(Arg.Any<TableIdentifier>(), Arg.Any<CancellationToken>()).Returns(table);
        var created = new List<Consent>();
        var consents = Substitute.For<IConsentRepository>();
        consents.ReplaceConsentsAsync(
                Arg.Any<IReadOnlyList<Guid>>(),
                Arg.Do<IReadOnlyList<Consent>>(cs => created.AddRange(cs)),
                Arg.Any<Sid>(),
                Arg.Any<string>(),
                Arg.Any<Autheris.Domain.Security.ConsentRevocationAuthority>(),
                Arg.Any<IReadOnlyList<AuditLogEntry>?>(),
                Arg.Any<CancellationToken>())
            .Returns(Task.CompletedTask);
        var secrets = new InMemoryTotpSecretStore();
        var totp = new TotpVerificationService();
        var service = new AccessPlanningService(
            global::Autheris.Tests.Unit.TestDoubles.AuditWriterTestServices.Over(Substitute.For<IAuditLogRepository>()), tables, consents, totp, secrets);

        var validUntil = DateTimeOffset.UtcNow.AddDays(30);
        var plan = await service.PlanAccessAsync(
            new AdminPlanAccessRequest("sales.public.orders",
                [new PrincipalAccessGrant(Grantee, new Dictionary<string, string> { ["id"] = "clear" }, null, validUntil)], "report access"),
            AdminSid);
        var enrollment = totp.GenerateEnrollment(AdminSid, "admin@autheris.local");
        await secrets.SetSecretAsync(AdminSid, enrollment.SecretBase32);
        var confirm = await service.ConfirmPlanAsync(plan.PlanId, totp.GenerateTotpCode(enrollment.SecretBase32), AdminSid);

        var result = await service.ApplyAccessAsync(new AdminApplyAccessRequest(plan.PlanId, confirm.ConfirmationToken), AdminSid);

        result.Success.ShouldBeTrue();
        result.Message!.ShouldNotContain("tuple", Case.Insensitive);
        result.Message!.ShouldNotContain("ReBAC", Case.Insensitive);
        var grant = created.ShouldHaveSingleItem();
        grant.Effect.ShouldBe(ConsentEffect.Allow);
        grant.GranteeSid!.Value.Value.ShouldBe(Grantee);
        grant.ValidTo.ShouldBe(validUntil);
        grant.ColumnRules.Select(r => (r.ColumnName, r.AccessLevel)).ShouldBe([("id", ColumnAccessLevel.Clear)]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task PreOd32ProfileAssignments_DeactivatedAndReported()
    {
        var repo = Substitute.For<IAccessProfileRepository>();
        repo.GetDeactivatedAssignmentsAsync(Arg.Any<CancellationToken>())
            .Returns([new DeactivatedProfileAssignment("p1", Grantee, "User", "OD32_PROFILE_ASSIGNMENT_REQUIRES_APPROVAL")]);

        var result = await AuthzMigrationReportEndpoints.GetAsync(Context("ClusterAdmin"), repo, NoStoredValues(), CancellationToken.None);

        var ok = result.ShouldBeAssignableTo<IValueHttpResult>()!;
        var json = System.Text.Json.JsonSerializer.Serialize(ok.Value);
        json.ShouldContain("OD32_PROFILE_ASSIGNMENT_REQUIRES_APPROVAL");
    }

    [Theory]
    [InlineData("GovernanceAdmin")]
    [InlineData("tenant-a:ClusterAdmin")]
    [Trait("Category", "Security")]
    public async Task MigrationReport_GatewayAdminOnly(string role)
    {
        var repo = Substitute.For<IAccessProfileRepository>();

        var result = await AuthzMigrationReportEndpoints.GetAsync(Context(role), repo, NoStoredValues(), CancellationToken.None);

        ((IStatusCodeHttpResult)result).StatusCode.ShouldBe(StatusCodes.Status403Forbidden);
        await repo.DidNotReceiveWithAnyArgs().GetDeactivatedAssignmentsAsync(default);
    }

    private static Autheris.Application.Policy.RowFilterValueReport NoStoredValues() => Autheris.Tests.Unit.Policy.RowFilterValueReportTests.Report([], []);

    private static DefaultHttpContext Context(string role) => new()
    {
        User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", "S-1-5-21-ADMIN1"), new Claim("tenant_id", "home"), new Claim(ClaimTypes.Role, role)], "Bearer"))
    };
}

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.ConsentRequests;
using Autheris.Application.ConsentRequests.ProfileAssignments;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Autheris.Application.Security;
using Autheris.Tests.Common.Fakes;
using Autheris.Tests.Unit.Security;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;
using System.Text.Json;

namespace Autheris.Tests.Unit.Governance.Requests;

/// <summary>An approval of a profile assignment decides on the profile content that was current when the request was submitted.</summary>
[Trait("Category", "Security")]
public sealed class ProfileAssignmentContentBindingTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.Parse("2026-11-22T12:00:00Z");
    private static readonly Guid ProfileId = Guid.NewGuid();

    private static AccessProfile Profile(params string[] tables) =>
        new() { ProfileId = ProfileId.ToString("D"), Name = "analyst", TargetTables = [.. tables] };

    private static SecurityPrincipalContext Governance() => new()
    {
        UserSid = new Sid("user:dg"),
        GroupSids = new HashSet<Sid>(),
        GroupResolutionStatus = GroupResolutionStatus.Complete,
        Roles = new HashSet<string>(["GovernanceAdmin"], StringComparer.OrdinalIgnoreCase),
        AuthenticationScheme = "Bearer",
        Principal = new ClaimsPrincipal(new ClaimsIdentity([new(ClaimTypes.PrimarySid, "user:dg"), new(ClaimTypes.Role, "GovernanceAdmin")], "Bearer"))
    };

    private static ConsentRequest Request(AccessProfile submitted) => new()
    {
        Id = Guid.NewGuid(),
        TableIdentifier = default,
        RequesterSid = new Sid("user:alice"),
        RequestedGranteeType = GranteeType.User,
        RequestedGranteeRef = "user:alice",
        BusinessJustification = "Analyst access for the quarterly review.",
        Status = "PENDING",
        RequestedAt = Now.AddHours(-1),
        RequestedValidFrom = Now,
        RequestedValidTo = Now.AddDays(30),
        Version = 1,
        RequestKind = ConsentRequestKind.ProfileAssignment,
        GrantKind = PermissionGrantKind.Data,
        ProfileId = ProfileId,
        ContextJson = JsonSerializer.Serialize(new ProfileAssignmentRequestContext(
            ProfileId, submitted.Name, submitted.MaskingMode, [], [], ProfileFingerprint: ProfileAssignmentSnapshots.Fingerprint(submitted)))
    };

    private static (PermissionRequestEngine Engine, Func<bool> Decided) Engine(ConsentRequest req, AccessProfile live)
    {
        var decided = false;
        var approvals = NullFake.Create<IConsentApprovalRepository>((m, args) =>
        {
            if (m.Name == nameof(IConsentApprovalRepository.TryDecideAsync))
            {
                var decide = (Func<IGovernanceTransaction, ConsentRequest, Task<PermissionDecisionRecord>>)args![2]!;
                return Task.Run(async () =>
                {
                    await decide(NullFake.Create<IGovernanceTransaction>(), req);
                    decided = true;
                    return new DecisionCasResult(DecisionCasOutcome.Applied, req);
                });
            }

            return NullFake.UseDefault;
        });
        var profiles = NullFake.Create<IAccessProfileRepository>((m, _) =>
            m.Name == nameof(IAccessProfileRepository.GetProfileAsync) ? Task.FromResult<AccessProfile?>(live) : NullFake.UseDefault);
        var engine = new PermissionRequestEngine(
            approvals,
            new InMemoryAuditWriter(),
            new ApproverResolver(),
            new ApproverEligibility(new GovernanceCapabilities()),
            new SeparationOfDutiesService(),
            new GrantPolicy(),
            GrantValidityPolicy.CreateDefault(),
            [],
            accessProfileRepository: profiles,
            timeProvider: new FakeTimeProvider(Now));
        return (engine, () => decided);
    }

    [Fact]
    public async Task Approval_is_refused_when_the_profile_content_changed_after_submission()
    {
        var submitted = Profile("sales.dbo.orders");
        var req = Request(submitted);
        var (engine, decided) = Engine(req, Profile("sales.dbo.orders", "hr.dbo.salaries"));

        var ex = await Should.ThrowAsync<ConsentDecisionException>(() => engine.DecideAsync(
            new PermissionDecisionCommand(req.Id, 1, Governance(), Approve: true)));

        ex.ErrorCode.ShouldBe("PROFILE_CHANGED");
        ex.StatusCode.ShouldBe(409);
        decided().ShouldBeFalse();
    }

    [Fact]
    public async Task Approval_of_an_unchanged_profile_is_decided()
    {
        var submitted = Profile("sales.dbo.orders");
        var req = Request(submitted);
        var (engine, decided) = Engine(req, Profile("SALES.DBO.ORDERS"));

        await engine.DecideAsync(new PermissionDecisionCommand(req.Id, 1, Governance(), Approve: true));

        decided().ShouldBeTrue();
    }
}

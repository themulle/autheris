using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Model;
using Autheris.GraphQL.Types;
using Autheris.Tests.Unit.Governance.Grants;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using NSubstitute;
using Shouldly;
using Xunit;

namespace Autheris.Tests.Unit.GraphQL;

/// <summary>
/// <c>myActiveConsents</c> is the own-grants view of the grant list on the GraphQL channel: the same subject set (own SID plus the
/// capped, sorted pipeline groups), the same base fields and no owner or audit field.
/// </summary>
public sealed class MyActiveConsentsBaseFieldsTests
{
    private static readonly TenantId TenantA = new("tenant-a");
    private const string UserSid = "S-1-5-21-9000-9999";

    private static ClaimsPrincipal Caller(IEnumerable<string> groups) =>
        new(new ClaimsIdentity(
            new[]
            {
                new Claim(ClaimTypes.PrimarySid, UserSid),
                new Claim(ClaimTypes.NameIdentifier, UserSid),
                new Claim("tenant_id", TenantA.Value),
                GroupResolutionClaims.CreateMarker(),
                GroupResolutionClaims.CreateStatus(GroupResolutionStatus.Complete),
            }.Concat(groups.Select(IdentityClaimIssuers.CreateGroupSidClaim)),
            "TestAuth"));

    private static IHttpContextAccessor AccessorFor(ClaimsPrincipal user) =>
        new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = user } };

    private static IReadOnlyList<Sid> CaptureSubjects(IConsentRepository repo)
    {
        var call = repo.ReceivedCalls().Single(c => c.GetMethodInfo().Name == nameof(IConsentRepository.GetAllActiveConsentsForSubjectsAsync));
        return ((IEnumerable<Sid>)call.GetArguments()[0]!).ToList();
    }

    private static IConsentRepository Repo(params Consent[] consents)
    {
        var repo = Substitute.For<IConsentRepository>();
        repo.GetAllActiveConsentsForSubjectsAsync(Arg.Any<IEnumerable<Sid>>(), Arg.Any<IEnumerable<string>?>(), Arg.Any<DateTimeOffset?>(), Arg.Any<TenantId?>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromResult<IReadOnlyList<Consent>>(consents));
        return repo;
    }

    private sealed class CapturingLoggerFactory : ILoggerFactory
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public void AddProvider(ILoggerProvider provider)
        {
        }

        public ILogger CreateLogger(string categoryName) => new CapturingLogger(Entries);

        public void Dispose()
        {
        }

        private sealed class CapturingLogger(List<(LogLevel, string)> entries) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                entries.Add((logLevel, formatter(state, exception)));
        }
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyActiveConsents_caps_subjects_at_256_like_rest()
    {
        var groups = Enumerable.Range(0, 300).Reverse().Select(static i => $"S-1-5-21-9000-{i:D4}").ToList();
        var repo = Repo();
        var logs = new CapturingLoggerFactory();

        await new Query().MyActiveConsentsAsync(null, null, null, repo, AccessorFor(Caller(groups)), loggerFactory: logs);

        var graphQlSubjects = CaptureSubjects(repo).Select(static s => s.Value).ToList();
        graphQlSubjects.Count.ShouldBe(ConsentPageQuery.MaxGranteeFilterCount);
        graphQlSubjects[0].ShouldBe(UserSid);
        graphQlSubjects.Skip(1).ShouldBe(graphQlSubjects.Skip(1).OrderBy(static s => s, StringComparer.OrdinalIgnoreCase));
        graphQlSubjects.ShouldNotContain("S-1-5-21-9000-0299");

        // The REST list builds the very same subject set for the same caller.
        var rest = new GrantListHarness();
        var scope = await rest.AuthorizeAsync(GrantListHarness.Caller(GrantListHarness.Context(UserSid, groups: groups.Select(static g => new Sid(g)))));
        scope.Query!.Grantees.ShouldBe(graphQlSubjects);
        scope.GroupsTruncated.ShouldBeTrue();

        // The truncation is logged at Debug without any SID.
        logs.Entries.ShouldContain(e => e.Level == LogLevel.Debug);
        logs.Entries.ShouldAllBe(e => !e.Message.Contains("S-1-5", StringComparison.Ordinal) && !e.Message.Contains(UserSid, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Category", "Security")]
    public async Task MyActiveConsents_does_not_truncate_a_group_set_within_the_cap()
    {
        var repo = Repo();
        var logs = new CapturingLoggerFactory();

        await new Query().MyActiveConsentsAsync(null, null, null, repo, AccessorFor(Caller(["S-1-5-21-9000-0002", "S-1-5-21-9000-0001"])), loggerFactory: logs);

        CaptureSubjects(repo).Select(static s => s.Value).ShouldBe([UserSid, "S-1-5-21-9000-0001", "S-1-5-21-9000-0002"]);
        logs.Entries.ShouldBeEmpty();
    }

    [Fact]
    [Trait("Category", "Security")]
    public void MyActiveConsents_has_no_owner_or_audit_fields()
    {
        var names = typeof(ConsentDto).GetProperties().Select(static p => p.Name).ToList();

        names.ShouldBe(
        [
            "Id", "TableIdentifier", "Effect", "GranteeType", "GranteeSid", "ValidFrom", "ValidTo", "Columns", "Description",
            "GrantKind", "EffectiveValidTo", "IsActive", "TargetColumns"
        ], ignoreOrder: true);
    }

    [Fact]
    public async Task MyActiveConsents_returns_the_base_fields_of_the_rest_list()
    {
        var now = DateTimeOffset.UtcNow;
        var unmask = new Consent
        {
            Id = Guid.NewGuid(),
            TableIdentifier = new TableIdentifier("sales", "dbo", "orders"),
            TenantId = TenantA,
            GranteeType = GranteeType.User,
            GranteeSid = new Sid(UserSid),
            ValidFrom = now.AddDays(-1),
            ValidTo = now.AddDays(5),
            GrantKind = PermissionGrantKind.Unmask,
            TargetColumns = ["email"]
        };

        var dtos = await new Query().MyActiveConsentsAsync(null, null, null, Repo(unmask), AccessorFor(Caller([])));

        var dto = dtos.ShouldHaveSingleItem();
        dto.GrantKind.ShouldBe("UNMASK");
        dto.TargetColumns.ShouldBe(["email"]);
        dto.IsActive.ShouldBeTrue();
        dto.EffectiveValidTo.ShouldBe(unmask.EffectiveValidTo);
    }
}

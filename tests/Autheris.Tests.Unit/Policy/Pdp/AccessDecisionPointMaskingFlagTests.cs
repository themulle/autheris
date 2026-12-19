namespace Autheris.Tests.Unit.Policy.Pdp;

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Security.Claims;
using System.Threading.Tasks;
using Autheris.Application.Policy.Pdp;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options;
using Autheris.Domain.Security;
using Microsoft.Extensions.Options;
using Shouldly;
using Xunit;

public sealed class AccessDecisionPointMaskingFlagTests
{
    private static readonly TableMetadata SampleTable = new()
    {
        Identifier = new TableIdentifier("crm", "public", "customers"),
        Table = new Table
        {
            SourceName = "crm",
            SchemaName = "public",
            TableName = "customers",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns = [new TableColumn { ColumnName = "email" }]
    };

    private static SecurityPrincipalContext Caller()
    {
        var sid = new Sid("S-1-5-21-1000-1001");
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.PrimarySid, sid.Value)], "Test");
        return new SecurityPrincipalContext
        {
            UserSid = sid,
            GroupSids = ImmutableHashSet<Sid>.Empty,
            GroupResolutionStatus = GroupResolutionStatus.Complete,
            Roles = ImmutableHashSet<string>.Empty,
            IsAuthenticated = true,
            AuthenticationScheme = "Test",
            Principal = new ClaimsPrincipal(identity)
        };
    }

    [Fact]
    public void TableAccessDecision_MaskingDisabled_DefaultsToFalse()
    {
        var decision = TableAccessDecision.Allowed(
            SampleTable.Identifier,
            new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["email"] = ColumnAccessLevel.Mask
            });

        decision.MaskingDisabled.ShouldBeFalse();
    }

    [Fact]
    public async Task DecideAsync_WhenMaskingDisabledAndBypassAllowed_StampsFlagTrue()
    {
        var options = Options.Create(new GatewayOptions
        {
            Insecure = new InsecureGettingStartedOptions
            {
                danger_bypass_consent_checks = true,
                danger_disable_column_masking = true
            }
        });
        var pdp = new AccessDecisionPoint(options);

        var decision = await pdp.DecideAsync(
            new AccessRequest(Caller(), SampleTable, AccessOperation.Read, AccessTransport.GraphQl));

        decision.IsAllowed.ShouldBeTrue(string.Join("; ", decision.DeniedReasons));
        decision.MaskingDisabled.ShouldBeTrue();
    }

    [Fact]
    public async Task DecideAsync_WhenMaskingEnabledAndBypassAllowed_StampsFlagFalse()
    {
        var options = Options.Create(new GatewayOptions
        {
            Insecure = new InsecureGettingStartedOptions
            {
                danger_bypass_consent_checks = true,
                danger_disable_column_masking = false
            }
        });
        var pdp = new AccessDecisionPoint(options);

        var decision = await pdp.DecideAsync(
            new AccessRequest(Caller(), SampleTable, AccessOperation.Read, AccessTransport.GraphQl));

        decision.IsAllowed.ShouldBeTrue(string.Join("; ", decision.DeniedReasons));
        decision.MaskingDisabled.ShouldBeFalse();
    }

    [Fact]
    public async Task DecideAsync_WhenDenied_StampsFlagFalseEvenIfMaskingDisabled()
    {
        var options = Options.Create(new GatewayOptions
        {
            Insecure = new InsecureGettingStartedOptions
            {
                danger_bypass_consent_checks = false,
                danger_disable_column_masking = true
            }
        });
        var pdp = new AccessDecisionPoint(options);

        var decision = await pdp.DecideAsync(
            new AccessRequest(Caller(), SampleTable, AccessOperation.Read, AccessTransport.GraphQl));

        decision.IsAllowed.ShouldBeFalse();
        decision.MaskingDisabled.ShouldBeFalse();
    }
}

namespace Autheris.Tests.Unit.Policy;

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Governance.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Common.Interfaces;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed class PolicySimulationAndSunsettingTests
{
    [Fact]
    public async Task SchemaSunsetting_ShouldCorrectlyProgressThroughAllPhases()
    {
        // Arrange
        var sunsettingService = new SchemaSunsettingService();

        var baseTime = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var rule = new FieldSunsettingRule(
            Id: Guid.NewGuid(),
            TargetTable: "Users",
            FieldName: "legacy_phone",
            DeprecatedAt: baseTime.AddDays(10), // June 11
            SunsetAt: baseTime.AddDays(30),     // July 1
            ReplacementField: "mobile_phone_e164",
            DeprecationReason: "Migrating to E.164 international standard",
            BrownoutWindow: TimeSpan.FromDays(7), // Brownout starts June 24
            BrownoutPercentage: 1.0,               // 100% trigger for testing
            BrownoutLatencyMs: 250,
            BrownoutErrorCode: 426
        );

        await sunsettingService.RegisterRuleAsync(rule);

        // 1. Phase: Active (Before Deprecation)
        var activeEval = await sunsettingService.EvaluateFieldAsync("Users", "legacy_phone", baseTime.AddDays(5));
        activeEval.ShouldBeNull();

        // 2. Phase: Warning (Between Deprecation and Brownout)
        var warningDate = baseTime.AddDays(15);
        var warningEval = await sunsettingService.EvaluateFieldAsync("Users", "legacy_phone", warningDate);
        warningEval.ShouldNotBeNull();
        warningEval.Phase.ShouldBe(SunsettingPhase.Warning);
        warningEval.IsHardSunsetBlocked.ShouldBeFalse();
        warningEval.ShouldRejectWith426.ShouldBeFalse();
        warningEval.ShouldInjectSyntheticLatency.ShouldBeFalse();
        warningEval.DeprecationNotice.ShouldContain("deprecated");
        warningEval.DeprecationNotice.ShouldContain("mobile_phone_e164");
        warningEval.HttpSunsetHeader.ShouldNotBeNullOrWhiteSpace();

        // 3. Phase: Brownout (Chaos Testing window)
        var brownoutDate = baseTime.AddDays(25);
        var brownoutEval = await sunsettingService.EvaluateFieldAsync("Users", "legacy_phone", brownoutDate);
        brownoutEval.ShouldNotBeNull();
        brownoutEval.Phase.ShouldBe(SunsettingPhase.Brownout);
        brownoutEval.ShouldRejectWith426.ShouldBeTrue();
        brownoutEval.ShouldInjectSyntheticLatency.ShouldBeTrue();
        brownoutEval.SyntheticLatencyMs.ShouldBe(250);
        brownoutEval.DeprecationNotice.ShouldContain("brownout");

        // 4. Phase: Hard Sunset (After SunsetAt)
        var hardSunsetDate = baseTime.AddDays(31);
        var hardSunsetEval = await sunsettingService.EvaluateFieldAsync("Users", "legacy_phone", hardSunsetDate);
        hardSunsetEval.ShouldNotBeNull();
        hardSunsetEval.Phase.ShouldBe(SunsettingPhase.HardSunset);
        hardSunsetEval.IsHardSunsetBlocked.ShouldBeTrue();
        hardSunsetEval.DeprecationNotice.ShouldContain("permanently decommissioned");
        hardSunsetEval.DeprecationNotice.ShouldContain("mobile_phone_e164");
    }

    [Fact]
    public async Task SchemaSunsetting_ShouldManageRulesLifecycle()
    {
        // Arrange
        var sunsettingService = new SchemaSunsettingService();
        var ruleId = Guid.NewGuid();
        var rule = new FieldSunsettingRule(
            Id: ruleId,
            TargetTable: "Invoices",
            FieldName: "tax_code",
            DeprecatedAt: DateTimeOffset.UtcNow.AddDays(-5),
            SunsetAt: DateTimeOffset.UtcNow.AddDays(20)
        );

        // Act
        await sunsettingService.RegisterRuleAsync(rule);
        var rules = await sunsettingService.GetRulesAsync();
        var fetched = await sunsettingService.GetRuleAsync("Invoices", "tax_code");

        // Assert
        rules.Count.ShouldBe(1);
        fetched.ShouldNotBeNull();
        fetched.FieldName.ShouldBe("tax_code");

        // Remove
        var removed = await sunsettingService.RemoveRuleAsync(ruleId);
        removed.ShouldBeTrue();
        var afterRemove = await sunsettingService.GetRulesAsync();
        afterRemove.ShouldBeEmpty();
    }


    [Fact]
    public async Task ConfiguredRules_AreEvaluated_ByTheDottedOrTheUnderscoreTableName()
    {
        var rule = new FieldSunsettingRule(Guid.NewGuid(), "sales.dbo.orders", "legacy", DateTimeOffset.UtcNow.AddDays(-60), DateTimeOffset.UtcNow.AddDays(-1));
        var options = Microsoft.Extensions.Options.Options.Create(new Autheris.Domain.Options.GatewayOptions
        {
            FieldSunsetting = new FieldSunsettingOptions { Rules = [rule] }
        });
        var service = new SchemaSunsettingService(null, options);

        (await service.EvaluateFieldAsync("sales_dbo_orders", "legacy"))!.IsHardSunsetBlocked.ShouldBeTrue();
        (await service.EvaluateFieldAsync("sales.dbo.orders", "legacy"))!.IsHardSunsetBlocked.ShouldBeTrue();
        (await service.EvaluateFieldAsync("sales_dbo_orders", "current")).ShouldBeNull();
    }
}

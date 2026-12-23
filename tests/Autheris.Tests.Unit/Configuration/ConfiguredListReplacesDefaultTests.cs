namespace Autheris.Tests.Unit.Configuration;

using System;
using System.Collections.Generic;
using System.Linq;
using Autheris.Domain.Options;
using Autheris.Domain.Options.Security;
using Microsoft.Extensions.Configuration;
using Shouldly;
using Xunit;

/// <summary>A list that an operator configures replaces the built-in default; it is never appended to it.</summary>
public sealed class ConfiguredListReplacesDefaultTests
{
    private static T Bind<T>(string section, params (string Key, string Value)[] values) where T : new()
    {
        var map = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, value) in values)
        {
            map[key] = value;
        }

        var options = new T();
        new ConfigurationBuilder().AddInMemoryCollection(map).Build().GetSection(section).Bind(options);
        return options;
    }

    [Fact]
    [Trait("Category", "Security")]
    public void RealmResolverChain_ConfiguredChainReplacesTheDefault()
    {
        var realm = Bind<IdentityRealmConfigOptions>("Realm", ("Realm:ResolverChain:0", "ldaps-ad"));

        realm.GetEffectiveResolverChain().ShouldBe(["ldaps-ad"]);
        new IdentityRealmConfigOptions().GetEffectiveResolverChain().ShouldBe(["scim-store"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ReviewAndSelfServiceScopes_ConfiguredListsReplaceTheDefaults()
    {
        var entra = Bind<EntraIdAuthOptions>("E",
            ("E:AccessReviewScopes:0", "corp.review"),
            ("E:ReadOnlySelfServiceScopes:0", "corp.request"));

        entra.GetEffectiveAccessReviewScopes().ShouldBe(["corp.review"]);
        entra.GetEffectiveReadOnlySelfServiceScopes().ShouldBe(["corp.request"]);
        new EntraIdAuthOptions().GetEffectiveAccessReviewScopes().ShouldBe(["data.access.review"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void CallerAttributeSchemes_ConfiguredListReplacesTheDefault()
    {
        var claims = Bind<CallerAttributeClaimsOptions>("C", ("C:AllowedSchemes:0", "Bearer"));

        claims.GetEffectiveAllowedSchemes().ShouldBe(["Bearer"]);
    }

    [Fact]
    public void DocumentationPrecedence_ReminderDays_AndLanguages_ConfiguredListsReplaceTheDefaults()
    {
        Bind<DataCatalogOptions>("D", ("D:DocumentationSourcePrecedence:0", "dbt"), ("D:DocumentationSourcePrecedence:1", "Manual"))
            .GetEffectiveDocumentationSourcePrecedence().ShouldBe(["dbt", "Manual"]);
        Bind<AccessPolicyOptions>("A", ("A:ReminderDays:0", "14")).GetEffectiveReminderDays().ShouldBe([14]);
        Bind<CatalogLocalizationOptions>("L", ("L:SupportedLanguages:0", "fr")).GetEffectiveSupportedLanguages().ShouldBe(["fr"]);
    }

    [Fact]
    [Trait("Category", "Security")]
    public void ProtectionList_ConfiguredEntriesAddToTheBuiltInOnes()
    {
        var builtIn = new Autheris.Domain.Options.Plugins.AuthPluginOptions().ProhibitedRoles.ToArray();
        builtIn.ShouldNotBeEmpty();

        var bound = Bind<Autheris.Domain.Options.Plugins.AuthPluginOptions>("P", ("P:ProhibitedRoles:0", "CorpExtraRole"));

        bound.ProhibitedRoles.ShouldContain("CorpExtraRole");
        foreach (var role in builtIn)
        {
            bound.ProhibitedRoles.ShouldContain(role);
        }
    }
}

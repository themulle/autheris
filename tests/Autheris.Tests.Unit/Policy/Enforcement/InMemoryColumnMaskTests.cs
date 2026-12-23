namespace Autheris.Tests.Unit.Policy.Enforcement;

using Autheris.Application.Policy;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Services;
using Autheris.Application.Sql.Masking;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Shouldly;
using Xunit;

/// <summary>
/// Every in-memory channel masks a value with the typed mask of the decision. The catalog rule map is only the input of the decision:
/// it is read for a column the decision carries no typed mask for, and the effective rules the decision point attached win over it.
/// </summary>
[Trait("Category", "Security")]
public sealed class InMemoryColumnMaskTests
{
    private static readonly TableIdentifier Table = new("hr", "dbo", "staff");

    private static TableMetadata Metadata(MaskingRule? catalogRule = null) => new()
    {
        Identifier = Table,
        Table = new Table { SourceName = "hr", SchemaName = "dbo", TableName = "staff", IsActive = true },
        Columns = [new TableColumn { Id = Guid.NewGuid(), ColumnName = "iban", DataType = "text" }],
        ColumnMaskingRules = catalogRule is null
            ? new Dictionary<string, MaskingRule>()
            : new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["iban"] = catalogRule }
    };

    private static TableAccessDecision Masked(MaskingRule? typedRule, EffectiveColumnPolicy? policy = null)
    {
        var decision = TableAccessDecision.Allowed(
            Table, new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase) { ["iban"] = ColumnAccessLevel.Mask }) with
        {
            ColumnPolicy = policy
        };
        return typedRule is null
            ? decision
            : decision with
            {
                ColumnMasks = new ColumnMaskPolicy(new Dictionary<string, TrinoSqlEngine.Governance.MaskSpec>
                {
                    ["iban"] = SqlDataMaskingProvider.BuildUnkeyedMaskSpec(typedRule, "iban", DatabaseDialect.PostgreSql)
                })
            };
    }

    [Theory]
    [InlineData("")]
    [InlineData("n/a")]
    public void Typed_date_mask_redacts_a_malformed_source_value(string raw)
    {
        var spec = new TrinoSqlEngine.Governance.MaskSpec(
            TrinoSqlEngine.Governance.MaskKind.TruncateDate,
            new TrinoSqlEngine.Governance.MaskArguments(TruncateUnit: TrinoSqlEngine.Governance.MaskDateTruncateUnit.Month),
            System.Collections.Frozen.FrozenDictionary<string, TrinoSqlEngine.Governance.PolicyValue>.Empty);
        var decision = Masked(null) with
        {
            ColumnMasks = new ColumnMaskPolicy(new Dictionary<string, TrinoSqlEngine.Governance.MaskSpec> { ["iban"] = spec })
        };

        InMemoryColumnMask.Apply(decision, Metadata(), "iban", raw, new ColumnMaskingProvider()).ShouldBe("***");
    }

    [Fact]
    public void Redacting_typed_mask_keeps_the_replacement_text_of_the_catalog_redact_rule()
    {
        var decision = Masked(new MaskingRule { RuleType = "REDACT" });
        var metadata = Metadata(new MaskingRule { RuleType = "REDACT", Replacement = "[REDACTED-IBAN]" });
        var provider = new ColumnMaskingProvider();

        InMemoryColumnMask.Apply(decision, metadata, "iban", "DE89", provider).ShouldBe("[REDACTED-IBAN]");
        InMemoryDecisionApplier.MaskValueIfRequired("iban", "DE89", decision, metadata, provider).ShouldBe("[REDACTED-IBAN]");
        InMemoryColumnMask.EffectiveRule(decision, metadata, "iban").Replacement.ShouldBe("[REDACTED-IBAN]");
    }

    [Fact]
    public void Redacting_typed_mask_is_not_replaced_by_a_looser_catalog_rule_of_another_kind()
    {
        var decision = Masked(new MaskingRule { RuleType = "REDACT" });
        var metadata = Metadata(new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 4 });

        InMemoryColumnMask.Apply(decision, metadata, "iban", "DE89370400440532013000", new ColumnMaskingProvider()).ShouldBe("***");
    }

    [Fact]
    public void Typed_mask_of_the_decision_wins_over_the_catalog_rule()
    {
        var decision = Masked(new MaskingRule { RuleType = "NULLIFY" });
        var metadata = Metadata(new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 4 });

        InMemoryDecisionApplier.MaskValueIfRequired("iban", "DE89370400440532013000", decision, metadata, new ColumnMaskingProvider())
            .ShouldBeNull();
    }

    [Fact]
    public void Typed_partial_mask_keeps_what_the_decision_keeps()
    {
        var decision = Masked(new MaskingRule { RuleType = "PARTIAL_MASK", KeepPrefix = 0, KeepSuffix = 4 });

        var masked = InMemoryColumnMask.Apply(decision, Metadata(new MaskingRule { RuleType = "NULLIFY" }), "iban", "DE89370400440532013000", new ColumnMaskingProvider());

        masked.ShouldBeOfType<string>().ShouldEndWith("3000");
    }

    [Fact]
    public void Effective_rule_attached_to_the_decision_replaces_the_catalog_rule_for_a_column_without_a_typed_mask()
    {
        var policy = new EffectiveColumnPolicy(
            new Dictionary<string, IReadOnlyList<ColumnClassification>>(),
            new Dictionary<string, IReadOnlyList<ColumnMaskOverride>>(),
            new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase) { ["iban"] = new MaskingRule { RuleType = "NULLIFY" } });

        InMemoryColumnMask.Apply(Masked(typedRule: null, policy), Metadata(new MaskingRule { RuleType = "REDACT" }), "iban", "DE89", new ColumnMaskingProvider())
            .ShouldBeNull();
    }

    [Fact]
    public void Column_without_any_mask_is_redacted()
    {
        InMemoryColumnMask.Apply(Masked(typedRule: null), Metadata(), "iban", "DE89", new ColumnMaskingProvider())
            .ShouldBe("***");
    }

    [Fact]
    public void Catalog_hmac_rule_keeps_the_pseudonym_representation_of_the_rule_path()
    {
        var provider = new ColumnMaskingProvider();
        var rule = new MaskingRule { RuleType = "HMAC_SHA256", HmacKeyId = "k1" };
        var decision = Masked(typedRule: null);

        var viaHelper = InMemoryColumnMask.Apply(decision, Metadata(rule), "iban", "DE89", provider);

        viaHelper.ShouldBe(provider.MaskValue("iban", "DE89", rule));
    }

    [Fact]
    public void Effective_rule_of_an_unexpressible_typed_mask_is_the_constant_redaction()
    {
        var provider = new ColumnMaskingProvider();
        var spec = new TrinoSqlEngine.Governance.MaskSpec(
            TrinoSqlEngine.Governance.MaskKind.EmailDomain,
            new TrinoSqlEngine.Governance.MaskArguments(),
            System.Collections.Frozen.FrozenDictionary<string, TrinoSqlEngine.Governance.PolicyValue>.Empty);
        var decision = TableAccessDecision.Allowed(Table, new Dictionary<string, ColumnAccessLevel> { ["iban"] = ColumnAccessLevel.Mask }) with
        {
            ColumnMasks = new ColumnMaskPolicy(new Dictionary<string, TrinoSqlEngine.Governance.MaskSpec> { ["iban"] = spec })
        };

        InMemoryColumnMask.EffectiveRule(decision, Metadata(new MaskingRule { RuleType = "PARTIAL_MASK", KeepSuffix = 8 }), "iban")
            .RuleType.ShouldBe("REDACT");
        provider.ShouldNotBeNull();
    }

    public static TheoryData<string> RuleTypes() => new()
    {
        "NULLIFY", "REDACT", "PARTIAL_MASK", "MASK_EMAIL", "MASK_IBAN", "MASK_PHONE", "GEO_JITTER", "TOKENIZE", "REGEX", "SOMETHING_UNKNOWN"
    };

    private static MaskingRule RuleOf(string type) => new()
    {
        RuleType = type,
        Replacement = type == "REDACT" ? "<hidden>" : null,
        KeepPrefix = 1,
        KeepSuffix = 2,
        Decimals = 1,
        Mode = "round"
    };

    /// <summary>
    /// For every rule type and every fallback text a channel uses, the value an in-memory channel hands out through the decision is the value
    /// it handed out from the catalog rule before: a typed mask built from the rule never reveals more.
    /// </summary>
    [Theory]
    [MemberData(nameof(RuleTypes))]
    public void Typed_mask_built_from_a_rule_gives_the_result_of_the_rule(string ruleType)
    {
        var provider = new ColumnMaskingProvider();
        var rule = RuleOf(ruleType);
        var metadata = Metadata(rule);
        var typed = Masked(rule);
        var untyped = Masked(typedRule: null);
        foreach (var value in new object[] { "alice@example.com", "DE89370400440532013000", 12.3456, 42 })
        {
            foreach (var fallback in new MaskingRule?[] { null, InMemoryDecisionApplier.DefaultRedactRule })
            {
                var old = provider.MaskValue("iban", value, rule);
                InMemoryColumnMask.Apply(typed, metadata, "iban", value, provider, fallback: fallback).ShouldBe(old, $"{ruleType} / {value} (typed)");
                InMemoryColumnMask.Apply(untyped, metadata, "iban", value, provider, fallback: fallback).ShouldBe(old, $"{ruleType} / {value} (rule)");
                provider.MaskValue("iban", value, InMemoryColumnMask.EffectiveRule(typed, metadata, "iban", fallback: fallback)).ShouldBe(old, $"{ruleType} / {value} (effective rule)");
            }
        }
    }

    [Fact]
    public void Column_without_a_rule_keeps_the_fallback_text_of_the_channel()
    {
        var provider = new ColumnMaskingProvider();
        var typedDefault = Masked(new MaskingRule { RuleType = "REDACT" });

        InMemoryColumnMask.Apply(typedDefault, Metadata(), "iban", "x", provider, fallback: InMemoryDecisionApplier.DefaultRedactRule)
            .ShouldBe(InMemoryDecisionApplier.DefaultRedactRule.Replacement);
        InMemoryColumnMask.Apply(typedDefault, Metadata(), "iban", "x", provider).ShouldBe("***");
    }

    [Fact]
    public void Jitter_rule_with_the_noise_mode_keeps_the_rule_result()
    {
        var provider = new ColumnMaskingProvider();
        var rule = new MaskingRule { RuleType = "GEO_JITTER", Decimals = 2, Mode = "noise", RadiusMeters = 500 };
        var decision = Masked(rule);

        var masked = InMemoryColumnMask.Apply(decision, Metadata(rule), "iban", 48.123456, provider).ShouldBeOfType<double>();

        // the rule path stays in use, so the noise radius of the rule still applies (rounding alone would give 48.12)
        Math.Abs(masked - 48.123456).ShouldBeLessThan(0.01);
    }
}

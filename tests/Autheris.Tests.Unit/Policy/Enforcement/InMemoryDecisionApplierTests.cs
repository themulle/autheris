namespace Autheris.Tests.Unit.Policy.Enforcement;

using System;
using System.Collections.Generic;
using Autheris.Application.Policy;
using Autheris.Application.Policy.Enforcement;
using Autheris.Application.Sql.Policy;
using Autheris.Domain.Common;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using TrinoSqlEngine;
using TrinoSqlEngine.Ast.Builder;
using TrinoSqlEngine.Ast.Nodes;
using TrinoSqlEngine.Governance;
using Xunit;

public sealed class InMemoryDecisionApplierTests
{
    private static readonly TableIdentifier TableId = new("erp", "public", "customers");

    private static TableMetadata CreateMetadata() => new()
    {
        Identifier = TableId,
        Table = new Table
        {
            SourceName = "erp",
            SchemaName = "public",
            TableName = "customers",
            SourceType = "PostgreSql",
            DataSourceType = DataSourceType.Sql,
            IsActive = true
        },
        Columns =
        [
            new TableColumn { ColumnName = "id", DataType = "bigint" },
            new TableColumn { ColumnName = "tenant_id", DataType = "text" },
            new TableColumn { ColumnName = "email", DataType = "text" },
            new TableColumn { ColumnName = "ssn", DataType = "text" }
        ],
        ColumnMaskingRules = new Dictionary<string, MaskingRule>(StringComparer.OrdinalIgnoreCase)
        {
            ["email"] = new MaskingRule { RuleType = "REDACT", Replacement = "***" }
        }
    };

    private static TableAccessDecision CreateDecision(
        Dictionary<string, ColumnAccessLevel>? columns = null,
        bool maskingDisabled = false,
        IRowPolicy? rowPolicy = null,
        string? mandatoryRowPredicateSql = null,
        IReadOnlyList<string>? appliedVirtualFilters = null) => new(
            TableId,
            true,
            columns ?? new Dictionary<string, ColumnAccessLevel>(StringComparer.OrdinalIgnoreCase)
            {
                ["id"] = ColumnAccessLevel.Clear,
                ["tenant_id"] = ColumnAccessLevel.Clear,
                ["email"] = ColumnAccessLevel.Mask,
                ["ssn"] = ColumnAccessLevel.Deny
            },
            rowPolicy?.Project().Sql,
            [],
            MandatoryRowPredicateSql: mandatoryRowPredicateSql,
            AppliedVirtualFilters: appliedVirtualFilters)
        {
            MaskingDisabled = maskingDisabled,
            RowPolicy = rowPolicy
        };

    [Fact]
    public void ApplyColumnPolicy_strips_denied_columns_and_preserves_clear_columns()
    {
        var metadata = CreateMetadata();
        var decision = CreateDecision();
        var masking = Substitute.For<IColumnMaskingProvider>();
        masking.MaskValue("email", "alice@example.com", Arg.Any<MaskingRule>()).Returns("***");

        var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = 42,
            ["tenant_id"] = "t1",
            ["email"] = "alice@example.com",
            ["ssn"] = "123-45-6789"
        };

        var result = InMemoryDecisionApplier.ApplyColumnPolicy(row, decision, metadata, masking);

        result.ContainsKey("ssn").ShouldBeFalse();
        result["id"].ShouldBe(42);
        result["tenant_id"].ShouldBe("t1");
        result["email"].ShouldBe("***");
    }

    [Fact]
    public void ApplyColumnPolicy_masks_when_enabled_and_passes_through_when_masking_disabled()
    {
        var metadata = CreateMetadata();
        var masking = Substitute.For<IColumnMaskingProvider>();
        masking.MaskValue("email", "alice@example.com", Arg.Any<MaskingRule>()).Returns("[MASKED]");

        var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = 1,
            ["email"] = "alice@example.com"
        };

        var maskedResult = InMemoryDecisionApplier.ApplyColumnPolicy(
            row, CreateDecision(maskingDisabled: false), metadata, masking);
        maskedResult["email"].ShouldBe("[MASKED]");

        var unmaskedResult = InMemoryDecisionApplier.ApplyColumnPolicy(
            row, CreateDecision(maskingDisabled: true), metadata, masking);
        unmaskedResult["email"].ShouldBe("alice@example.com");
    }

    [Fact]
    public void ApplyColumnPolicy_fails_closed_when_masking_provider_is_null()
    {
        var metadata = CreateMetadata();
        var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            ["id"] = 1,
            ["email"] = "alice@example.com"
        };

        var result = InMemoryDecisionApplier.ApplyColumnPolicy(row, CreateDecision(), metadata, maskingProvider: null);

        result["email"].ShouldBe("[REDACTED]");
    }

    [Fact]
    public void EnsureEnforceable_throws_GatewayForbiddenException_when_virtual_filter_is_unenforceable()
    {
        var decision = CreateDecision(
            mandatoryRowPredicateSql: "EXISTS (SELECT 1 FROM entitlements e WHERE e.id = t.id)",
            appliedVirtualFilters: ["vf_tenant_entitlements"]);

        Should.Throw<GatewayForbiddenException>(() => EffectiveTablePolicy.Of(decision, CreateMetadata()).EnsureRowsCanBeFiltered());
    }

    [Fact]
    public void FilterRows_applies_typed_row_policy_before_projection_and_masking()
    {
        var metadata = CreateMetadata();
        var namer = new PolicyParameterNamer("__rf_");
        var param = namer.Add(new PolicyValue("t1", TrinoSqlEngine.Ast.Emit.SqlParameterType.String));
        var expr = new BinaryExpression(PolicyParameterNamer.Column("tenant_id"), BinaryOperator.Equal, param);
        var rowPolicy = new PolicyPredicateRowPolicy(PolicyPredicate.Create(expr, namer.Values), TargetSqlDialect.PostgreSql, new PolicyPredicateRenderer());
        var decision = CreateDecision(rowPolicy: rowPolicy);
        var rows = new List<IReadOnlyDictionary<string, object?>>
        {
            new Dictionary<string, object?> { ["id"] = 1, ["tenant_id"] = "t1", ["email"] = "a@t1.test", ["ssn"] = "111" },
            new Dictionary<string, object?> { ["id"] = 2, ["tenant_id"] = "t2", ["email"] = "b@t2.test", ["ssn"] = "222" }
        };

        var filtered = EffectiveTablePolicy.Of(decision, metadata).FilterRows(rows);

        filtered.Count.ShouldBe(1);
        filtered[0]["id"].ShouldBe(1);
        var projected = InMemoryDecisionApplier.ApplyColumnPolicy(filtered[0], decision, metadata, maskingProvider: null);
        projected.ContainsKey("ssn").ShouldBeFalse();
        projected["email"].ShouldBe("[REDACTED]");
    }

    [Fact]
    public void MaskValueIfRequired_returns_original_value_for_clear_or_masking_disabled()
    {
        var metadata = CreateMetadata();
        var masking = Substitute.For<IColumnMaskingProvider>();
        masking.MaskValue("email", "secret@example.com", Arg.Any<MaskingRule>()).Returns("***");

        InMemoryDecisionApplier.MaskValueIfRequired("id", 7, CreateDecision(), metadata, masking).ShouldBe(7);
        InMemoryDecisionApplier.MaskValueIfRequired("email", "secret@example.com", CreateDecision(maskingDisabled: true), metadata, masking)
            .ShouldBe("secret@example.com");
        InMemoryDecisionApplier.MaskValueIfRequired("email", "secret@example.com", CreateDecision(maskingDisabled: false), metadata, masking)
            .ShouldBe("***");
    }
}

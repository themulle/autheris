namespace Autheris.Tests.Architecture;

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Shouldly;
using Xunit;

/// <summary>
/// Prevents ambient <c>Items</c> bags on <c>DataSourceExecutionContext</c> and <c>ConnectorSessionContext</c>
/// from being used to smuggle trust or authorization decision keys across component boundaries.
/// </summary>
[Trait("Category", "Security")]
public sealed class DataSourceExecutionContextGuardTests
{
    private static readonly string[] ForbiddenTrustKeys =
    [
        "Decision",
        "PolicyDecision",
        "AccessDecision",
        "IsAllowed",
        "Bypass",
        "MaskingDisabled",
        "ConsentBypassed"
    ];

    internal static IReadOnlyList<string> FindForbiddenItemsKeyUsages(string sourceText)
    {
        var tree = CSharpSyntaxTree.ParseText(sourceText);
        var root = tree.GetRoot();
        var violations = new List<string>();

        foreach (var elementAccess in root.DescendantNodes().OfType<ElementAccessExpressionSyntax>())
        {
            if (elementAccess.Expression is not MemberAccessExpressionSyntax memberAccess ||
                !string.Equals(memberAccess.Name.Identifier.ValueText, "Items", StringComparison.Ordinal))
            {
                continue;
            }

            if (elementAccess.ArgumentList.Arguments.Count == 0)
            {
                continue;
            }

            if (elementAccess.ArgumentList.Arguments[0].Expression is not LiteralExpressionSyntax literal ||
                !literal.IsKind(SyntaxKind.StringLiteralExpression))
            {
                continue;
            }

            var key = literal.Token.ValueText;
            if (ForbiddenTrustKeys.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                violations.Add($"Items[\"{key}\"]");
            }
        }

        return violations;
    }

    [Fact]
    public void Execution_and_session_context_items_do_not_store_trust_decision_keys()
    {
        var violations = new List<string>();
        foreach (var file in RepositoryScan.ProductionFiles)
        {
            if (!file.Text.Contains("DataSourceExecutionContext", StringComparison.Ordinal) &&
                !file.Text.Contains("ConnectorSessionContext", StringComparison.Ordinal))
            {
                continue;
            }

            foreach (var hit in FindForbiddenItemsKeyUsages(file.Text))
            {
                violations.Add($"{file.RelativePath}: {hit}");
            }
        }

        violations.ShouldBeEmpty(
            "Trust decisions must flow through typed properties (AccessDecision, Attestation), never through ambient Items bags:" +
            Environment.NewLine + string.Join(Environment.NewLine, violations));
    }

    [Theory]
    [InlineData("context.Items[\"Decision\"] = d;", 1)]
    [InlineData("session.Items[\"MaskingDisabled\"] = true;", 1)]
    [InlineData("session.Items[\"TableMetadata\"] = metadata;", 0)]
    public void Scanner_detects_forbidden_trust_keys_in_items_bags(string code, int expected) =>
        FindForbiddenItemsKeyUsages(code).Count.ShouldBe(expected);
}

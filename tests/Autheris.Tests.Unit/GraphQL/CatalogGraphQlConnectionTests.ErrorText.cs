namespace Autheris.Tests.Unit.GraphQL;

using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.DataSources.Relations;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Exceptions;
using Autheris.Domain.Model;
using NSubstitute;
using Shouldly;
using Xunit;

public sealed partial class CatalogGraphQlConnectionTests
{
    private const string LeakyThrowerText =
        "Cross-source relation 'secret_rel' from hr.salaries joins on masked key 'ssn_hash'; parent row count of 12345 exceeds 500.";

    private static readonly string[] ThrowerIdentifiers = ["secret_rel", "salaries", "ssn_hash", "12345", "500"];

    /// <summary>
    /// Issue #1556 (A4): the connection resolver itself (before any error filter) never builds the client message from the
    /// exception text of a cross-source, governance or keyset failure; the code is kept.
    /// </summary>
    [Theory]
    [Trait("Category", "Security")]
    [InlineData("cross-source", CrossSourceRelationErrorCodes.CrossSourceRelationKeyNotClear)]
    [InlineData("row-limit", RowLimitExceededException.Code)]
    [InlineData("cost-limit", CostLimitExceededException.Code)]
    [InlineData("keyset", "KEYSET_PAGINATION_UNAVAILABLE")]
    public async Task Connection_ResolverCatch_NeverEchoesThrowerText(string kind, string expectedCode)
    {
        Exception failure = kind switch
        {
            "cross-source" => new CrossSourceRelationException(expectedCode, LeakyThrowerText),
            "row-limit" => new RowLimitExceededException(LeakyThrowerText),
            "cost-limit" => new CostLimitExceededException(LeakyThrowerText),
            _ => new KeysetStreamingUnavailableException(LeakyThrowerText, nameof(kind))
        };
        _treeService.ExecuteAsync(Arg.Any<ClaimsPrincipal>(), Arg.Any<TreeQueryNode>(), Arg.Any<IReadOnlyDictionary<string, string[]>>(), Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns<Task<JsonDocument>>(_ => throw failure);

        var (raw, _) = await RunAsync("first: 2", "edges { node { id } }");

        using var doc = JsonDocument.Parse(raw);
        var error = doc.RootElement.GetProperty("errors")[0];
        error.GetProperty("extensions").GetProperty("code").GetString().ShouldBe(expectedCode, customMessage: raw);
        error.GetProperty("message").GetString().ShouldNotBeNullOrWhiteSpace();
        foreach (var identifier in ThrowerIdentifiers)
        {
            raw.ShouldNotContain(identifier, Case.Insensitive);
        }
    }
}

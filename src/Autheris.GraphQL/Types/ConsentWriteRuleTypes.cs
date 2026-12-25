namespace Autheris.GraphQL.Types;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.ConsentRequests;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using HotChocolate;

/// <summary>GraphQL input for requesting or narrowing a consent write rule.</summary>
public sealed class ConsentWriteRuleInput
{
    public Guid? Id { get; init; }
    public WriteOperation Operation { get; init; }
    public List<string> Columns { get; init; } = [];
    public WriteRowScope RowScope { get; init; } = WriteRowScope.OwnRows;
    public long? MaxRowsPerStatement { get; init; }
}

internal static class ConsentWriteRuleWorkflow
{
    public static IReadOnlyList<WriteRule>? ToWriteRules(IReadOnlyList<ConsentWriteRuleInput>? inputs)
    {
        if (inputs == null)
        {
            return null;
        }

        return inputs
            .Select(i => new WriteRule(
                i.Id ?? Guid.Empty,
                i.Operation,
                i.Columns ?? [],
                i.RowScope,
                null,
                i.MaxRowsPerStatement))
            .ToList();
    }

    public static string SerializeForFingerprint(IReadOnlyList<ConsentWriteRuleInput>? inputs) =>
        inputs == null ? string.Empty : JsonSerializer.Serialize(inputs);

    public static IReadOnlyList<WriteRule> ResolveApprovedWriteRules(
        ConsentRequest req,
        IReadOnlyList<ConsentWriteRuleInput>? writeRulesInput,
        TableMetadata? tableMeta)
    {
        try
        {
            return WriteRuleWorkflowHelper.NarrowWriteRules(
                req.RequestedWriteRules ?? [],
                ToWriteRules(writeRulesInput),
                req.IsWriteOnlyRequest,
                tableMeta,
                req.TableIdentifier);
        }
        catch (ConsentRequestException ex)
        {
            var code = string.Equals(ex.Code, "FORBIDDEN", StringComparison.Ordinal) ? "FORBIDDEN" : "BAD_REQUEST";
            throw new GraphQLException(ErrorBuilder.New().SetCode(code).SetMessage(ex.Message).Build());
        }
    }
}

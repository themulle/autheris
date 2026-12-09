namespace Autheris.Application.Catalog.External;

using System.Collections.Generic;

/// <summary>The other table of a relation, as listed on <c>/objects</c>.</summary>
public sealed record ExternalCatalogRelationTargetDto(string ObjectId, string Domain, string Schema, string Name, string? DisplayName);

/// <summary><c>From</c> is a column of the requested object, <c>To</c> the matching column of the target.</summary>
public sealed record ExternalCatalogRelationColumnPairDto(string From, string To);

public sealed record ExternalCatalogRelationDto(
    ExternalCatalogRelationTargetDto Target,
    string Kind,
    IReadOnlyList<ExternalCatalogRelationColumnPairDto> Columns,
    IReadOnlyList<IReadOnlyList<ExternalCatalogRelationColumnPairDto>>? KeySets = null);

/// <summary>Outgoing relations (capped inline) and the counts of both directions, after the caller's visibility filter.</summary>
public sealed record ExternalCatalogRelationsDto(IReadOnlyList<ExternalCatalogRelationDto> Outgoing, int OutgoingCount, int IncomingCount);

public sealed record ExternalCatalogRelationPageDto(IReadOnlyList<ExternalCatalogRelationDto> Items, string? NextCursor, int TotalCount);

public sealed record ExternalCatalogRelationQuery(string? Direction, string? Q, string? Cursor, int PageSize, string? GroupBy);

public static class ExternalCatalogRelationKinds
{
    public const string ForeignKey = "FOREIGN_KEY";
    public const string Inferred = "INFERRED";
}

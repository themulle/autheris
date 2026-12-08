namespace Autheris.Application.Governance.Classification;

/// <summary>Addresses one catalog column, either by its column id or by dataset id and column name.</summary>
public sealed record ColumnRef
{
    private ColumnRef()
    {
    }

    public string? ColumnId { get; private init; }

    public string? DatasetId { get; private init; }

    public string? Column { get; private init; }

    public static ColumnRef ById(string columnId) => new() { ColumnId = columnId };

    public static ColumnRef ByName(string datasetId, string column) => new() { DatasetId = datasetId, Column = column };
}

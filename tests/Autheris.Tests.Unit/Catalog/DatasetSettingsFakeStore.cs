namespace Autheris.Tests.Unit.Catalog;

using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Services;
using Autheris.Application.Common;
using Autheris.Domain.Model;
using NSubstitute;
using NSubstitute.ExceptionExtensions;

/// <summary>
/// In-memory stand-in of the atomic dataset settings store behind <see cref="ITableMetadataRepository"/>: the same observable semantics
/// as the SQL store (entity tag compare, unhide refusal, column check, all-or-nothing write, dry run) without a database.
/// </summary>
internal sealed class DatasetSettingsFakeStore
{
    private readonly TableIdentifier _table;

    public DatasetSettingsFakeStore(TableIdentifier table, DatasetCatalogSettings? catalog = null, string state = "active")
    {
        _table = table;
        State = new DatasetSettingsSnapshot(state, new TableKeyDefinition([], []), DatasetRequiredFilters.None, catalog ?? new DatasetCatalogSettings([]));
    }

    /// <summary>The persisted settings (the catalog part is what older tests read back as <c>_state</c>).</summary>
    public DatasetSettingsSnapshot State { get; set; }

    public DatasetCatalogSettings Catalog
    {
        get => State.Catalog;
        set => State = State with { Catalog = value };
    }

    public string? OwnerTenantId { get; set; }

    public string? DocumentationSource { get; set; }

    /// <summary>Columns known to the table; null skips the column check.</summary>
    public IReadOnlyList<string>? Columns { get; set; }

    /// <summary>Thrown by the next write after the entity tag check (nothing is persisted).</summary>
    public Exception? Fault { get; set; }

    public List<DatasetSettingsWrite> Writes { get; } = [];

    public int Commits { get; private set; }

    public long Epoch { get; private set; }

    public bool Active => State.State is "active" or "deprecated";

    public string ETag => DatasetSettingsETag.Compute(State);

    /// <summary>Wires the two store methods of <paramref name="repository"/> to this store.</summary>
    public DatasetSettingsFakeStore Install(ITableMetadataRepository repository)
    {
        InstallAll(repository, this);
        return this;
    }

    /// <summary>Wires the store methods to several tables, routed by identifier.</summary>
    public static void InstallAll(ITableMetadataRepository repository, params DatasetSettingsFakeStore[] stores)
    {
        repository.GetDatasetSettingsAsync(Arg.Any<TableIdentifier>(), Arg.Any<bool>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult(stores.FirstOrDefault(x => x._table.Equals(ci.Arg<TableIdentifier>()))?.Read(ci.Arg<TableIdentifier>(), ci.ArgAt<bool>(1))));
        repository.ApplyDatasetSettingsAsync(Arg.Any<DatasetSettingsWrite>(), Arg.Any<CancellationToken>())
            .Returns(ci => Task.FromResult(stores.FirstOrDefault(x => x._table.Equals(ci.Arg<DatasetSettingsWrite>().Table))?.Apply(ci.Arg<DatasetSettingsWrite>())));
    }

    public static void Fail(ITableMetadataRepository repository, Exception exception)
    {
        repository.GetDatasetSettingsAsync(Arg.Any<TableIdentifier>(), Arg.Any<bool>(), Arg.Any<CancellationToken>()).ThrowsAsync(exception);
    }

    internal DatasetSettingsSnapshot? Read(TableIdentifier table, bool includeInactive)
    {
        if (!table.Equals(_table) || (!Active && !includeInactive))
        {
            return null;
        }

        return State with { Target = Target() };
    }

    private TableMetadata Target() => new()
    {
        Identifier = _table,
        OwnerTenantId = OwnerTenantId,
        Table = new Table
        {
            SourceName = _table.Domain,
            SchemaName = _table.Schema,
            TableName = _table.TableName,
            IsActive = Active,
            DocumentationSource = DocumentationSource
        }
    };

    internal DatasetSettingsChange? Apply(DatasetSettingsWrite write)
    {
        Writes.Add(write);
        if (!write.Table.Equals(_table) || (!Active && !write.IncludeInactive))
        {
            return null;
        }

        var before = State with { Target = Target() };
        var beforeETag = DatasetSettingsETag.Compute(State);
        if (!EntityTagMatch.Matches(write.ExpectedETags, beforeETag))
        {
            return new DatasetSettingsChange(_table, before, before, beforeETag, beforeETag, DatasetSettingsWriteStatus.PreconditionFailed);
        }

        if (!write.AllowUnhide && DatasetDiscoveryLoosening.Of(State.Catalog, write.DiscoveryHidden, write.SamplesDisabled, write.HiddenColumns).Length > 0)
        {
            return new DatasetSettingsChange(_table, before, before, beforeETag, beforeETag, DatasetSettingsWriteStatus.UnhideRefused);
        }

        if (Columns is not null)
        {
            var referenced = (write.RequiredFilters?.Columns ?? []).Concat((write.RequiredFilters?.Groups ?? []).SelectMany(g => g)).Concat(write.HiddenColumns ?? []);
            if (referenced.Any(c => !Columns.Contains(c, StringComparer.OrdinalIgnoreCase)))
            {
                return new DatasetSettingsChange(_table, before, before, beforeETag, beforeETag, DatasetSettingsWriteStatus.InvalidColumns);
            }
        }

        if (Fault is not null)
        {
            throw Fault;
        }

        var next = State;
        if (write.State is not null)
        {
            next = next with { State = write.State };
        }

        if (write.Keys is { } keys)
        {
            next = next with { Keys = new TableKeyDefinition(keys.PrimaryKey, keys.Indexes, KeyDirections.Canonical(keys.PrimaryKeyDirections)) };
        }

        if (write.RequiredFilters is { } filters)
        {
            next = next with { RequiredFilters = filters };
        }

        next = next with { Catalog = ApplyCatalog(next.Catalog, write) };

        var after = next with { Target = Target() with { Table = Target().Table with { IsActive = next.State is "active" or "deprecated" } } };
        var change = new DatasetSettingsChange(_table, before, after, beforeETag, DatasetSettingsETag.Compute(next));
        if (write.DryRun)
        {
            return change;
        }

        State = next;
        Commits++;
        if (change.Changed)
        {
            Epoch++;
        }

        return change;
    }

    private static DatasetCatalogSettings ApplyCatalog(DatasetCatalogSettings current, DatasetSettingsWrite write)
    {
        var tags = current.Tags.ToList();
        if (write.ReplaceTags is { } replace)
        {
            tags = replace.Select(t => new DatasetTag(t, DatasetTagSource.Admin)).Concat(tags.Where(t => t.Source == DatasetTagSource.Dbt && !replace.Contains(t.Tag))).ToList();
        }

        if (write.AddTags is not null || write.RemoveTags is not null)
        {
            var remove = (write.RemoveTags ?? []).ToHashSet();
            tags = tags.Where(t => !(t.Source == DatasetTagSource.Admin && remove.Contains(t.Tag))).ToList();
            foreach (var add in write.AddTags ?? [])
            {
                if (tags.All(t => t.Tag != add))
                {
                    tags.Add(new DatasetTag(add, DatasetTagSource.Admin));
                }
            }
        }

        return current with
        {
            Tags = tags,
            MinGroupSize = write.MinGroupSizeSpecified ? write.MinGroupSize : current.MinGroupSize,
            NonPersonal = write.NonPersonalSpecified ? write.NonPersonal : current.NonPersonal,
            DiscoveryHidden = write.DiscoveryHidden ?? current.DiscoveryHidden,
            SamplesDisabled = write.SamplesDisabled ?? current.SamplesDisabled,
            HiddenColumns = write.HiddenColumns ?? current.HiddenColumns
        };
    }
}

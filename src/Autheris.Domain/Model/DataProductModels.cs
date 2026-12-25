namespace Autheris.Domain.Model;

using System;
using System.Collections.Generic;
using Autheris.Domain.Common;
using Autheris.Domain.Security;

/// <summary>What a data product is: a view over catalog ids, a source procedure, or a semantic model.</summary>
public enum DataProductKind { View, Procedure, SemanticModel }

/// <summary>When the stage-1 result of a view is loaded. <c>OnDemand</c> carries the ttl in minutes, <c>Live</c> is ttl 0.</summary>
public enum LoadMode { Schedule, OnDemand, Live }

public enum DataProductStatus { Active, Stale, Invalid, Retired }

/// <summary>
/// Where a product stands in its life, separate from <see cref="DataProductStatus"/> because a load writes the status and must never change the
/// lifecycle. Only <see cref="Published"/> and <see cref="Deprecated"/> products are discoverable by everyone, loadable and readable.
/// </summary>
public enum DataProductLifecycle { Proposed, InReview, Deferred, Rejected, Published, Deprecated }

/// <summary>The decision of an intake review of a proposed product.</summary>
public enum ProductIntakeDecisionKind { Build, Extend, Defer, Reject }

/// <summary>The creation authority a product was created under (decides who may change its definition).</summary>
public enum ProductCreatorAuthority { BaseOwner, DataProductAdmin, GitSync }

/// <summary>Classification of a product column: masked by default, clear only with a clear rule on the caller's product grant.</summary>
public enum ProductColumnClass { PiiMasked, PiiClearEligible, NonPii }

/// <summary>One catalog column a product column is derived from.</summary>
public sealed record ColumnLineage(TableIdentifier Table, string Column);

public sealed record DataProductColumn(
    string Name,
    string DataType,
    ProductColumnClass Class,
    IReadOnlyList<ColumnLineage> Lineage,
    string? DeclassifiedBy,
    string? DeclassificationReason)
{
    /// <summary>
    /// The masks of the source columns this column is derived from, as one hash; null when none is protected. A stored result was made under
    /// these masks, so a change of them makes it unusable, whatever the class of the column.
    /// </summary>
    public string? SourceProtection { get; init; }
}

/// <summary>
/// Load settings of a view. <see cref="Interval"/> is the fixed refresh interval of <c>Schedule</c> (at least one minute; cron expressions are
/// not supported). <see cref="MaxStalenessMinutes"/> is the optional maximum age of the last successful load.
/// </summary>
public sealed record LoadSettings(
    LoadMode Mode,
    int TtlMinutes = 0,
    TimeSpan? Interval = null,
    int IdleDropMinutes = 0,
    int? MaxStalenessMinutes = null)
{
    public static readonly TimeSpan MinInterval = TimeSpan.FromMinutes(1);

    public static readonly TimeSpan MaxInterval = TimeSpan.FromDays(7);

    public static LoadSettings Default { get; } = new(LoadMode.Live);
}

public sealed record ProductLimits(long MaxRows = 0, long MaxBytes = 0, int MaxRuntimeSeconds = 0)
{
    public static ProductLimits Default { get; } = new();
}

/// <summary>
/// A data product: an object defined in Autheris, never in the source database. Its <see cref="OwnerGroupSid"/> container owner group
/// manages grants, defaults, and metadata; base owners are only notified. <see cref="Version"/> counts definition revisions (1 on creation).
/// </summary>
public sealed record DataProduct(
    Guid Id,
    string Schema,
    string Name,
    DataProductKind Kind,
    string Definition,
    string DefinitionHash,
    IReadOnlyList<TableIdentifier> BaseObjects,
    IReadOnlyList<DataProductColumn> Columns,
    Sid CreatedBy,
    ProductCreatorAuthority Authority,
    DataProductStatus Status,
    string? ManagedBy,
    LoadSettings Load,
    ProductLimits Limits,
    string? Description,
    Sid? OwnerGroupSid = null,
    ProtectionClass? DefaultClass = null,
    CatalogVisibilityMode Visibility = CatalogVisibilityMode.OnRequest,
    int Version = 1,
    DateTimeOffset CreatedAt = default,
    DateTimeOffset UpdatedAt = default,
    IReadOnlyDictionary<string, string>? SourceMeta = null,
    DataProductLifecycle Lifecycle = DataProductLifecycle.Published,
    DateTimeOffset? SunsetAt = null,
    string? ReplacementSchema = null,
    string? ReplacementName = null);

/// <summary>One immutable definition revision of a product.</summary>
public sealed record DataProductVersion(
    Guid ProductId,
    int Version,
    string DefinitionHash,
    string Definition,
    Sid Author,
    ProductCreatorAuthority Authority,
    DateTimeOffset CreatedAt);

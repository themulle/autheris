namespace Autheris.Domain.Model;

using System.Collections.Generic;
using System.Text.Json.Serialization;
using Autheris.Domain.Common;

/// <summary>Access-control mechanisms that can shape a statement; the numeric value is the enforcement order.</summary>
[JsonConverter(typeof(EnumWireJsonConverter<DecisionTraceMechanism>))]
public enum DecisionTraceMechanism
{
    RowFilter = 10,
    GrantRowScope = 20,
    ColumnMasking = 30,
    VirtualFilter = 40,
    AuthorizationHook = 50,
    // 60 is retired (the former automatic tenant column filter) and never reused.
    HitLStepUp = 70,
    MinimumGroupSize = 80,
    RequiredFilterColumns = 90,
    FederatedVirtualFilter = 100,
    CostQuota = 110,
    WriteBudget = 120
}

/// <summary>What a mechanism does to the statement.</summary>
[JsonConverter(typeof(EnumWireJsonConverter<DecisionTraceEffect>))]
public enum DecisionTraceEffect
{
    RestrictsRows,
    MasksColumns,
    RequiresFilter,
    SuppressesSmallGroups,
    RequiresApproval,
    LimitsCost,
    LimitsWrites
}

/// <summary>One mechanism that applies to the caller. <paramref name="Summary"/> is a fixed text and never carries predicates, values or limits.</summary>
public sealed record DecisionTraceEntry(
    int Order,
    DecisionTraceMechanism Mechanism,
    DecisionTraceEffect Effect,
    string Summary,
    string? SourceId = null,
    IReadOnlyList<string>? Columns = null);

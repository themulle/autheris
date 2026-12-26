namespace Autheris.Application.Policy.Protection;

using System;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Linq;
using Autheris.Application.Security;
using Autheris.Application.Usage;
using Autheris.Domain.Common;
using Autheris.Domain.Identity;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Options.DataSources;
using Autheris.Domain.Security;

/// <summary>The kind of a caller whom the protection class of a table admits: which grant could reach the caller, never who it is.</summary>
public enum ClassReadCaller
{
    /// <summary>Member of a configured employee group, also an application or agent that is a member; never a guest.</summary>
    EmployeeGroup,

    /// <summary>An employee known only by the trusted tenant of the token.</summary>
    EmployeeTenant,
    Guest,

    /// <summary>An application (service principal) that is no agent.</summary>
    Application,

    /// <summary>An agent identity that acts for itself. An agent that acts for a user counts as that user.</summary>
    Agent,

    /// <summary>A caller who is no employee and has no directory group.</summary>
    NoGroup,

    /// <summary>A caller who is no employee and has a directory group, or whose groups are not known.</summary>
    Other
}

/// <summary>What one usage series of class reads counts.</summary>
public readonly record struct ClassReadSeries(ProtectionClass Class, ClassReadCaller Caller, string Channel);

/// <summary>
/// Marks reads that only the protection class of the table allows: the grants of the caller alone would deny the read or give less than the
/// whole table. The mark is a pseudo grant reference (<c>CLASS:INTERNAL:EMPLOYEE_GROUP</c>) in <see cref="TableAccessDecision.Grants"/>, so the
/// audit entry names it and the usage accounting counts it like a grant. It never takes part in a decision. All references are built once
/// and their number is fixed: two classes, seven kinds of callers, one usage series per channel.
/// </summary>
public static class ProtectionClassReads
{
    /// <summary>Every reference starts with it; the id of a grant is a GUID.</summary>
    public const string IdPrefix = "CLASS:";

    // The names are stored in usage tables and audit entries: a renamed enum member keeps its name here.
    private static readonly (ClassReadCaller Caller, string Name)[] Callers =
    [
        (ClassReadCaller.EmployeeGroup, "EMPLOYEE_GROUP"), (ClassReadCaller.EmployeeTenant, "EMPLOYEE_TENANT"), (ClassReadCaller.Guest, "GUEST"),
        (ClassReadCaller.Application, "APPLICATION"), (ClassReadCaller.Agent, "AGENT"), (ClassReadCaller.NoGroup, "NO_GROUP"), (ClassReadCaller.Other, "OTHER")
    ];

    // None stands for everything without a channel of its own, for example background work.
    private static readonly (DataSourceTransportFlags Transport, string Name)[] Channels =
    [
        (DataSourceTransportFlags.WebSql, "WEBSQL"), (DataSourceTransportFlags.GraphQL, "GRAPHQL"), (DataSourceTransportFlags.Rest, "REST"),
        (DataSourceTransportFlags.OData, "ODATA"), (DataSourceTransportFlags.Mcp, "MCP"), (DataSourceTransportFlags.Trino, "TRINO"), (DataSourceTransportFlags.None, "OTHER")
    ];

    private static readonly FrozenDictionary<(ProtectionClass Class, ClassReadCaller Caller), IReadOnlyList<DecisionGrantRef>> Marks =
        (from tableClass in new[] { ProtectionClass.Public, ProtectionClass.Internal }
         from caller in Callers
         select (Key: (tableClass, caller.Caller), Id: $"{IdPrefix}{tableClass.ToCanonicalName()}:{caller.Name}"))
        .ToFrozenDictionary(static m => m.Key, static m => (IReadOnlyList<DecisionGrantRef>)[new(m.Id, GrantSourceKind.ProtectionClass, DateTimeOffset.MinValue)]);

    private static readonly FrozenDictionary<(string Mark, DataSourceTransportFlags Transport), (GrantRef Ref, ClassReadSeries Series)> Counted =
        (from mark in Marks
         from channel in Channels
         let id = mark.Value[0].GrantId
         select (Key: (id, channel.Transport), Ref: new GrantRef($"{id}:{channel.Name}", null, null), Series: new ClassReadSeries(mark.Key.Class, mark.Key.Caller, channel.Name)))
        .ToFrozenDictionary(static c => c.Key, static c => (c.Ref, c.Series));

    private static readonly FrozenDictionary<string, ClassReadSeries> SeriesById =
        Counted.Values.ToFrozenDictionary(static c => c.Ref.GrantId, static c => c.Series, StringComparer.Ordinal);

    /// <summary>The grants of a read that the class admits: those of the caller, and the mark when they do not give the whole table.</summary>
    internal static IReadOnlyList<DecisionGrantRef> GrantsOf(
        TableAccessDecision consentDecision, TableAccessQuery query, ProtectionClass tableClass, SecurityPrincipalContext caller, bool isInternal, bool byEmployeeGroup)
    {
        var grants = consentDecision.IsAllowed ? consentDecision.Grants : [];
        if (query.AllowOnly || GivesTheWholeTable(consentDecision, query.Metadata))
        {
            return grants;
        }

        var mark = Marks[(tableClass, byEmployeeGroup ? ClassReadCaller.EmployeeGroup : CallerOf(caller, isInternal))];
        return grants.Count > 0 ? [.. grants, .. mark] : mark;
    }

    /// <summary>The usage reference of one read: a mark becomes the series of its channel and is counted in the metric, a grant stays as it is.</summary>
    internal static GrantRef Count(in GrantRef grant, DataSourceTransportFlags transport)
    {
        if (!grant.GrantId.StartsWith(IdPrefix, StringComparison.Ordinal)
            || (!Counted.TryGetValue((grant.GrantId, transport), out var counted) && !Counted.TryGetValue((grant.GrantId, DataSourceTransportFlags.None), out counted)))
        {
            return grant;
        }

        var (tableClass, caller, channel) = counted.Series;
        UsageDiagnostics.ClassReadCounter.Add(1, new("class", tableClass.ToCanonicalName()), new("caller", NameOf(caller)), new("channel", channel));
        return counted.Ref;
    }

    /// <summary>
    /// Counts a read of <paramref name="decision"/>'s table by the class where the path records no usage of that table, and returns its grants for
    /// the audit entry. Only the series of the mark grows: requests, queries, rows, cost and quotas stay as they are. Outside a request that is
    /// metered nothing is counted.
    /// </summary>
    public static IReadOnlyList<DecisionGrantRef> CountRead(TableAccessDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        CountRead(decision.Table, decision.Grants);
        return decision.Grants;
    }

    /// <summary>The same for a path that keeps only the table and its grants.</summary>
    public static void CountRead(TableIdentifier table, IReadOnlyList<DecisionGrantRef>? grants) => UsageRequestScope.Current?.AddClassReads(table, grants);

    /// <summary>What a stored usage reference counts; false for the id of a grant.</summary>
    public static bool TryGetSeries(string grantId, out ClassReadSeries series) => SeriesById.TryGetValue(grantId, out series);

    public static string NameOf(ClassReadCaller caller) => Array.Find(Callers, c => c.Caller == caller).Name;

    /// <summary>
    /// True when the grants alone give every row and every column. A row scope next to a deny row filter leaves no trace of a grant without a
    /// row condition, so that case counts as less than the whole table: a read may be counted too much, never missed.
    /// </summary>
    private static bool GivesTheWholeTable(TableAccessDecision consentDecision, TableMetadata metadata)
    {
        var everyRow = consentDecision.ConsentFilterRecipe is { } recipe ? recipe.Allow.Any(static filters => filters.Count == 0) : !consentDecision.HasRowFilter;
        if (!consentDecision.IsAllowed || !everyRow || consentDecision.PerCellColumns is not null)
        {
            return false;
        }

        // A column that the grants close although no deny asks for it, for example a hidden column of a pattern grant.
        var restrictions = consentDecision.ExplicitRestrictions.DeniedColumns;
        if (metadata.Table.ObjectKind != DiscoveryObjectKind.MetricView)
        {
            return consentDecision.HasUnconstrainedColumnAllow
                && consentDecision.ColumnAccess.All(c => c.Value is ColumnAccessLevel.Clear or ColumnAccessLevel.Mask || restrictions.Contains(c.Key));
        }

        // The measures of a metric view need a rule of their own, also for a caller the class admits: only the dimensions count.
        return metadata.Columns.Where(static c => c.Role == MetricViewColumnRole.Dimension)
            .All(c => restrictions.Contains(c.ColumnName)
                || (consentDecision.ColumnAccess.TryGetValue(c.ColumnName, out var level) && level is ColumnAccessLevel.Clear or ColumnAccessLevel.Mask));
    }

    private static ClassReadCaller CallerOf(SecurityPrincipalContext caller, bool isInternal)
    {
        var facts = IdentityFactsReader.Read(caller);
        return facts.IsGuest ? ClassReadCaller.Guest
            : AgentIdentityClaims.IsAgentIdentity(caller.Claims) ? ClassReadCaller.Agent
            : facts.SubjectKind == IdentitySubjectKind.ServicePrincipal ? ClassReadCaller.Application
            : isInternal ? ClassReadCaller.EmployeeTenant
            : caller.GroupResolutionStatus == GroupResolutionStatus.Complete && UsageAttribution.NormalizeAndFilterGroups(caller.GroupSids).Count == 0 ? ClassReadCaller.NoGroup
            : ClassReadCaller.Other;
    }
}

namespace Autheris.Api.Endpoints.Grants;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using Autheris.Api.Endpoints;
using Autheris.Application.Common.Paging;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Governance.Paging;
using Autheris.Domain.Common;
using Autheris.Domain.Interfaces;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// One grant of the grant list. The first group of properties is the base set every view receives; every other property is written
/// only by the view that owns it (a null value is omitted), so a view can never carry a field it was not given.
/// </summary>
public sealed record GrantListItem(
    Guid Id,
    string ObjectId,
    string GrantKind,
    string Effect,
    GranteeRefDto GranteeRef,
    DateTimeOffset ValidFrom,
    DateTimeOffset ValidTo,
    DateTimeOffset EffectiveValidTo,
    bool IsActive,
    IReadOnlyList<string>? TargetColumns,
    string? Description)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ApprovedBy { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? GrantSource { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? ConsentRequestId { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? Operations { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Guid>? RowFilterIds { get; init; }

    /// <summary>The columns the grant names in clear, with the reason: only a <c>RELEASE</c> stays in clear once the column is protected.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<GrantClearColumnDto>? ClearColumns { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? RenewalCount { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? Clamped { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Message { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? RevokedAt { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RevokeReason { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public long? GrantRecordSeq { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? ProfileAssignmentId { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public GrantProvisioningDto? Provisioning { get; init; }
}

/// <summary>A column a grant names in clear; <c>origin</c> is <c>RELEASE</c>, <c>SNAPSHOT</c> or <c>NOT_RECORDED</c> (treated as a snapshot).</summary>
public sealed record GrantClearColumnDto(string Column, string Origin);

/// <summary>A page of the grant list. <c>groupsTruncated</c> is present only when the own-grants set (own SID plus groups) was in effect.</summary>
public sealed record GrantListPage(
    IReadOnlyList<GrantListItem> Items,
    string? NextCursor,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? GroupsTruncated = null)
    : Page<GrantListItem>(Items, NextCursor);

/// <summary>The per-view field whitelist of the grant list. The default branch is the base set.</summary>
internal static class GrantProjection
{
    internal static GrantListItem Project(
        Consent c, GrantListView view, DateTimeOffset now, int descriptionMax, GrantProvisioningDto? provisioning, IIndividualGrantLimits limits)
    {
        ArgumentNullException.ThrowIfNull(c);
        ArgumentNullException.ThrowIfNull(limits);

        var item = new GrantListItem(
            c.Id,
            c.IsPatternGrant ? c.ObjectPattern! : c.TableIdentifier.ToString(),
            c.GrantKind.ToWire(),
            c.Effect.ToWire(),
            new GranteeRefDto(c.GranteeType.ToWire(), c.GranteeSid?.Value),
            c.ValidFrom,
            c.ValidTo,
            c.EffectiveValidTo(limits),
            c.IsActive(now, limits),
            c.TargetColumns,
            ConsentDescriptionText.ForOutput(c.Description, descriptionMax));

        switch (view)
        {
            case GrantListView.TableOwner:
            case GrantListView.DomainOwner:
            case GrantListView.ConsentReviewer:
                return WithOwnerFields(item, c, limits);
            case GrantListView.Auditor:
                return WithAuditFields(WithOwnerFields(item, c, limits), c);
            case GrantListView.Admin:
                return WithAuditFields(WithOwnerFields(item, c, limits), c) with { Provisioning = provisioning };
            case GrantListView.ServicePrincipal:
                return item with { GrantSource = c.GrantSource.ToWire(), GrantRecordSeq = c.GrantRecordSeq };
            case GrantListView.Self:
            default:
                return item;
        }
    }

    private static GrantListItem WithOwnerFields(GrantListItem item, Consent c, IIndividualGrantLimits limits)
    {
        var clamped = ConsentPageReader.IsClamped(c, limits);
        return item with
        {
            ApprovedBy = c.CreatedBySid?.Value,
            GrantSource = c.GrantSource.ToWire(),
            ConsentRequestId = c.ConsentRequestId,
            Operations = Operations(c),
            RowFilterIds = c.RowFilters.Select(static f => f.Id).ToArray(),
            ClearColumns = ClearColumns(c),
            RenewalCount = c.RenewalCount,
            Clamped = clamped,
            Message = clamped ? $"individual grant without expiry/over limit, treated as expiring at {c.EffectiveValidTo(limits):O}" : null
        };
    }

    private static GrantListItem WithAuditFields(GrantListItem item, Consent c) => item with
    {
        RevokedAt = c.RevokedAt,
        RevokeReason = c.RevokeReason,
        GrantRecordSeq = c.GrantRecordSeq,
        ProfileAssignmentId = c.ProfileAssignmentId
    };

    private static GrantClearColumnDto[]? ClearColumns(Consent c)
    {
        var columns = c.ColumnRules
            .Where(static r => r.AccessLevel == ColumnAccessLevel.Clear)
            .OrderBy(static r => r.ColumnName, StringComparer.OrdinalIgnoreCase)
            .Select(static r => new GrantClearColumnDto(r.ColumnName, r.IsRelease ? "RELEASE" : r.Origin == ColumnRuleOrigin.NotRecorded ? "NOT_RECORDED" : "SNAPSHOT"))
            .ToArray();
        return columns.Length == 0 ? null : columns;
    }

    private static List<string> Operations(Consent c)
    {
        var operations = new List<string>();
        if (c.GrantKind == PermissionGrantKind.Unmask)
        {
            operations.Add("UNMASK");
            return operations;
        }

        if (c.ColumnRules.Count > 0 || c.WriteRules.Count == 0)
        {
            operations.Add("READ");
        }

        foreach (var write in c.WriteRules)
        {
            operations.Add(write.Operation.ToWire());
        }

        return operations;
    }
}

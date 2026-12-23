using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.ConsentRequests;
using Autheris.Application.Governance.Grants.Records;
using Autheris.Domain.Common;
using Autheris.Domain.Grants;
using Autheris.Domain.Model;

namespace Autheris.Application.Governance.Requests;

/// <summary>
/// Materializes approved <see cref="ConsentRequestKind.Data"/> requests into signed <c>CONSENTS</c> rows with <c>grant_kind = 'DATA'</c>.
/// </summary>
public sealed class DataGrantApplier(
    IGrantWriter grantWriter,
    IConsentExtrasWriter extrasWriter,
    IClassificationRepository classificationRepository,
    ITableMetadataRepository? metadataRepository = null) : IGrantEffectApplier
{
    private readonly IGrantWriter _grantWriter = grantWriter ?? throw new ArgumentNullException(nameof(grantWriter));
    private readonly IClassificationRepository _classificationRepository = classificationRepository ?? throw new ArgumentNullException(nameof(classificationRepository));
    private readonly ITableMetadataRepository? _metadataRepository = metadataRepository;
    private readonly IConsentExtrasWriter _extrasWriter = extrasWriter ?? throw new ArgumentNullException(nameof(extrasWriter));

    public ConsentRequestKind RequestKind => ConsentRequestKind.Data;

    public async Task<IReadOnlyList<GrantRef>> ApplyAsync(
        IGovernanceTransaction transaction,
        ApprovedPermission approved,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(transaction);
        ArgumentNullException.ThrowIfNull(approved);

        var req = approved.Request;
        if (string.IsNullOrWhiteSpace(req.RequestedGranteeRef))
        {
            throw new ConsentDecisionException("VALIDATION_ERROR", "Grant target grantee reference is missing.", 422);
        }

        var consentId = Guid.NewGuid();
        var columnRules = await BuildColumnRulesAsync(consentId, req, ct).ConfigureAwait(false);
        var grantSource = approved.SelfGrant ? ConsentGrantSource.SelfGrant : ConsentGrantSource.ConsentRequest;
        var granteeSid = new Sid(req.RequestedGranteeRef);

        var consent = new Consent
        {
            Id = consentId,
            TableId = req.TableId,
            TableIdentifier = req.TableIdentifier,
            ConsentRequestId = req.Id,
            Effect = ConsentEffect.Allow,
            GranteeType = req.RequestedGranteeType,
            GranteeSid = granteeSid,
            CreatedBySid = approved.DecidedBy,
            ValidFrom = approved.ValidFrom,
            ValidTo = approved.ValidTo,
            GrantSource = grantSource,
            GrantKind = PermissionGrantKind.Data,
            ApproverCapacity = approved.Capacity,
            SelfGrant = approved.SelfGrant,
            TargetColumns = req.TargetColumns?.ToArray(),
            ColumnRules = columnRules,
            WriteRules = req.RequestedWriteRules ?? []
        };

        var scopeJson = JsonSerializer.Serialize(new
        {
            grantKind = PermissionGrantKind.Data.ToSqlString(),
            capacity = approved.Capacity.ToSqlString(),
            selfGrant = approved.SelfGrant,
            targetColumns = req.TargetColumns
        });
        var decisionJson = JsonSerializer.Serialize(new
        {
            approver = approved.DecidedBy.Value,
            capacity = approved.Capacity.ToSqlString(),
            selfGrant = approved.SelfGrant
        });

        var grantInput = new GrantRecordInput(
            scopeJson,
            req.RequesterSid.Value,
            decisionJson,
            approved.DecidedAt,
            ObjectId: !string.IsNullOrWhiteSpace(req.TableIdentifier.TableName) ? req.TableIdentifier.ToString() : req.TableId.ToString("D"),
            GranteeType: req.RequestedGranteeType.ToString(),
            GranteeRef: granteeSid.Value,
            RequestId: req.Id,
            GrantSource: grantSource,
            ValidFrom: approved.ValidFrom,
            ValidUntil: approved.ValidTo,
            RecordType: GrantRecordType.Issued);

        var signed = await _grantWriter.InsertAndGrantAsync(transaction.Transaction, consent, grantInput, ct).ConfigureAwait(false);
        if (consent.ColumnRules.Count > 0 || consent.WriteRules.Count > 0)
        {
            await _extrasWriter.PersistDataGrantExtrasAsync(transaction, consent, ct).ConfigureAwait(false);
        }

        return
        [
            new GrantRef(
                consent.Id,
                PermissionGrantKind.Data,
                Table: req.TableIdentifier,
                ValidFrom: consent.ValidFrom,
                ValidTo: consent.ValidTo,
                GrantRecordSeq: signed.Seq)
        ];
    }

    /// <summary>
    /// The column rules of the consent, from the shared snapshot rule. Requested target columns open exactly those columns; an approved
    /// read-and-write request without target columns snapshots every column, so that its consent is not write-only. A request for the
    /// whole table without write rules keeps no column rules, and a write-only request keeps none either.
    /// </summary>
    private async Task<IReadOnlyList<ConsentColumnRule>> BuildColumnRulesAsync(
        Guid consentId,
        ConsentRequest req,
        CancellationToken ct)
    {
        var requested = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in req.TargetColumns ?? Array.Empty<string>())
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                throw new ConsentDecisionException("VALIDATION_ERROR", "Target columns must not contain empty or whitespace entries.", 422);
            }

            requested.Add(raw.Trim());
        }

        var readAndWrite = req.ShouldGrantReadColumns && req.RequestedWriteRules.Count > 0;
        if (requested.Count == 0 && !readAndWrite)
        {
            return Array.Empty<ConsentColumnRule>();
        }

        if (_metadataRepository is null || string.IsNullOrWhiteSpace(req.TableIdentifier.TableName))
        {
            throw new ConsentDecisionException(
                "COLUMN_METADATA_UNAVAILABLE",
                "Table column metadata is unavailable to enforce column-scoped grant rules.",
                422);
        }

        var metadata = await _metadataRepository.GetTableMetadataAsync(req.TableIdentifier, ct).ConfigureAwait(false);
        if (metadata is null || metadata.Columns.Count == 0)
        {
            throw new ConsentDecisionException(
                "COLUMN_METADATA_UNAVAILABLE",
                "Table column metadata is missing or empty; column-scoped grant rules cannot be safely materialized.",
                422);
        }

        var knownCols = new HashSet<string>(metadata.Columns.Select(c => c.ColumnName), StringComparer.OrdinalIgnoreCase);
        if (requested.Any(c => !knownCols.Contains(c)))
        {
            throw new ConsentDecisionException(
                "TARGET_NOT_FOUND",
                "One or more requested target columns do not exist in table metadata.",
                422);
        }

        // The columns that are protected for the caller (global and local classifications and mask overrides) are not part of the clear release.
        var effective = (await Autheris.Application.Policy.Classification.EffectiveColumnClassifications
            .ResolvePolicyAsync(_classificationRepository, metadata, null, TimeProvider.System, ct).ConfigureAwait(false)).ApplyTo(metadata);
        return ConsentColumnSnapshot.ForRequest(consentId, effective, requested, req.ShouldGrantReadColumns);
    }
}

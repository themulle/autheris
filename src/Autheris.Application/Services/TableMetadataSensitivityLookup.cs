namespace Autheris.Application.Services;

using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Autheris.Application.Common.Interfaces;
using Autheris.Application.Governance.Requests;
using Autheris.Domain.Common;
using Autheris.Domain.Model;
using Autheris.Domain.Security;
using Microsoft.Extensions.Logging;

public sealed class TableMetadataSensitivityLookup : ITableSensitivityLookup
{
    private readonly Func<ITableMetadataRepository?> _repositoryAccessor;
    private readonly Func<IClassificationRepository?>? _classificationRepoAccessor;
    private readonly Func<IProtectionSnapshotProvider?>? _protectionProviderAccessor;
    private readonly ILogger<TableMetadataSensitivityLookup>? _logger;

    public TableMetadataSensitivityLookup(
        ITableMetadataRepository repository,
        ILogger<TableMetadataSensitivityLookup>? logger = null,
        IClassificationRepository? classificationRepository = null,
        IProtectionSnapshotProvider? protectionProvider = null)
        : this(
            () => repository,
            logger,
            classificationRepository is not null ? () => classificationRepository : null,
            protectionProvider is not null ? () => protectionProvider : null)
    {
    }

    public TableMetadataSensitivityLookup(
        Func<ITableMetadataRepository?> repositoryAccessor,
        ILogger<TableMetadataSensitivityLookup>? logger = null,
        Func<IClassificationRepository?>? classificationRepositoryAccessor = null,
        Func<IProtectionSnapshotProvider?>? protectionProviderAccessor = null)
    {
        _repositoryAccessor = repositoryAccessor ?? throw new ArgumentNullException(nameof(repositoryAccessor));
        _classificationRepoAccessor = classificationRepositoryAccessor;
        _protectionProviderAccessor = protectionProviderAccessor;
        _logger = logger;
    }

    public async ValueTask<bool> HasSensitiveDataAsync(TableIdentifier table, CancellationToken ct = default)
    {
        try
        {
            var repo = _repositoryAccessor();
            if (repo == null) return true;
            // Issue #1043: sensitivity depends on the table, its columns, masking rules and classifications only, never on the dataset
            // catalog overlay, so the epoch-validated structural metadata is read (one statement on a cache hit instead of four).
            var metadata = await repo.GetStructuralTableMetadataAsync(table, ct).ConfigureAwait(false);
            if (metadata?.Table != null)
            {
                // Intended: of the four house protection classes only Secret marks a table as highly sensitive. Confidential alone does not mask or flag it;
                // masking categories (below) and masking rules do.
                if (_protectionProviderAccessor?.Invoke() is { } protectionProvider &&
                    !string.IsNullOrWhiteSpace(metadata.OwnerTenantId) &&
                    TenantId.TryParse(metadata.OwnerTenantId, out var ownerTenant))
                {
                    var protection = await protectionProvider.GetAsync(ownerTenant, table, ct).ConfigureAwait(false);
                    if (protection is not null && SecretFourEyesRule.MaxEffectiveClass(protection) == ProtectionClass.Secret)
                    {
                        return true;
                    }
                }

                if (metadata.ColumnMaskingRules.Count > 0) return true;

                if (metadata.ColumnClassifications.Values.SelectMany(static x => x).Any(static cc => IsMaskingOrStrictClassificationCode(cc.Code)))
                {
                    return true;
                }

                if (_classificationRepoAccessor?.Invoke() is { } classRepo && metadata.Columns is { Count: > 0 })
                {
                    // Issue #1043: one read for all columns (the owner tenant's rows on top of the hydrated global ones), not one per column.
                    var columnIds = metadata.Columns.Where(static c => c.Id != Guid.Empty).Select(static c => c.Id.ToString()).ToList();
                    if (columnIds.Count > 0)
                    {
                        var rows = await classRepo.GetColumnClassificationsBatchAsync(columnIds, metadata.OwnerTenantId, ct).ConfigureAwait(false);
                        if (rows.Values.Any(static list => list.Any(static r => IsMaskingOrStrictClassificationCode(r.Code))))
                            return true;
                    }
                }

                return false;
            }
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The caller gave up: stop instead of continuing with a fail-closed answer nobody reads.
            throw;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to resolve table metadata sensitivity for {Table}; treating as highly sensitive (fail-closed).", table);
            return true;
        }
    }

    private static bool IsMaskingOrStrictClassificationCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return false;
        return !string.Equals(code, ClassificationScopes.PublicCode, StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(code, "INTERNAL", StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(code, ClassificationScopes.ConfidentialCode, StringComparison.OrdinalIgnoreCase);
    }
}

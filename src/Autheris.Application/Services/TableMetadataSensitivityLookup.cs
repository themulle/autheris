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
                if (_protectionProviderAccessor?.Invoke() is { } protectionProvider)
                {
                    var protection = await protectionProvider.GetAsync(table, ct).ConfigureAwait(false);
                    if (protection is not null && SecretFourEyesRule.MaxEffectiveClass(protection) == ProtectionClass.Secret)
                    {
                        return true;
                    }
                }

                // One read for the classifications and one for the mask overrides of all columns (the local rows on top of the hydrated global ones).
                var policy = await Autheris.Application.Policy.Classification.EffectiveColumnClassifications.ResolvePolicyAsync(
                    _classificationRepoAccessor?.Invoke(), metadata, null, TimeProvider.System, ct).ConfigureAwait(false);
                if (policy.MaskingRules.Count > 0 || policy.Classifications.Values.SelectMany(static x => x).Any(static cc => IsMaskingOrStrictClassificationCode(cc.Code)))
                {
                    return true;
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

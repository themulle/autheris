namespace Autheris.Application.Sql.Federation.KeySet;

using Autheris.Domain.Model;
using Autheris.Domain.Options;

/// <summary>
/// Zero-Trust Governance Guards for Dynamic Key-Set Filters.
/// Enforces:
/// - Cleartext join key invariant (both sides must be ColumnAccessLevel.Clear).
/// - Explicit data-owner consent (AllowKeySetImport == true on target DataSourceConnectionOptions).
/// </summary>
public static class KeySetGovernanceGuard
{
    /// <summary>
    /// Verifies that both join key columns have ColumnAccessLevel.Clear.
    /// Any column classified as Mask, MaskWithHmac, Redact, or Deny strictly blocks key-set pushdown.
    /// </summary>
    public static bool AreJoinKeysClear(
        TableMetadata drivingMeta,
        TableAccessDecision drivingDecision,
        string drivingKeyColumn,
        TableMetadata drivenMeta,
        TableAccessDecision drivenDecision,
        string drivenKeyColumn)
    {
        ArgumentNullException.ThrowIfNull(drivingMeta);
        ArgumentNullException.ThrowIfNull(drivingDecision);
        ArgumentNullException.ThrowIfNull(drivenMeta);
        ArgumentNullException.ThrowIfNull(drivenDecision);

        var drivingCol = drivingMeta.GetColumn(drivingKeyColumn);
        if (drivingCol == null || drivingDecision.GetEffectiveColumnAccess(drivingCol.ColumnName, drivingMeta) != ColumnAccessLevel.Clear)
        {
            return false;
        }

        var drivenCol = drivenMeta.GetColumn(drivenKeyColumn);
        if (drivenCol == null || drivenDecision.GetEffectiveColumnAccess(drivenCol.ColumnName, drivenMeta) != ColumnAccessLevel.Clear)
        {
            return false;
        }

        return true;
    }

    /// <summary>
    /// #1924 (SEC-1924-J-1/J-2): the driving key is a catalog column that is Clear for the caller, and the bound parameter of the HTTP
    /// table, when it is also a catalog column, is Clear as well. A parameter that is not a column has no classification of its own: it
    /// only ever carries the caller's own Clear key value.
    /// </summary>
    public static bool IsHttpKeyBindingClear(
        TableMetadata drivingMeta,
        TableAccessDecision drivingDecision,
        string drivingKeyColumn,
        TableMetadata httpMeta,
        TableAccessDecision httpDecision,
        string httpParameter)
    {
        ArgumentNullException.ThrowIfNull(drivingMeta);
        ArgumentNullException.ThrowIfNull(drivingDecision);
        ArgumentNullException.ThrowIfNull(httpMeta);
        ArgumentNullException.ThrowIfNull(httpDecision);

        var drivingCol = drivingMeta.GetColumn(drivingKeyColumn);
        if (drivingCol == null || drivingDecision.GetEffectiveColumnAccess(drivingCol.ColumnName, drivingMeta) != ColumnAccessLevel.Clear)
        {
            return false;
        }

        if (!HttpKeyBinding.IsBindable(httpMeta, httpParameter))
        {
            return false;
        }

        var httpCol = httpMeta.GetColumn(httpParameter);
        return httpCol == null || httpDecision.GetEffectiveColumnAccess(httpCol.ColumnName, httpMeta) == ColumnAccessLevel.Clear;
    }

    /// <summary>
    /// Explicit Data-Owner Consent.
    /// Dynamic key import into the target source requires explicit opt-in via AllowKeySetImport == true.
    /// Default is false (fail closed).
    /// </summary>
    public static bool IsKeySetImportAllowed(DataSourceConnectionOptions? targetConnectionOptions)
    {
        return targetConnectionOptions?.AllowKeySetImport == true;
    }

    /// <summary>
    /// Evaluates both cleartext key invariant and data-owner consent.
    /// </summary>
    public static bool CanApplyKeySetPushdown(
        TableMetadata drivingMeta,
        TableAccessDecision drivingDecision,
        string drivingKeyColumn,
        TableMetadata drivenMeta,
        TableAccessDecision drivenDecision,
        string drivenKeyColumn,
        DataSourceConnectionOptions? targetConnectionOptions)
    {
        if (!IsKeySetImportAllowed(targetConnectionOptions))
        {
            return false;
        }

        return AreJoinKeysClear(
            drivingMeta,
            drivingDecision,
            drivingKeyColumn,
            drivenMeta,
            drivenDecision,
            drivenKeyColumn);
    }
}

namespace Autheris.Application.Governance.Domains;

using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The one rule that stops automated ingestion from lowering Secret protection, on table and on column level. Ingestion may raise to
/// Secret and may leave other classes alone; owners, admins and approved proposals are not subject to it. The refusal text is fixed and
/// carries no class, mask or actor.
/// </summary>
internal static class SecretLoweringGuard
{
    internal const string ErrorCode = "PROTECTION_SECRET_LOWERING_FORBIDDEN";

    internal const string ErrorMessage = "An automated sync cannot lower Secret protection.";

    /// <summary>True when an ingestion write moves the one column from Secret to a lower effective class.</summary>
    internal static bool LowersColumn(EffectiveProtection before, EffectiveProtection after, string column) =>
        ColumnClass(before, column) >= ProtectionClass.Secret && ColumnClass(after, column) < ProtectionClass.Secret;

    /// <summary>True when an ingestion write moves the declared table class, or the effective class of any column, from Secret to lower.</summary>
    internal static bool LowersTableOrAnyColumn(EffectiveProtection before, EffectiveProtection after)
    {
        if (before.DeclaredTableClass >= ProtectionClass.Secret && after.DeclaredTableClass < ProtectionClass.Secret)
        {
            return true;
        }

        foreach (var column in before.Columns.Keys)
        {
            if (LowersColumn(before, after, column))
            {
                return true;
            }
        }

        return false;
    }

    private static ProtectionClass ColumnClass(EffectiveProtection effective, string column) =>
        effective.Columns.TryGetValue(column, out var protection) ? protection.EffectiveClass : effective.DeclaredTableClass;
}

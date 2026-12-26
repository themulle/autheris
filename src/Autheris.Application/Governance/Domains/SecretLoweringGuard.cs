namespace Autheris.Application.Governance.Domains;

using Autheris.Application.Governance.Classification;
using Autheris.Domain.Model;
using Autheris.Domain.Security;

/// <summary>
/// The one rule for lowering Secret protection, on table and on column level: only an approved classification proposal may do it, because its
/// approval needs a second person and a step-up. Automated ingestion and a direct change by an owner or administrator may raise to
/// Secret and may change other classes. The refusal text is fixed and carries no class, mask or actor.
/// </summary>
internal static class SecretLoweringGuard
{
    internal const string ErrorCode = "PROTECTION_SECRET_LOWERING_FORBIDDEN";

    internal const string ErrorMessage = "Secret protection can be lowered only through an approved classification proposal.";

    /// <summary>An approved proposal is exempt, and so is the product writer, whose service checks the authority over the product itself.</summary>
    internal static bool AppliesTo(ColumnWriterKind writer) => writer is ColumnWriterKind.Ingestion or ColumnWriterKind.Manual;

    /// <summary>True when a write moves the one column from Secret to a lower effective class.</summary>
    internal static bool LowersColumn(EffectiveProtection before, EffectiveProtection after, string column) =>
        ColumnClass(before, column) >= ProtectionClass.Secret && ColumnClass(after, column) < ProtectionClass.Secret;

    /// <summary>True when a write moves the declared table class, or the effective class of any column, from Secret to lower.</summary>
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

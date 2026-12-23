namespace Autheris.Infrastructure.Persistence;

using System.Collections.Generic;
using Autheris.Application.Governance.Grants;
using Autheris.Application.Products;
using Autheris.Domain.Model;

/// <summary>
/// The set-based test of the owner grant reconcile, shared by the domain and the data product store: owner grants (OWNER source, DATA kind,
/// allow, group, no pattern) of an object that disagree with its stored owner, or an owner without one. A grant that was revoked for a
/// reason other than an ownership change counts as present (revoked on purpose), so such an object is not found again. All values are
/// bound; the text is the same for PostgreSQL and SQL Server.
/// </summary>
internal static class OwnerGrantMismatchSql
{
    /// <summary>The condition for one object: <paramref name="tableId"/> is the id of its catalog table, <paramref name="owner"/> its stored owner (NULL: no owner).</summary>
    public static string Condition(string tableId, string owner)
    {
        var grant = $"c.table_id = {tableId} AND c.grant_source = @grantSource AND c.grant_kind = @grantKind AND c.effect = @grantEffect AND c.grantee_type = @granteeGroup AND c.object_pattern IS NULL";
        return $"(EXISTS (SELECT 1 FROM CONSENTS c WHERE {grant} AND c.is_revoked = 0 AND ({owner} IS NULL OR UPPER(c.grantee_sid) <> UPPER({owner}))) " +
               $"OR ({owner} IS NOT NULL AND NOT EXISTS (SELECT 1 FROM CONSENTS c WHERE {grant} AND UPPER(c.grantee_sid) = UPPER({owner}) " +
               "AND (c.is_revoked = 0 OR c.revoke_reason IS NULL OR c.revoke_reason NOT IN (@reason0, @reason1, @reason2, @reason3)))))";
    }

    public static IEnumerable<(string Name, object? Value, System.Data.DbType? Type)> Parameters()
    {
        yield return ("@grantSource", ConsentGrantSource.Owner.ToSqlString(), null);
        yield return ("@grantKind", PermissionGrantKind.Data.ToSqlString(), null);
        yield return ("@grantEffect", PersistedVocabularies.ConsentEffect.ToStored(ConsentEffect.Allow), null);
        yield return ("@granteeGroup", PersistedVocabularies.GranteeType.ToStored(GranteeType.Group), null);
        yield return ("@reason0", OwnerGrantSynchronizer.OwnershipChangedReason, null);
        yield return ("@reason1", OwnerGrantSynchronizer.OwnershipRemovedReason, null);
        yield return ("@reason2", OwnerGrantSynchronizer.DomainDeletedReason, null);
        yield return ("@reason3", OwnerGrantSynchronizer.ProductRetiredReason, null);
    }
}

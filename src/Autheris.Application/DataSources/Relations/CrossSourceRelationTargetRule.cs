namespace Autheris.Application.DataSources.Relations;

using System.Linq;
using Autheris.Application.Sql.Tree;
using Autheris.Domain.Model;

/// <summary>
/// The resolver of a relation across data sources reads the target by join key only: a filter, an ordering or a nested relation on the target
/// would be dropped silently and the result would be wrong, so they are refused. The equality conditions of an HTTP operation target become
/// operation arguments and stay supported. (The root read carries one probe row beyond its page, which the parent cap allows.)
/// </summary>
internal static class CrossSourceRelationTargetRule
{
    public static void EnsureSupported(TreeRelationNode relation, TableMetadata target)
    {
        bool httpTarget = target.Table.DataSourceType is DataSourceType.HttpDeclarative or DataSourceType.HttpPlugin;
        if (relation.Child.OrderBy.Count > 0 || relation.Child.Relations.Count > 0 ||
            (relation.Child.Where is { } where && !(httpTarget && IsEqualityConjunction(where))))
        {
            throw new CrossSourceRelationException(
                CrossSourceRelationErrorCodes.CrossSourceRelationArgumentNotSupported,
                $"The relation '{relation.ResponseKey}' to '{relation.Child.Table}' crosses data sources and does not support where, orderBy or nested relations.");
        }
    }

    private static bool IsEqualityConjunction(TreeFilter filter) => filter switch
    {
        TreeAndFilter and => and.Items.All(IsEqualityConjunction),
        TreeComparison { Operator: TreeFilterOperator.Eq } => true,
        _ => false,
    };
}

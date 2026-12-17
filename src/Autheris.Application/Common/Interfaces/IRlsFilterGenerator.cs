using Autheris.Domain.Common;
using Autheris.Domain.Model;
using TrinoSqlEngine.Governance;

namespace Autheris.Application.Common.Interfaces;

public interface IRlsFilterGenerator
{
    string BuildCrossSourceSetFilter(ConsentRowFilter filter, DatabaseDialect dialect, int maxBatchSize = 500);

    /// <summary>Typed cross-source set filter (one policy parameter per value).</summary>
    PolicyPredicate BuildCrossSourceSetPredicate(ConsentRowFilter filter, DatabaseDialect dialect, string parameterPrefix = "__gql_rls_");
}

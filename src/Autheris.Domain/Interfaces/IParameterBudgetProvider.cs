using Autheris.Domain.Common;

namespace Autheris.Domain.Interfaces;

public interface IParameterBudgetProvider
{
    int GetMaxParameters(DatabaseDialect dialect);

    int CalculateEffectiveChunkSize(
        int defaultChunkSize,
        int keyColumnCount,
        int contextParameterCount,
        DatabaseDialect dialect,
        int safetyBuffer = 50);
}

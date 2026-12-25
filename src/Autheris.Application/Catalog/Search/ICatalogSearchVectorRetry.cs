namespace Autheris.Application.Catalog.Search;

using System.Threading;
using System.Threading.Tasks;

/// <summary>Retries the embeddings that could not be computed during an index build; called from the warmup loop.</summary>
public interface ICatalogSearchVectorRetry
{
    Task RetryMissingVectorsAsync(CancellationToken ct = default);
}
